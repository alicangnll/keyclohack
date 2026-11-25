package kcwarden

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// Monitor names as configured in a kcwarden YAML configuration under the
// top-level "monitors" key. Each one corresponds to a monitor class in
// kcwarden's kcwarden/monitors package (Apache-2.0).
const (
	kcmonClientWithSensitiveRoleName               = "ClientWithSensitiveRole"
	kcmonClientWithSensitiveScopeName              = "ClientWithSensitiveScope"
	kcmonGroupWithSensitiveRoleName                = "GroupWithSensitiveRole"
	kcmonProtocolMapperWithConfigName              = "ProtocolMapperWithConfig"
	kcmonProtocolMapperWithConfigOnClientScopeName = "ProtocolMapperWithConfigOnClientScope"
	kcmonRoleWithSensitiveAssociatedRoleName       = "RoleWithSensitiveAssociatedRole"
	kcmonServiceAccountWithGroupName               = "ServiceAccountWithGroup"
	kcmonServiceAccountWithSensitiveRoleName       = "ServiceAccountWithSensitiveRole"
)

// Kcwarden monitors default to severity Medium unless the monitor instance
// overrides it through the "severity" configuration key.
const kcmonDefaultSeverity = model.Medium

// Placeholder values produced by "kcwarden generate-config-template". A monitor
// definition that still carries the unmodified placeholder describes no rule
// and is skipped, exactly like upstream kcwarden does.
const (
	kcmonNotePlaceholder       = "A note on why a match is interesting. Will be part of the output on matches."
	kcmonReferencePlaceholder  = "A reference (e.g., a link) to further documentation. Will be part of the output on matches."
	kcmonScopePlaceholder      = "scope name or regular expression"
	kcmonMapperTypePlaceholder = "mapper name or regular expression"
	kcmonGroupPlaceholder      = "/group path or regular expression"
)

// kcmonRolePlaceholders covers the capitalization variants of the role
// placeholder found in the upstream monitor templates.
var kcmonRolePlaceholders = []string{
	"Role name or regular expression",
	"role name or regular expression",
}

// monitorAuditFindings executes every configured kcwarden monitor instance.
func monitorAuditFindings(export *Export, cfg *Config) []Finding {
	if export == nil {
		return nil
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}
	var out []Finding
	out = append(out, kcmonAuditClientWithSensitiveRole(export, cfg)...)
	out = append(out, kcmonAuditClientWithSensitiveScope(export, cfg)...)
	out = append(out, kcmonAuditGroupWithSensitiveRole(export, cfg)...)
	out = append(out, kcmonAuditProtocolMapperWithConfig(export, cfg)...)
	out = append(out, kcmonAuditProtocolMapperWithConfigOnClientScope(export, cfg)...)
	out = append(out, kcmonAuditRoleWithSensitiveAssociatedRole(export, cfg)...)
	out = append(out, kcmonAuditServiceAccountWithSensitiveRole(export, cfg)...)
	out = append(out, kcmonAuditServiceAccountWithGroup(export, cfg)...)
	return out
}

// kcmonAddFinding emits one monitor finding, applying the per-instance
// severity/note/reference overrides.
func kcmonAddFinding(out *[]Finding, auditor string, instance map[string]any, entityType, entityName, short, defaultLong string, details map[string]any) {
	*out = append(*out, newFinding(
		auditor,
		kcmonSeverity(instance),
		entityType,
		entityName,
		short,
		kcmonLongDescription(instance, defaultLong),
		kcmonReference(instance),
		details,
	))
}

func kcmonSeverity(instance map[string]any) model.Severity {
	if raw, ok := instance["severity"]; ok {
		if name, ok := raw.(string); ok {
			if severity, err := model.ParseSeverity(name); err == nil {
				return severity
			}
		}
	}
	return kcmonDefaultSeverity
}

func kcmonLongDescription(instance map[string]any, fallback string) string {
	note := Str(instance, "note")
	if note == "" || note == kcmonNotePlaceholder {
		return fallback
	}
	return note
}

func kcmonReference(instance map[string]any) string {
	reference := Str(instance, "reference")
	if reference == "" || reference == kcmonReferencePlaceholder {
		return ""
	}
	return reference
}

// ---------------------------------------------------------------------------
// ClientWithSensitiveRole
// ---------------------------------------------------------------------------

// kcmonAuditClientWithSensitiveRole reports clients that can map a monitored
// sensitive role into their tokens although they are not allowlisted.
func kcmonAuditClientWithSensitiveRole(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonClientWithSensitiveRoleName
		short   = "Unexpected client uses monitored sensitive role"
		long    = "In the configuration, you have defined this role to be sensitive, and defined a set of expected clients that are allowed to use it. An unexpected client has been detected that has been assigned this role as part of an optional or default scope. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	for _, instance := range cfg.MonitorInstances(auditor) {
		rolePattern := Str(instance, "role")
		if kcmonIsRolePlaceholder(rolePattern) {
			continue
		}
		roleClient := Str(instance, "role-client")
		allowed := kcmonStrings(instance, "allowed")
		// Upstream's template defaults this switch to true, i.e. the
		// "full scope allowed" heuristic is only run if it is explicitly
		// enabled in the configuration.
		ignoreFullScope := kcmonBoolDefault(instance, "ignore_full_scope_allowed", true)

		for _, role := range kcmonRolesMatching(export, roleClient, rolePattern) {
			containing := kcmonRolesContaining(export, role)

			// 1) Roles directly assigned to a client.
			for _, considered := range containing {
				for _, client := range kcmonClientsWithDirectRole(export, considered) {
					if !kcmonConsiderMonitoredClient(cfg, auditor, client, allowed) {
						continue
					}
					if !kcmonClientMapsRoles(export, client) {
						continue
					}
					realmRoles, clientRoles := kcmonClientDirectRoles(export, ClientID(client))
					kcmonAddFinding(&findings, auditor, instance, "Client", ClientID(client), short, long, map[string]any{
						"monitored_role": role.name,
						"matched_by":     "RoleAssignmentToClient",
						"client_roles":   clientRoles,
						"realm_roles":    kcmonNonNilStrings(realmRoles),
					})
				}
			}

			// 2) Roles reachable through a client scope assigned to the client.
			for _, considered := range containing {
				for _, scopeName := range kcmonScopesContainingRole(export, considered) {
					for _, client := range kcmonClientsWithScope(export, scopeName) {
						if !kcmonConsiderMonitoredClient(cfg, auditor, client, allowed) {
							continue
						}
						if !kcmonClientMapsRoles(export, client) {
							continue
						}
						kcmonAddFinding(&findings, auditor, instance, "Client", ClientID(client), short, long, map[string]any{
							"monitored_role":  role.name,
							"matched_by":      "clientScope",
							"matched_scope":   scopeName,
							"default_scopes":  kcmonNonNilStrings(Strs(client, "defaultClientScopes")),
							"optional_scopes": kcmonNonNilStrings(Strs(client, "optionalClientScopes")),
						})
					}
				}
			}

			if ignoreFullScope {
				continue
			}

			// 3) Clients with "full scope allowed" and any role mapper will map
			// all roles, including the monitored one, regardless of scopes.
			for _, client := range export.Clients {
				if !kcmonConsiderMonitoredClient(cfg, auditor, client, allowed) {
					continue
				}
				if !IsOIDCClient(export, client) || !HasFullScopeAllowed(client) {
					continue
				}
				for _, mapper := range kcmonRoleMappers(client) {
					kcmonAddFinding(&findings, auditor, instance, "Client", ClientID(client), short, long, map[string]any{
						"monitored_role":           role.name,
						"matched_by":               "full_scope_allowed_and_directly_assigned_role_mapper",
						"matched_role_mapper_name": Str(mapper, "name"),
						"matched_role_mapper_type": Str(mapper, "protocolMapper"),
					})
				}
				for _, scopeName := range kcmonRoleMappingScopes(export, Strs(client, "defaultClientScopes")) {
					kcmonAddFinding(&findings, auditor, instance, "Client", ClientID(client), short, long, map[string]any{
						"monitored_role": role.name,
						"matched_by":     "full_scope_allowed_and_default_scope_with_role_mapper",
						"matched_scope":  scopeName,
					})
				}
				for _, scopeName := range kcmonRoleMappingScopes(export, Strs(client, "optionalClientScopes")) {
					kcmonAddFinding(&findings, auditor, instance, "Client", ClientID(client), short, long, map[string]any{
						"monitored_role": role.name,
						"matched_by":     "full_scope_allowed_and_optional_scope_with_role_mapper",
						"matched_scope":  scopeName,
					})
				}
			}
		}
	}
	return findings
}

// kcmonConsiderMonitoredClient applies the generic monitor ignore rules
// (auditor allowlist, disabled clients) and the monitor instance allowlist.
func kcmonConsiderMonitoredClient(cfg *Config, auditor string, client map[string]any, allowed []string) bool {
	id := ClientID(client)
	if cfg.Ignored(auditor, id) {
		return false
	}
	if cfg.IgnoreDisabledClients && !IsEnabled(client) {
		return false
	}
	return !kcmonMatchesAny(id, allowed)
}

// kcmonClientMapsRoles reports whether the client has any way of writing role
// claims into a token (a role mapper directly, or a role mapper in one of the
// scopes assigned to the client).
func kcmonClientMapsRoles(export *Export, client map[string]any) bool {
	if len(kcmonRoleMappers(client)) > 0 {
		return true
	}
	if len(kcmonRoleMappingScopes(export, Strs(client, "defaultClientScopes"))) > 0 {
		return true
	}
	return len(kcmonRoleMappingScopes(export, Strs(client, "optionalClientScopes"))) > 0
}

func kcmonIsRoleMapper(mapper map[string]any) bool {
	switch Str(mapper, "protocolMapper") {
	case "oidc-usermodel-client-role-mapper", "oidc-usermodel-realm-role-mapper":
		return true
	}
	return false
}

func kcmonRoleMappers(client map[string]any) []map[string]any {
	var out []map[string]any
	for _, mapper := range Objs(client, "protocolMappers") {
		if kcmonIsRoleMapper(mapper) {
			out = append(out, mapper)
		}
	}
	return out
}

// kcmonRoleMappingScopes expands the given scope names to the subset whose
// client scope definition contains a role mapper. Upstream returns one entry
// per matching role mapper, so a scope with two role mappers is returned twice;
// this is preserved on purpose.
func kcmonRoleMappingScopes(export *Export, scopeNames []string) []string {
	var out []string
	for _, scopeName := range scopeNames {
		scope := kcmonFindClientScope(export, scopeName)
		if scope == nil {
			continue
		}
		for _, mapper := range Objs(scope, "protocolMappers") {
			if kcmonIsRoleMapper(mapper) {
				out = append(out, scopeName)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// ClientWithSensitiveScope
// ---------------------------------------------------------------------------

func kcmonAuditClientWithSensitiveScope(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonClientWithSensitiveScopeName
		short   = "Unexpected client uses monitored sensitive scope"
		long    = "In the configuration, you have defined this scope to be sensitive, and defined a set of expected clients that are allowed to use it. An unexpected client has been detected that has been assigned this scope as either optional or default scope. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	for _, instance := range cfg.MonitorInstances(auditor) {
		scopePattern := Str(instance, "scope")
		if kcmonIsPlaceholder(scopePattern, kcmonScopePlaceholder) {
			continue
		}
		allowed := kcmonStrings(instance, "allowed")
		for _, client := range export.Clients {
			if cfg.Ignored(auditor, ClientID(client)) {
				continue
			}
			if cfg.IgnoreDisabledClients && !IsEnabled(client) {
				continue
			}
			defaultScopes := kcmonNonNilStrings(Strs(client, "defaultClientScopes"))
			optionalScopes := kcmonNonNilStrings(Strs(client, "optionalClientScopes"))
			if !kcmonRegexMatchesListEntry(scopePattern, defaultScopes) &&
				!kcmonRegexMatchesListEntry(scopePattern, optionalScopes) {
				continue
			}
			if kcmonMatchesAny(ClientID(client), allowed) {
				continue
			}
			kcmonAddFinding(&findings, auditor, instance, "Client", ClientID(client), short, long, map[string]any{
				"monitored_scope": scopePattern,
				"default_scopes":  defaultScopes,
				"optional_scopes": optionalScopes,
			})
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// GroupWithSensitiveRole
// ---------------------------------------------------------------------------

func kcmonAuditGroupWithSensitiveRole(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonGroupWithSensitiveRoleName
		short   = "Unexpected group has sensitive role assigned"
		long    = "In the configuration, you have defined this role to be sensitive, and defined a set of expected groups that are allowed to use it. An unexpected group has been detected that has been assigned this role as part of an optional or default scope. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	groups := kcmonAllGroups(export)
	for _, instance := range cfg.MonitorInstances(auditor) {
		rolePattern := Str(instance, "role")
		if kcmonIsRolePlaceholder(rolePattern) {
			continue
		}
		roleClient := Str(instance, "role-client")
		allowed := kcmonStrings(instance, "allowed")
		for _, role := range kcmonRolesMatching(export, roleClient, rolePattern) {
			for _, contained := range kcmonRolesContaining(export, role) {
				for _, group := range groups {
					if !kcmonGroupHasRole(group, contained) {
						continue
					}
					if kcmonMatchesAny(group.path, allowed) {
						continue
					}
					if cfg.Ignored(auditor, group.name) {
						continue
					}
					kcmonAddFinding(&findings, auditor, instance, "Group", group.name, short, long, map[string]any{
						"monitored_role":                 role.name,
						"matched_role":                   contained.name,
						"directly_assigned_realm_roles":  kcmonNonNilStrings(kcmonAnyStrings(group.raw["realmRoles"])),
						"directly_assigned_client_roles": kcmonClientRoleMapping(group.raw, "clientRoles"),
						"effective_realm_roles":          kcmonNonNilStrings(group.realmRoles),
						"effective_client_roles":         group.clientRoles,
					})
				}
			}
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// ProtocolMapperWithConfig
// ---------------------------------------------------------------------------

func kcmonAuditProtocolMapperWithConfig(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonProtocolMapperWithConfigName
		short   = "Unexpected use of Protocol Mapper detected"
		long    = "In the configuration, you have defined a specific type of Protocol Mapper to be sensitive. An unexpected use of this protocol mapper has been detected. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	for _, instance := range cfg.MonitorInstances(auditor) {
		mapperType := Str(instance, "protocol-mapper-type")
		if kcmonIsPlaceholder(mapperType, kcmonMapperTypePlaceholder) {
			continue
		}
		matchedConfig := kcmonAnyObject(instance["matched-config"])
		allowed := kcmonStrings(instance, "allowed")
		for _, client := range export.Clients {
			id := ClientID(client)
			if kcmonMatchesAny(id, allowed) {
				continue
			}
			if cfg.IgnoreDisabledClients && !IsEnabled(client) {
				continue
			}
			// Protocol mappers defined directly on the client.
			for _, mapper := range Objs(client, "protocolMappers") {
				if !kcmonProtocolMapperMatches(mapper, mapperType, matchedConfig) {
					continue
				}
				kcmonAddFinding(&findings, auditor, instance, "Client", id, short, long,
					kcmonProtocolMapperDetails(export, client, mapper, "client_defined_mapper", ""))
			}
			// Protocol mappers inherited through default scopes.
			for _, scopeName := range Strs(client, "defaultClientScopes") {
				scope := kcmonFindClientScope(export, scopeName)
				if scope == nil {
					continue
				}
				for _, mapper := range Objs(scope, "protocolMappers") {
					if !kcmonProtocolMapperMatches(mapper, mapperType, matchedConfig) {
						continue
					}
					kcmonAddFinding(&findings, auditor, instance, "Client", id, short, long,
						kcmonProtocolMapperDetails(export, client, mapper, "default_scope_defined_mapper", scopeName))
				}
			}
			// Protocol mappers inherited through optional scopes.
			for _, scopeName := range Strs(client, "optionalClientScopes") {
				scope := kcmonFindClientScope(export, scopeName)
				if scope == nil {
					continue
				}
				for _, mapper := range Objs(scope, "protocolMappers") {
					if !kcmonProtocolMapperMatches(mapper, mapperType, matchedConfig) {
						continue
					}
					kcmonAddFinding(&findings, auditor, instance, "Client", id, short, long,
						kcmonProtocolMapperDetails(export, client, mapper, "optional_scope_defined_mapper", scopeName))
				}
			}
		}
	}
	return findings
}

func kcmonProtocolMapperMatches(mapper map[string]any, targetType string, targetConfig map[string]any) bool {
	if !kcmonStringOrRegexMatches(Str(mapper, "protocolMapper"), targetType) {
		return false
	}
	config := Obj(mapper, "config")
	for key, rawTarget := range targetConfig {
		value, ok := config[key]
		if !ok {
			return false
		}
		if !kcmonStringOrRegexMatches(kcmonAnyToString(value), kcmonAnyToString(rawTarget)) {
			return false
		}
	}
	return true
}

func kcmonProtocolMapperDetails(export *Export, client, mapper map[string]any, matchedBy, matchedScope string) map[string]any {
	id := ClientID(client)
	details := map[string]any{
		"matched_by":             matchedBy,
		"mapper":                 Str(mapper, "name"),
		"mapper_config":          kcmonNonNilObject(Obj(mapper, "config")),
		"client_default_scopes":  kcmonNonNilStrings(Strs(client, "defaultClientScopes")),
		"client_optional_scopes": kcmonNonNilStrings(Strs(client, "optionalClientScopes")),
	}
	hasServiceAccount := HasServiceAccount(client) && !IsPublicClient(client)
	details["client_has_service_account"] = hasServiceAccount
	if matchedScope != "" {
		details["matched_scope"] = matchedScope
	}
	if hasServiceAccount {
		if account := kcmonFindServiceAccount(export, "service-account-"+strings.ToLower(id)); account != nil {
			details["client_service_account_effective_roles"] = kcmonServiceAccountEffectiveRoles(export, account)
		}
	}
	return details
}

// ---------------------------------------------------------------------------
// ProtocolMapperWithConfigOnClientScope
// ---------------------------------------------------------------------------

func kcmonAuditProtocolMapperWithConfigOnClientScope(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonProtocolMapperWithConfigOnClientScopeName
		short   = "Unexpected use of Protocol Mapper on Client Scope detected"
		long    = "In the configuration, you have defined a specific type of Protocol Mapper to be sensitive. An unexpected use of this protocol mapper has been detected on a client scope. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	for _, instance := range cfg.MonitorInstances(auditor) {
		mapperType := Str(instance, "protocol-mapper-type")
		if kcmonIsPlaceholder(mapperType, kcmonMapperTypePlaceholder) {
			continue
		}
		matchedConfig := kcmonAnyObject(instance["matched-config"])
		allowed := kcmonStrings(instance, "allowed")
		for _, scope := range export.ClientScopes {
			scopeName := Str(scope, "name")
			if kcmonMatchesAny(scopeName, allowed) {
				continue
			}
			for _, mapper := range Objs(scope, "protocolMappers") {
				if !kcmonProtocolMapperMatches(mapper, mapperType, matchedConfig) {
					continue
				}
				usingClients := kcmonClientsWithScope(export, scopeName)
				usedBy := make([]string, 0, len(usingClients))
				for _, client := range usingClients {
					usedBy = append(usedBy, ClientID(client))
				}
				kcmonAddFinding(&findings, auditor, instance, "ClientScope", scopeName, short, long, map[string]any{
					"mapper":                      Str(mapper, "name"),
					"mapper_config":               kcmonNonNilObject(Obj(mapper, "config")),
					"used_by_clients":             usedBy,
					"scope_is_used_by_any_client": len(usedBy) > 0,
				})
			}
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// RoleWithSensitiveAssociatedRole
// ---------------------------------------------------------------------------

func kcmonAuditRoleWithSensitiveAssociatedRole(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonRoleWithSensitiveAssociatedRoleName
		short   = "Unexpected composite role includes sensitive role"
		long    = "In the configuration, you have defined this role to be sensitive, and defined a set of expected composite roles that are allowed to include it. An unexpected composite role has been detected that contains the sensitive role, directly or transitively. Anyone assigned that composite role will also receive the sensitive role. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	for _, instance := range cfg.MonitorInstances(auditor) {
		rolePattern := Str(instance, "role")
		if kcmonIsRolePlaceholder(rolePattern) {
			continue
		}
		roleClient := Str(instance, "role-client")
		allowed := kcmonStrings(instance, "allowed")
		for _, role := range kcmonRolesMatching(export, roleClient, rolePattern) {
			for _, container := range kcmonRolesContaining(export, role) {
				if container.key() == role.key() {
					continue
				}
				if kcmonMatchesAny(container.name, allowed) {
					continue
				}
				if cfg.Ignored(auditor, container.name) {
					continue
				}
				entityType := "RealmRole"
				if !container.isRealmRole() {
					entityType = "ClientRole"
				}
				kcmonAddFinding(&findings, auditor, instance, entityType, container.name, short, long, map[string]any{
					"monitored_role": role.name,
					"container_role": container.name,
					"container_role_composites": map[string]any{
						"realm":  kcmonNonNilStrings(container.realmComps),
						"client": container.clientComps,
					},
				})
			}
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// ServiceAccountWithSensitiveRole
// ---------------------------------------------------------------------------

func kcmonAuditServiceAccountWithSensitiveRole(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonServiceAccountWithSensitiveRoleName
		short   = "Unexpected service account uses monitored sensitive role"
		long    = "In the configuration, you have defined this role to be sensitive, and defined a set of expected service accounts that are allowed to use it. An unexpected service account has been detected that has been assigned this role as part of an optional or default scope. If this is expected, please add it to the allowlist in the configuration file."
	)
	var findings []Finding
	accounts := kcmonServiceAccounts(export)
	groups := kcmonAllGroups(export)
	for _, instance := range cfg.MonitorInstances(auditor) {
		rolePattern := Str(instance, "role")
		if kcmonIsRolePlaceholder(rolePattern) {
			continue
		}
		roleClient := Str(instance, "role-client")
		allowed := kcmonStrings(instance, "allowed")
		for _, role := range kcmonRolesMatching(export, roleClient, rolePattern) {
			containing := kcmonRolesContaining(export, role)

			// Service accounts that carry the role (or a composite granting it) directly.
			for _, considered := range containing {
				for _, account := range accounts {
					if !kcmonServiceAccountHasRole(account, considered) {
						continue
					}
					if !kcmonConsiderServiceAccount(cfg, export, account, allowed) {
						continue
					}
					kcmonAddFinding(&findings, auditor, instance, "ServiceAccount", Str(account, "username"), short, long, map[string]any{
						"monitored_role":               role.name,
						"matched_role":                 considered.name,
						"matched_by":                   "role",
						"service_account_realm_roles":  kcmonNonNilStrings(Strs(account, "realmRoles")),
						"service_account_client_roles": kcmonClientRoleMapping(account, "clientRoles"),
					})
				}
			}

			// Service accounts in a group that grants the role (directly or via
			// inheritance from parent groups).
			grantingGroups := map[string]bool{}
			for _, considered := range containing {
				for _, group := range groups {
					if kcmonGroupHasRole(group, considered) {
						grantingGroups[group.path] = true
					}
				}
			}
			for _, group := range groups {
				if !grantingGroups[group.path] {
					continue
				}
				for _, account := range accounts {
					if !kcmonStringInSlice(Strs(account, "groups"), group.path) {
						continue
					}
					if !kcmonConsiderServiceAccount(cfg, export, account, allowed) {
						continue
					}
					kcmonAddFinding(&findings, auditor, instance, "ServiceAccount", Str(account, "username"), short, long, map[string]any{
						"monitored_role":         role.name,
						"matched_by":             "group",
						"service_account_groups": kcmonNonNilStrings(Strs(account, "groups")),
					})
				}
			}
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// ServiceAccountWithGroup
// ---------------------------------------------------------------------------

func kcmonAuditServiceAccountWithGroup(export *Export, cfg *Config) []Finding {
	const (
		auditor = kcmonServiceAccountWithGroupName
		short   = "Service Account in unexpected group"
		long    = "In the configuration, you have defined rules for which groups service accounts are allowed to be assigned to. This service account violates these rules. If this is a mistake, add an exclusion in the configuration."
	)
	var findings []Finding
	accounts := kcmonServiceAccounts(export)
	for _, instance := range cfg.MonitorInstances(auditor) {
		groupPattern := Str(instance, "group")
		if kcmonIsPlaceholder(groupPattern, kcmonGroupPlaceholder) {
			continue
		}
		allowed := kcmonStrings(instance, "allowed")
		allowNoGroup := kcmonBoolDefault(instance, "allow_no_group", true)
		for _, account := range accounts {
			if !kcmonConsiderServiceAccount(cfg, export, account, allowed) {
				continue
			}
			assignedGroups := kcmonNonNilStrings(Strs(account, "groups"))
			if !allowNoGroup && len(assignedGroups) == 0 {
				kcmonAddFinding(&findings, auditor, instance, "ServiceAccount", Str(account, "username"), short, long, map[string]any{
					"monitored_group": groupPattern,
					"assigned_groups": assignedGroups,
				})
				continue
			}
			if kcmonRegexMatchesListEntry(groupPattern, assignedGroups) {
				kcmonAddFinding(&findings, auditor, instance, "ServiceAccount", Str(account, "username"), short, long, map[string]any{
					"monitored_group": groupPattern,
					"assigned_groups": assignedGroups,
				})
			}
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// Role model shared by the role-based monitors
// ---------------------------------------------------------------------------

// kcmonRole is a realm or client role including its composite relationships.
type kcmonRole struct {
	name        string
	client      string // empty for realm roles
	composite   bool
	realmComps  []string
	clientComps map[string][]string
}

func (r kcmonRole) isRealmRole() bool { return r.client == "" }

// key identifies a role across the realm and client roles namespace.
func (r kcmonRole) key() string {
	if r.isRealmRole() {
		return "realm\x00" + r.name
	}
	return "client\x00" + r.client + "\x00" + r.name
}

func kcmonRoleKey(client, name string) string {
	if client == "" {
		return "realm\x00" + name
	}
	return "client\x00" + client + "\x00" + name
}

func kcmonParseRole(raw map[string]any, client string) kcmonRole {
	role := kcmonRole{
		name:      Str(raw, "name"),
		client:    client,
		composite: Bool(raw, "composite"),
	}
	if composites := Obj(raw, "composites"); composites != nil {
		role.realmComps = kcmonAnyStrings(composites["realm"])
		role.clientComps = kcmonClientRoleMapping(composites, "client")
	}
	return role
}

// kcmonAllRoles returns all realm roles followed by all client roles (client
// roles sorted by client name for deterministic output).
func kcmonAllRoles(export *Export) []kcmonRole {
	out := make([]kcmonRole, 0, len(export.RealmRoles))
	for _, raw := range export.RealmRoles {
		out = append(out, kcmonParseRole(raw, ""))
	}
	clients := make([]string, 0, len(export.ClientRoles))
	for client := range export.ClientRoles {
		clients = append(clients, client)
	}
	sort.Strings(clients)
	for _, client := range clients {
		for _, raw := range export.ClientRoles[client] {
			out = append(out, kcmonParseRole(raw, client))
		}
	}
	return out
}

// kcmonRolesMatching resolves the configured "role-client" and role name
// pattern to concrete roles, mirroring helper.retrieve_roles_from_db_with_regex.
func kcmonRolesMatching(export *Export, roleClient, rolePattern string) []kcmonRole {
	if roleClient == "" || strings.EqualFold(roleClient, "realm") {
		var out []kcmonRole
		for _, raw := range export.RealmRoles {
			if kcmonStringOrRegexMatches(Str(raw, "name"), rolePattern) {
				out = append(out, kcmonParseRole(raw, ""))
			}
		}
		return out
	}
	rawRoles, ok := export.ClientRoles[roleClient]
	if !ok {
		return nil
	}
	var out []kcmonRole
	for _, raw := range rawRoles {
		if kcmonStringOrRegexMatches(Str(raw, "name"), rolePattern) {
			out = append(out, kcmonParseRole(raw, roleClient))
		}
	}
	return out
}

// kcmonRoleContains reports whether container composites contained (one level).
func kcmonRoleContains(container, contained kcmonRole) bool {
	if !container.composite {
		return false
	}
	if contained.isRealmRole() {
		return kcmonStringInSlice(container.realmComps, contained.name)
	}
	return kcmonStringInSlice(container.clientComps[contained.client], contained.name)
}

// kcmonRolesContaining returns the role itself plus every composite role that
// contains it, directly or transitively, in depth-first order.
func kcmonRolesContaining(export *Export, target kcmonRole) []kcmonRole {
	all := kcmonAllRoles(export)
	seen := map[string]bool{}
	var out []kcmonRole
	var visit func(role kcmonRole)
	visit = func(role kcmonRole) {
		key := role.key()
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, role)
		for _, candidate := range all {
			if !candidate.composite {
				continue
			}
			if kcmonRoleContains(candidate, role) {
				visit(candidate)
			}
		}
	}
	visit(target)
	return out
}

// ---------------------------------------------------------------------------
// Client scope helpers
// ---------------------------------------------------------------------------

func kcmonFindClientScope(export *Export, name string) map[string]any {
	for _, scope := range export.ClientScopes {
		if Str(scope, "name") == name {
			return scope
		}
	}
	return nil
}

// kcmonScopeRealmRoles returns the realm roles mapped onto a client scope via
// the realm's top-level "scopeMappings".
func kcmonScopeRealmRoles(export *Export, scopeName string) []string {
	var out []string
	for _, mapping := range Objs(export.Realm, "scopeMappings") {
		if Str(mapping, "clientScope") == scopeName {
			out = append(out, kcmonAnyStrings(mapping["roles"])...)
		}
	}
	return out
}

// kcmonScopeClientRoles returns the client roles mapped onto a client scope via
// the realm's "clientScopeMappings" (keyed by the client defining the roles).
func kcmonScopeClientRoles(export *Export, scopeName string) map[string][]string {
	out := map[string][]string{}
	for roleClient, raw := range Obj(export.Realm, "clientScopeMappings") {
		for _, mapping := range kcmonAnyObjects(raw) {
			if Str(mapping, "clientScope") == scopeName {
				out[roleClient] = append(out[roleClient], kcmonAnyStrings(mapping["roles"])...)
			}
		}
	}
	return out
}

func kcmonScopeHasRole(export *Export, scopeName string, role kcmonRole) bool {
	if role.isRealmRole() {
		return kcmonStringInSlice(kcmonScopeRealmRoles(export, scopeName), role.name)
	}
	return kcmonStringInSlice(kcmonScopeClientRoles(export, scopeName)[role.client], role.name)
}

func kcmonScopesContainingRole(export *Export, role kcmonRole) []string {
	var out []string
	for _, scope := range export.ClientScopes {
		name := Str(scope, "name")
		if kcmonScopeHasRole(export, name, role) {
			out = append(out, name)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Client role and scope assignment helpers
// ---------------------------------------------------------------------------

// kcmonClientDirectRoles returns the realm and client roles directly assigned to
// a client (not through scopes).
func kcmonClientDirectRoles(export *Export, clientID string) ([]string, map[string][]string) {
	var realmRoles []string
	clientRoles := map[string][]string{}
	for _, mapping := range Objs(export.Realm, "scopeMappings") {
		if Str(mapping, "client") == clientID {
			realmRoles = append(realmRoles, kcmonAnyStrings(mapping["roles"])...)
		}
	}
	for roleClient, raw := range Obj(export.Realm, "clientScopeMappings") {
		for _, mapping := range kcmonAnyObjects(raw) {
			if Str(mapping, "client") == clientID {
				clientRoles[roleClient] = append(clientRoles[roleClient], kcmonAnyStrings(mapping["roles"])...)
			}
		}
	}
	return realmRoles, clientRoles
}

func kcmonClientsWithDirectRole(export *Export, role kcmonRole) []map[string]any {
	var out []map[string]any
	for _, client := range export.Clients {
		realmRoles, clientRoles := kcmonClientDirectRoles(export, ClientID(client))
		if role.isRealmRole() {
			if kcmonStringInSlice(realmRoles, role.name) {
				out = append(out, client)
			}
			continue
		}
		if kcmonStringInSlice(clientRoles[role.client], role.name) {
			out = append(out, client)
		}
	}
	return out
}

func kcmonClientHasScope(client map[string]any, scopeName string) bool {
	return kcmonStringInSlice(Strs(client, "defaultClientScopes"), scopeName) ||
		kcmonStringInSlice(Strs(client, "optionalClientScopes"), scopeName)
}

func kcmonClientsWithScope(export *Export, scopeName string) []map[string]any {
	var out []map[string]any
	for _, client := range export.Clients {
		if kcmonClientHasScope(client, scopeName) {
			out = append(out, client)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Group helpers
// ---------------------------------------------------------------------------

// kcmonGroup is a flattened group with its effective (inherited) roles.
type kcmonGroup struct {
	name        string
	path        string
	realmRoles  []string
	clientRoles map[string][]string
	raw         map[string]any
}

// kcmonAllGroups flattens the group tree depth-first, computing effective roles
// by merging in the roles inherited from parent groups.
func kcmonAllGroups(export *Export) []kcmonGroup {
	var out []kcmonGroup
	var walk func(raw map[string]any, parentRealm []string, parentClient map[string][]string)
	walk = func(raw map[string]any, parentRealm []string, parentClient map[string][]string) {
		group := kcmonGroup{
			name:        Str(raw, "name"),
			path:        Str(raw, "path"),
			realmRoles:  kcmonUnionStrings(parentRealm, kcmonAnyStrings(raw["realmRoles"])),
			clientRoles: kcmonMergeClientRoleMaps(parentClient, kcmonClientRoleMapping(raw, "clientRoles")),
			raw:         raw,
		}
		out = append(out, group)
		for _, sub := range Objs(raw, "subGroups") {
			walk(sub, group.realmRoles, group.clientRoles)
		}
	}
	for _, raw := range export.Groups {
		walk(raw, nil, nil)
	}
	return out
}

func kcmonGroupHasRole(group kcmonGroup, role kcmonRole) bool {
	if role.isRealmRole() {
		return kcmonStringInSlice(group.realmRoles, role.name)
	}
	return kcmonStringInSlice(group.clientRoles[role.client], role.name)
}

// ---------------------------------------------------------------------------
// Service account helpers
// ---------------------------------------------------------------------------

// kcmonServiceAccounts returns the service-account users contained in the
// export. Regular users are skipped; a user counts as a service account if it
// carries a "serviceAccountClientId" or uses the Keycloak service-account
// username convention.
func kcmonServiceAccounts(export *Export) []map[string]any {
	var out []map[string]any
	for _, user := range export.Users {
		username := Str(user, "username")
		if username == "" {
			continue
		}
		if Str(user, "serviceAccountClientId") == "" && !strings.HasPrefix(username, "service-account-") {
			continue
		}
		out = append(out, user)
	}
	return out
}

func kcmonFindServiceAccount(export *Export, username string) map[string]any {
	for _, account := range kcmonServiceAccounts(export) {
		if Str(account, "username") == username {
			return account
		}
	}
	return nil
}

// kcmonServiceAccountClient resolves the client owning a service account.
func kcmonServiceAccountClient(export *Export, account map[string]any) map[string]any {
	clientID := Str(account, "serviceAccountClientId")
	if clientID == "" {
		clientID = strings.TrimPrefix(Str(account, "username"), "service-account-")
	}
	for _, client := range export.Clients {
		if ClientID(client) == clientID {
			return client
		}
	}
	for _, client := range export.Clients {
		if strings.EqualFold(ClientID(client), clientID) {
			return client
		}
	}
	return nil
}

// kcmonConsiderServiceAccount applies the monitor instance allowlist and the
// generic "ignore disabled clients" rule for the owning client.
func kcmonConsiderServiceAccount(cfg *Config, export *Export, account map[string]any, allowed []string) bool {
	if kcmonMatchesAny(Str(account, "username"), allowed) {
		return false
	}
	if !cfg.IgnoreDisabledClients {
		return true
	}
	client := kcmonServiceAccountClient(export, account)
	return client == nil || IsEnabled(client)
}

func kcmonServiceAccountHasRole(account map[string]any, role kcmonRole) bool {
	if role.isRealmRole() {
		return kcmonStringInSlice(Strs(account, "realmRoles"), role.name)
	}
	return kcmonStringInSlice(kcmonClientRoleMapping(account, "clientRoles")[role.client], role.name)
}

// kcmonServiceAccountEffectiveRoles resolves the effective roles of a service
// account, including composite role expansion and roles inherited from groups.
func kcmonServiceAccountEffectiveRoles(export *Export, account map[string]any) map[string]any {
	allRoles := kcmonAllRoles(export)
	byKey := make(map[string]kcmonRole, len(allRoles))
	for _, role := range allRoles {
		byKey[role.key()] = role
	}

	realmRoles := []string{}
	clientRoles := map[string][]string{}
	visited := map[string]bool{}

	var expand func(role kcmonRole)
	expand = func(role kcmonRole) {
		if visited[role.key()] {
			return
		}
		visited[role.key()] = true
		if role.isRealmRole() {
			realmRoles = append(realmRoles, role.name)
		} else {
			clientRoles[role.client] = append(clientRoles[role.client], role.name)
		}
		for _, name := range role.realmComps {
			if next, ok := byKey[kcmonRoleKey("", name)]; ok {
				expand(next)
			} else {
				realmRoles = append(realmRoles, name)
			}
		}
		clients := make([]string, 0, len(role.clientComps))
		for client := range role.clientComps {
			clients = append(clients, client)
		}
		sort.Strings(clients)
		for _, client := range clients {
			for _, name := range role.clientComps[client] {
				if next, ok := byKey[kcmonRoleKey(client, name)]; ok {
					expand(next)
				} else {
					clientRoles[client] = append(clientRoles[client], name)
				}
			}
		}
	}

	addDirect := func(client, name string) {
		if next, ok := byKey[kcmonRoleKey(client, name)]; ok {
			expand(next)
			return
		}
		if client == "" {
			realmRoles = append(realmRoles, name)
		} else {
			clientRoles[client] = append(clientRoles[client], name)
		}
	}

	realmNames := Strs(account, "realmRoles")
	sort.Strings(realmNames)
	for _, name := range realmNames {
		addDirect("", name)
	}
	clientRoleMap := kcmonClientRoleMapping(account, "clientRoles")
	clients := make([]string, 0, len(clientRoleMap))
	for client := range clientRoleMap {
		clients = append(clients, client)
	}
	sort.Strings(clients)
	for _, client := range clients {
		names := clientRoleMap[client]
		sort.Strings(names)
		for _, name := range names {
			addDirect(client, name)
		}
	}

	groups := kcmonAllGroups(export)
	groupPaths := append([]string(nil), Strs(account, "groups")...)
	sort.Strings(groupPaths)
	for _, path := range groupPaths {
		for _, group := range groups {
			if group.path != path {
				continue
			}
			for _, name := range group.realmRoles {
				addDirect("", name)
			}
			groupClients := make([]string, 0, len(group.clientRoles))
			for client := range group.clientRoles {
				groupClients = append(groupClients, client)
			}
			sort.Strings(groupClients)
			for _, client := range groupClients {
				for _, name := range group.clientRoles[client] {
					addDirect(client, name)
				}
			}
			break
		}
	}

	return map[string]any{
		"realm":  kcmonDedupeStrings(realmRoles),
		"client": clientRoles,
	}
}

// ---------------------------------------------------------------------------
// kcwarden string/regex matching
// ---------------------------------------------------------------------------

// kcmonStringOrRegexMatches mirrors helper.matches_as_string_or_regex: an exact
// string match wins; the pattern is only interpreted as a regular expression
// when it contains one of the control characters kcwarden looks for. Matching is
// prefix-based, like Python's re.match.
func kcmonStringOrRegexMatches(input, pattern string) bool {
	if input == pattern {
		return true
	}
	if !strings.ContainsAny(pattern, "?!+*") {
		return false
	}
	if compiled, err := regexp.Compile("^(?:" + pattern + ")"); err == nil {
		return compiled.MatchString(input)
	}
	if supported, matched := kcmonNegativeLookaheadMatch(pattern, input); supported {
		return matched
	}
	return false
}

// kcmonNegativeLookaheadMatch emulates the negative lookahead patterns commonly
// found in kcwarden monitor documentation (for example
// "^(?!oidc-usermodel-attribute-mapper).*" or "/(?!ServiceAccount).*"), which
// RE2 does not support natively. Only a leading lookahead behind a literal
// prefix followed by ".*" is supported; unsupported patterns report
// supported=false and are treated as non-matching.
func kcmonNegativeLookaheadMatch(pattern, input string) (supported, matched bool) {
	index := strings.Index(pattern, "(?!")
	if index < 0 {
		return false, false
	}
	prefix := strings.TrimPrefix(pattern[:index], "^")
	// Only plain literal prefixes are handled; reject other metacharacters so
	// that we never silently apply the wrong semantics.
	if strings.ContainsAny(prefix, "\\[](){}|^$.?*+") {
		return false, false
	}
	inner, remainder, ok := kcmonCutParenthesized(pattern[index+3:])
	if !ok {
		return false, false
	}
	remainder = strings.TrimSuffix(remainder, "$")
	if remainder != "" && remainder != ".*" {
		return false, false
	}
	innerRegex, err := regexp.Compile("^(?:" + inner + ")")
	if err != nil {
		return false, false
	}
	if !strings.HasPrefix(input, prefix) {
		return true, false
	}
	if innerRegex.MatchString(input[len(prefix):]) {
		return true, false
	}
	return true, true
}

// kcmonCutParenthesized splits the content of a parenthesized expression that
// starts right after the opening parenthesis from the remainder of the pattern.
func kcmonCutParenthesized(s string) (inner, remainder string, ok bool) {
	depth := 1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[:i], s[i+1:], true
			}
		}
	}
	return "", "", false
}

// kcmonMatchesAny mirrors helper.matches_list_of_regexes: input matches when at
// least one allowlist entry matches.
func kcmonMatchesAny(input string, patterns []string) bool {
	for _, pattern := range patterns {
		if kcmonStringOrRegexMatches(input, pattern) {
			return true
		}
	}
	return false
}

// kcmonRegexMatchesListEntry mirrors helper.regex_matches_list_entry: the
// pattern is matched against every entry of the list.
func kcmonRegexMatchesListEntry(pattern string, entries []string) bool {
	for _, entry := range entries {
		if kcmonStringOrRegexMatches(entry, pattern) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Generic map/string helpers (private to the monitors implementation)
// ---------------------------------------------------------------------------

func kcmonIsRolePlaceholder(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return true
	}
	for _, placeholder := range kcmonRolePlaceholders {
		if trimmed == placeholder {
			return true
		}
	}
	return false
}

func kcmonIsPlaceholder(value, placeholder string) bool {
	return strings.TrimSpace(value) == placeholder
}

func kcmonStrings(m map[string]any, key string) []string {
	return kcmonAnyStrings(m[key])
}

// kcmonAnyStrings converts the common YAML/JSON list representations to []string.
func kcmonAnyStrings(value any) []string {
	switch typed := value.(type) {
	case nil:
		return nil
	case string:
		if typed == "" {
			return nil
		}
		return []string{typed}
	case []string:
		return append([]string(nil), typed...)
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func kcmonBoolDefault(m map[string]any, key string, fallback bool) bool {
	value, ok := m[key]
	if !ok {
		return fallback
	}
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(strings.TrimSpace(typed), "true")
	default:
		return fallback
	}
}

func kcmonAnyObject(value any) map[string]any {
	switch typed := value.(type) {
	case map[string]any:
		return typed
	case map[any]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[fmt.Sprint(key)] = item
		}
		return out
	default:
		return nil
	}
}

func kcmonAnyObjects(value any) []map[string]any {
	switch typed := value.(type) {
	case []map[string]any:
		return typed
	case []any:
		out := make([]map[string]any, 0, len(typed))
		for _, item := range typed {
			if object, ok := item.(map[string]any); ok {
				out = append(out, object)
			}
		}
		return out
	default:
		return nil
	}
}

// kcmonClientRoleMapping converts a JSON object of client name -> role names
// into map[string][]string.
func kcmonClientRoleMapping(m map[string]any, key string) map[string][]string {
	out := map[string][]string{}
	for client, value := range Obj(m, key) {
		out[client] = kcmonAnyStrings(value)
	}
	return out
}

func kcmonAnyToString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case bool:
		if typed {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(typed)
	}
}

func kcmonStringInSlice(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func kcmonNonNilStrings(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func kcmonNonNilObject(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func kcmonDedupeStrings(list []string) []string {
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, item := range list {
		if seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func kcmonUnionStrings(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return kcmonDedupeStrings(out)
}

func kcmonMergeClientRoleMaps(base, extra map[string][]string) map[string][]string {
	out := map[string][]string{}
	for client, roles := range base {
		out[client] = append([]string(nil), roles...)
	}
	for client, roles := range extra {
		out[client] = kcmonUnionStrings(out[client], roles)
	}
	return out
}
