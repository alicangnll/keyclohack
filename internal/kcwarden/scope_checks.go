package kcwarden

// Client-scope auditors, reimplemented in Go from iteratec/kcwarden's
// kcwarden/auditors/scope package (Apache-2.0). The scope auditor flags
// protocol mappers that expose non-default user attributes while the realm's
// user profile feature does not prevent users from editing their own attributes.

import (
	"github.com/hakanyavuz/keyclohack/internal/model"
)

// BEGIN KCWARDEN MESSAGES (generated from kcwarden messages; keep verbatim)
const (
	// UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous (High)
	kcScopeUsingNonDefaultUserAttributesShort     = "Scope uses user attributes, but server does not have User Profiles feature enabled"
	kcScopeUsingNonDefaultUserAttributesLong      = "Keycloak allows assigning attributes to users. In addition to the default attributes (like name, email, phone number, etc.) you can also add custom attributes. By default, any user is allowed to edit their own attributes when signing up or accessing the default user console. This means that you MUST NOT store sensitive information in the attributes that you rely on in other systems (e.g., a customer number that is used to link their Keycloak account to a customer database). You can prevent the user from editing their own attributes using the User Profiles feature of Keycloak and defining a policy that controls who is allowed to edit specific attributes. See the linked documentation for details. Note that this auditor might generate false-positives when the attribute is imported via LDAP user federation and set to read-only there."
	kcScopeUsingNonDefaultUserAttributesReference = "https://www.keycloak.org/docs/latest/server_admin/#user-profile"
)

// END KCWARDEN MESSAGES

// kcScopeDefaultUserAttributes lists the attributes that Keycloak knows out of
// the box. Mapping these into tokens is not dangerous because Keycloak owns
// them; custom attributes, in contrast, may carry security-relevant data.
var kcScopeDefaultUserAttributes = map[string]bool{
	"firstName":           true,
	"nickname":            true,
	"zoneinfo":            true,
	"lastName":            true,
	"username":            true,
	"middleName":          true,
	"picture":             true,
	"birthdate":           true,
	"locale":              true,
	"website":             true,
	"gender":              true,
	"updatedAt":           true,
	"profile":             true,
	"phoneNumber":         true,
	"phoneNumberVerified": true,
	"mobile_number":       true,
	"email":               true,
	"emailVerified":       true,
}

// kcScopeUserAttributeMapper is the protocol mapper type that pulls a user
// attribute into a token.
const kcScopeUserAttributeMapper = "oidc-usermodel-attribute-mapper"

// scopeAuditFindings runs the client-scope auditor. When the realm's user
// profile feature prevents users from editing their attributes, no scope can
// expose attacker-controlled values through a mapper and the audit is skipped.
func scopeAuditFindings(export *Export, cfg *Config) []Finding {
	if export == nil || export.Realm == nil || !UsersCanEditAttributes(export) {
		return nil
	}
	const auditor = "UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous"
	var out []Finding
	for _, scope := range export.ClientScopes {
		if scope == nil {
			continue
		}
		scopeName := Str(scope, "name")
		if cfg.Ignored(auditor, scopeName) {
			continue
		}
		for _, mapper := range kcScopeProtocolMappers(scope) {
			if Str(mapper, "protocolMapper") != kcScopeUserAttributeMapper {
				continue
			}
			attribute := Str(Obj(mapper, "config"), "user.attribute")
			if attribute == "" || kcScopeDefaultUserAttributes[attribute] {
				continue
			}
			out = append(out, newFinding(auditor, model.High, "ClientScope", scopeName,
				kcScopeUsingNonDefaultUserAttributesShort,
				kcScopeUsingNonDefaultUserAttributesLong,
				kcScopeUsingNonDefaultUserAttributesReference,
				map[string]any{
					"used-attribute":      attribute,
					"clients-using-scope": kcScopeClientsUsing(export, scopeName),
				}))
		}
	}
	return out
}

// kcScopeProtocolMappers returns the protocol mappers of a client scope. It
// accepts both the JSON representation ([]any) and hand-built exports
// ([]map[string]any).
func kcScopeProtocolMappers(scope map[string]any) []map[string]any {
	if mappers := Objs(scope, "protocolMappers"); mappers != nil {
		return mappers
	}
	if mappers, ok := scope["protocolMappers"].([]map[string]any); ok {
		return mappers
	}
	return nil
}

// kcScopeClientsUsing returns the client IDs that have the scope assigned as a
// default or optional client scope.
func kcScopeClientsUsing(export *Export, scopeName string) []string {
	clients := make([]string, 0)
	for _, client := range export.Clients {
		if client == nil {
			continue
		}
		if kcScopeStringListContains(Strs(client, "defaultClientScopes"), scopeName) ||
			kcScopeStringListContains(Strs(client, "optionalClientScopes"), scopeName) {
			clients = append(clients, ClientID(client))
		}
	}
	return clients
}

// kcScopeStringListContains reports whether list contains want.
func kcScopeStringListContains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
