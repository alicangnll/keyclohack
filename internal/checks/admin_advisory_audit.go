package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// adminAdvisoryAudit inspects read-only Keycloak admin configuration for
// vulnerability classes that cannot be proven with black-box probes: dynamic
// client registration (DCR) policies, SAML/OIDC broker validation and account
// linking, CIBA/PAR/OTP exposure, and Organizations / fine-grained admin
// permissions (FGAP).
//
// Safety envelope: only GET requests are issued, the module never registers a
// dynamic client, never forges SAML assertions, never changes server state and
// never stores raw admin API responses as evidence (realm and identity-provider
// representations can contain SMTP or client secrets). CVE identifiers are
// recorded as related context only, never as proof of exploitability, and no
// finding is emitted above Medium.
type adminAdvisoryAudit struct{ module.Base }

const (
	advisoryDCRPolicyType    = "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy"
	advisoryDCRAnonymous     = "anonymous"
	advisoryDCRAuthenticated = "authenticated"

	advisoryMaxRealms    = 5
	advisoryMaxClients   = 200
	advisoryMaxOrgs      = 100
	advisoryMaxAuthFlows = 8
)

// advisoryRiskyMapperTypes are DCR-allowed protocol mapper types that can write
// attacker-chosen claim names or values into tokens. The built-in Keycloak DCR
// allowlist historically includes the OIDC user property/attribute mappers,
// which is the configuration context of CVE-2026-16102 (role forgery via user
// property mappers) and CVE-2026-15572 (protocol mapper type-swap bypass).
var advisoryRiskyMapperTypes = []string{
	"oidc-usermodel-property-mapper",
	"oidc-usermodel-attribute-mapper",
	"oidc-hardcoded-claim-mapper",
	"oidc-hardcoded-attribute-mapper",
	"saml-user-property-mapper",
	"saml-user-attribute-mapper",
}

func (m *adminAdvisoryAudit) Info() module.Info {
	return module.Info{
		ID:          "core-admin-advisory-audit",
		Name:        "Read-only admin configuration advisories",
		Description: "With an admin token, reads realm, client, identity-provider and client-registration-policy configuration with read-only Admin REST GET requests and reports conservative hardening context for modern Keycloak vulnerability classes: DCR mapper/trusted-domain restrictions, SAML/OIDC broker signature and metadata validation, link-only/first-broker-login account linking, broker token storage, CIBA/PAR enablement, conditional OTP flows, Organizations and fine-grained admin permissions. Related CVE identifiers are recorded as advisory context only: no dynamic client is registered, no SAML assertion is forged and no server state is changed.",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags: []string{
			"keycloak", "admin", "config", "advisory", "dcr", "saml", "broker",
			"ciba", "otp", "organizations", "fgap", "authenticated",
		},
		References: []string{
			"https://www.keycloak.org/docs-api/latest/rest-api/index.html",
			"https://www.keycloak.org/docs/latest/server_admin/index.html",
		},
		Remediation: "Review each advisory: restrict or disable dynamic client registration and remove claim-forging mapper types from the DCR allowlist, enforce broker signature/metadata validation and disable automatic account linking where it is not required, turn off unused CIBA/PAR and review conditional OTP proxy-header trust, restrict Organizations invitations and review fine-grained admin permission assignments. Keep the deployment on a current Keycloak security release.",
		Source:      "native",
	}
}

func (m *adminAdvisoryAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	token := strings.TrimSpace(tc.Target.AdminToken)
	if token == "" {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > advisoryMaxRealms {
		realms = realms[:advisoryMaxRealms]
	}
	var findings []*model.Finding
	for _, realm := range realms {
		realm = strings.TrimSpace(realm)
		if realm == "" {
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			break
		}
		findings = append(findings, m.auditRealm(ctx, tc, token, realm)...)
	}
	return findings, nil
}

// auditRealm collects the per-realm advisory findings. When the realm
// representation cannot be read (missing token role, 401/403, unreachable admin
// API) the realm is skipped quietly: no misconfiguration is claimed without
// observable configuration, and the authenticated config audit already reports
// the inconclusive admin API state.
func (m *adminAdvisoryAudit) auditRealm(ctx context.Context, tc *module.Context, token, realm string) []*model.Finding {
	var cfg advisoryRealmConfig
	if !m.adminGetJSON(ctx, tc, token, m.adminRealmURL(tc, realm), &cfg) {
		return nil
	}
	var findings []*model.Finding
	findings = append(findings, m.auditDCRPolicies(ctx, tc, token, realm)...)
	findings = append(findings, m.auditBrokers(ctx, tc, token, realm)...)
	findings = append(findings, m.auditClientAdvisories(ctx, tc, token, realm, &cfg)...)
	findings = append(findings, m.auditConditionalOTP(ctx, tc, token, realm)...)
	findings = append(findings, m.auditRealmAdvisories(tc, realm, &cfg)...)
	if cfg.OrganizationsEnabled != nil && *cfg.OrganizationsEnabled {
		findings = append(findings, m.auditOrganizations(ctx, tc, token, realm, &cfg)...)
	}
	return findings
}

// adminRealmURL builds the admin realm base URL the same way the authenticated
// config audit does (target base URL plus /admin/realms/<realm>).
func (m *adminAdvisoryAudit) adminRealmURL(tc *module.Context, realm string) string {
	return strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms/" + url.PathEscape(realm)
}

// adminGetJSON performs a single read-only admin GET and decodes a 200 response.
// Every failure (network error, 401/403, other status, non-JSON body) is treated
// as "not visible" so the caller can stay quiet.
func (m *adminAdvisoryAudit) adminGetJSON(ctx context.Context, tc *module.Context, token, endpoint string, dst any) bool {
	resp, err := tc.HTTP.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+token),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != 200 {
		return false
	}
	return json.Unmarshal(resp.Body, dst) == nil
}

// advisoryFinding builds a finding with deterministic metadata. relatedCVEs are
// advisory context: they are written to Extracted/references and never to the
// finding's CVEs field, so downstream CVE correlation does not treat a
// configuration observation as a confirmed vulnerability.
func (m *adminAdvisoryAudit) advisoryFinding(tc *module.Context, realm, endpoint, suffix, name string, severity model.Severity, description, remediation, evidence string, relatedCVEs []string) *model.Finding {
	info := m.Info()
	f := tc.NewFinding(info)
	f.ID = info.ID + "-" + advisorySlug(suffix)
	f.Name = name
	f.Severity = severity
	f.Realm = realm
	f.Endpoint = endpoint
	f.Confidence = model.Certain
	f.Description = description
	f.Remediation = remediation
	f.Evidence = evidence
	if len(relatedCVEs) > 0 {
		f.Tags = append(f.Tags, "cve-context")
		f.Extracted = map[string]string{"related_cves": strings.Join(relatedCVEs, ",")}
		references := make([]string, 0, len(relatedCVEs))
		for _, cve := range relatedCVEs {
			references = append(references, "https://nvd.nist.gov/vuln/detail/"+cve)
		}
		f.References = append(f.References, references...)
	}
	return f
}

// ---------------------------------------------------------------------------
// DCR (dynamic client registration) policies
// ---------------------------------------------------------------------------

// advisoryComponent mirrors the admin ComponentRepresentation used for
// client-registration-policy components (the Keycloak
// org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy
// provider type). The subType selects the anonymous or authenticated DCR policy
// set.
type advisoryComponent struct {
	ProviderID   string              `json:"providerId"`
	ProviderType string              `json:"providerType"`
	SubType      string              `json:"subType"`
	Config       map[string][]string `json:"config"`
}

// advisoryDCRScope accumulates the observed DCR policy components of one auth
// scope (anonymous or authenticated).
type advisoryDCRScope struct {
	anonymous        bool
	hasMapperPolicy  bool
	riskyMapperTypes []string
	trustedHosts     *advisoryComponent
	hasDefaultRoles  bool
}

func (m *adminAdvisoryAudit) auditDCRPolicies(ctx context.Context, tc *module.Context, token, realm string) []*model.Finding {
	endpoint := m.adminRealmURL(tc, realm) + "/components?type=" + url.QueryEscape(advisoryDCRPolicyType)
	var components []advisoryComponent
	if !m.adminGetJSON(ctx, tc, token, endpoint, &components) {
		return nil
	}
	scopes := map[string]*advisoryDCRScope{}
	for _, component := range components {
		providerType := strings.TrimSpace(component.ProviderType)
		if providerType != "" && !strings.EqualFold(providerType, advisoryDCRPolicyType) {
			continue
		}
		scopeKey := strings.ToLower(strings.TrimSpace(component.SubType))
		if scopeKey != advisoryDCRAnonymous && scopeKey != advisoryDCRAuthenticated {
			continue
		}
		state := scopes[scopeKey]
		if state == nil {
			state = &advisoryDCRScope{anonymous: scopeKey == advisoryDCRAnonymous}
			scopes[scopeKey] = state
		}
		switch strings.ToLower(strings.TrimSpace(component.ProviderID)) {
		case "allowed-protocol-mappers", "allowed-protocol-mapper-types":
			state.hasMapperPolicy = true
			allowed := append([]string(nil), component.Config["allowed-protocol-mapper-types"]...)
			allowed = append(allowed, component.Config["allowed-protocol-mappers"]...)
			state.riskyMapperTypes = append(state.riskyMapperTypes, advisoryRiskyAllowedMappers(allowed)...)
		case "trusted-hosts":
			copied := component
			state.trustedHosts = &copied
		case "default-roles":
			state.hasDefaultRoles = true
		}
	}
	if len(scopes) == 0 {
		return []*model.Finding{m.advisoryFinding(tc, realm, endpoint,
			"dcr-policies-missing-"+realm,
			"No client registration policy components are configured",
			model.Info,
			"The admin API returned no dynamic client registration policy components for realm "+realm+", so DCR mapper and trusted-domain restrictions could not be assessed. Absence of a DCR finding here is not evidence that registration is hardened.",
			"Provision the default client registration policies (recent Keycloak releases do this automatically) or remove unused dynamic client registration providers, then re-run with view-realm permission.",
			"GET components?type="+advisoryDCRPolicyType+" returned an empty component list", nil)}
	}

	scopeKeys := advisorySortedScopeKeys(scopes)
	var findings []*model.Finding

	// Missing restrictions for protocol mapper types: claim/role forgery context
	// for CVE-2026-16102 and CVE-2026-15572.
	var mapperScopeLabels []string
	var riskyTypes []string
	for _, key := range scopeKeys {
		state := scopes[key]
		if len(state.riskyMapperTypes) == 0 {
			continue
		}
		mapperScopeLabels = append(mapperScopeLabels, advisoryScopeLabel(state))
		riskyTypes = append(riskyTypes, state.riskyMapperTypes...)
	}
	riskyTypes = advisoryUniqueSorted(riskyTypes)
	if len(mapperScopeLabels) > 0 {
		severity := model.Low
		if advisoryContains(mapperScopeLabels, advisoryDCRAnonymous) {
			severity = model.Medium
		}
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"dcr-mapper-forgery-"+realm,
			"Dynamic client registration policy permits claim-forging protocol mapper types",
			severity,
			"The "+strings.Join(mapperScopeLabels, " and ")+" DCR protocol-mapper allowlist for realm "+realm+" permits mapper types that can write attacker-chosen claim names or values ("+strings.Join(riskyTypes, ", ")+"). If the dynamic client registration endpoint is reachable, a registrant can shape token claims that may not match its actual roles. This is advisory context for CVE-2026-16102 (default DCR policy role forgery via user property mappers) and CVE-2026-15572 (DCR protocol mapper type-swap policy bypass); no exploit was attempted.",
			"Remove user-property, user-attribute and hardcoded-value mapper types from the DCR protocol-mapper allowlist, restrict anonymous dynamic client registration and upgrade to a release that tightens the default DCR allowlist.",
			"scope="+strings.Join(mapperScopeLabels, ",")+"; allowed_protocol_mapper_types="+strings.Join(riskyTypes, ","),
			[]string{"CVE-2026-16102", "CVE-2026-15572"}))
	}

	// Missing restrictions for trusted hosts/domains.
	var hostScopeLabels []string
	var hostDetails []string
	for _, key := range scopeKeys {
		state := scopes[key]
		label := advisoryScopeLabel(state)
		if state.trustedHosts == nil {
			hostScopeLabels = append(hostScopeLabels, label)
			hostDetails = append(hostDetails, label+": no trusted-hosts policy component")
			continue
		}
		issues := advisoryTrustedHostIssues(*state.trustedHosts)
		if len(issues) == 0 {
			continue
		}
		hostScopeLabels = append(hostScopeLabels, label)
		hostDetails = append(hostDetails, label+": "+strings.Join(issues, "; "))
	}
	if len(hostScopeLabels) > 0 {
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"dcr-trusted-hosts-"+realm,
			"Dynamic client registration does not enforce trusted hosts/domains",
			model.Low,
			"The "+strings.Join(hostScopeLabels, " and ")+" DCR trusted-host policy for realm "+realm+" does not restrict registrations to explicit trusted hosts or domains. A permissive dynamic client registration surface widens exposure to registration-based attacks such as malicious client metadata and protocol-mapper abuse.",
			"Configure the Trusted Hosts policy with explicit trusted hosts/domains and keep 'host sending registration request must match' and 'client URIs must match' enabled; disable anonymous dynamic client registration when it is not required.",
			strings.Join(hostDetails, "; "), nil))
	}

	// Missing default-roles policy (CVE-2026-16102 role forgery context).
	var roleScopeLabels []string
	for _, key := range scopeKeys {
		if scopes[key].hasDefaultRoles {
			continue
		}
		roleScopeLabels = append(roleScopeLabels, advisoryScopeLabel(scopes[key]))
	}
	if len(roleScopeLabels) > 0 {
		severity := model.Info
		if advisoryContains(roleScopeLabels, advisoryDCRAnonymous) {
			severity = model.Low
		}
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"dcr-default-roles-"+realm,
			"Dynamic client registration default-roles policy is not configured",
			severity,
			"The "+strings.Join(roleScopeLabels, " and ")+" DCR policy set for realm "+realm+" has no default-roles policy component. Older dynamic client registration providers allowed the deprecated defaultRoles field to influence the realm-wide default-role composite (advisory context: CVE-2026-16102 role forgery through DCR-created clients).",
			"Enable the DCR 'Default Roles Disabled' policy or upgrade to a Keycloak release that provisions it by default; review the realm default role composite for unexpected client roles.",
			"scope="+strings.Join(roleScopeLabels, ",")+"; providerId=default-roles not configured",
			[]string{"CVE-2026-16102"}))
	}

	// No protocol-mapper policy at all: enforcement then depends on the server's
	// deny-all fallback, which only recent releases provide.
	var noMapperScopeLabels []string
	for _, key := range scopeKeys {
		if scopes[key].hasMapperPolicy {
			continue
		}
		noMapperScopeLabels = append(noMapperScopeLabels, advisoryScopeLabel(scopes[key]))
	}
	if len(noMapperScopeLabels) > 0 {
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"dcr-mapper-policy-missing-"+realm,
			"Dynamic client registration has no allowed-protocol-mappers policy component",
			model.Info,
			"The "+strings.Join(noMapperScopeLabels, " and ")+" DCR policy set for realm "+realm+" has no allowed-protocol-mappers component. On recent Keycloak releases the server falls back to deny-all mapper registration, but older releases may accept mapper metadata without an allowlist (advisory context: CVE-2026-15572 DCR protocol mapper type-swap policy bypass).",
			"Keep the default 'Allowed Protocol Mapper Types' policy and upgrade to a release that enforces the deny-all fallback when it is absent.",
			"scope="+strings.Join(noMapperScopeLabels, ",")+"; providerId=allowed-protocol-mappers not configured",
			[]string{"CVE-2026-15572"}))
	}
	return findings
}

// ---------------------------------------------------------------------------
// SAML / OIDC broker and identity-provider configuration
// ---------------------------------------------------------------------------

type advisoryIdentityProvider struct {
	Alias                     string            `json:"alias"`
	ProviderID                string            `json:"providerId"`
	Enabled                   bool              `json:"enabled"`
	TrustEmail                bool              `json:"trustEmail"`
	StoreToken                bool              `json:"storeToken"`
	AddReadTokenRoleOnCreate  bool              `json:"addReadTokenRoleOnCreate"`
	LinkOnly                  bool              `json:"linkOnly"`
	FirstBrokerLoginFlowAlias string            `json:"firstBrokerLoginFlowAlias"`
	Config                    map[string]string `json:"config"`
}

func (m *adminAdvisoryAudit) auditBrokers(ctx context.Context, tc *module.Context, token, realm string) []*model.Finding {
	endpoint := m.adminRealmURL(tc, realm) + "/identity-provider/instances"
	var providers []advisoryIdentityProvider
	if !m.adminGetJSON(ctx, tc, token, endpoint, &providers) {
		return nil
	}
	var findings []*model.Finding
	var automaticLink []string
	var automaticLinkDetails []string
	var disabledTokenStorage []string
	var disabledTokenStorageDetails []string
	for _, idp := range providers {
		alias := strings.TrimSpace(idp.Alias)
		if alias == "" {
			continue
		}
		providerID := strings.ToLower(strings.TrimSpace(idp.ProviderID))
		isSAML := providerID == "saml"
		isOIDC := providerID == "oidc" || providerID == "keycloak-oidc"
		validateSignature := strings.ToLower(strings.TrimSpace(idp.Config["validateSignature"]))
		if idp.Enabled && (isSAML || isOIDC) && validateSignature == "false" {
			label := "OIDC"
			var relatedCVEs []string
			evidence := "alias=" + alias + "; providerId=" + providerID + "; enabled=true; validateSignature=false"
			if isSAML {
				label = "SAML"
				relatedCVEs = []string{"CVE-2026-16443"}
				evidence += "; wantAssertionsSigned=" + advisoryOrNone(idp.Config["wantAssertionsSigned"])
			}
			findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
				"broker-signature-"+realm+"-"+alias,
				label+" broker "+alias+" does not validate incoming signatures",
				model.Medium,
				"Identity provider "+alias+" (realm "+realm+") explicitly disables signature validation (validateSignature=false). Unsigned or tampered upstream tokens/assertions can be accepted if the broker flow is reachable. Advisory context for SAML: CVE-2026-16443 (SAML broker metadata import disables response signature validation); no forged assertion was sent.",
				"Enable 'Validate Signatures' on the identity provider and configure the expected signing certificate/JWKS; for SAML also require signed assertions. Keep the broker on a current Keycloak security release.",
				evidence, relatedCVEs))
		}
		// SAML brokers without a pinned certificate and without an explicit
		// signature-validation decision depend entirely on imported metadata.
		if idp.Enabled && isSAML && validateSignature != "false" && validateSignature != "true" {
			if strings.TrimSpace(idp.Config["signingCertificate"]) == "" && strings.TrimSpace(idp.Config["certificate"]) == "" {
				findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
					"broker-metadata-"+realm+"-"+alias,
					"SAML broker "+alias+" has no pinned signing certificate",
					model.Info,
					"Identity provider "+alias+" (realm "+realm+") is a SAML broker without a pinned signing certificate and without an explicit validateSignature setting, so signature trust depends on the imported IdP metadata. Advisory context for CVE-2026-16443 (SAML broker metadata import disables response signature validation).",
					"Pin the expected IdP signing certificate and enable explicit signature validation; re-import metadata from a trusted source and review the resulting validateSignature value.",
					"alias="+alias+"; providerId=saml; enabled=true; validateSignature=(unset); signingCertificate=(empty)",
					[]string{"CVE-2026-16443"}))
			}
		}
		if idp.Enabled && (isSAML || isOIDC) && !idp.LinkOnly {
			automaticLink = append(automaticLink, alias)
			automaticLinkDetails = append(automaticLinkDetails, alias+
				" (providerId="+providerID+
				", trustEmail="+strconv.FormatBool(idp.TrustEmail)+
				", firstBrokerLoginFlowAlias="+advisoryOrNone(idp.FirstBrokerLoginFlowAlias)+")")
		}
		if !idp.Enabled && idp.StoreToken {
			disabledTokenStorage = append(disabledTokenStorage, alias)
			disabledTokenStorageDetails = append(disabledTokenStorageDetails, alias+
				" (storeToken=true, addReadTokenRoleOnCreate="+strconv.FormatBool(idp.AddReadTokenRoleOnCreate)+")")
		}
	}
	sort.Strings(automaticLink)
	sort.Strings(automaticLinkDetails)
	if len(automaticLink) > 0 {
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"broker-auto-link-"+realm,
			"Broker account linking is automatic (linkOnly is not enabled)",
			model.Low,
			"Enabled identity providers "+strings.Join(automaticLink, ", ")+" in realm "+realm+" do not set linkOnly, so broker logins may automatically link an external identity to an existing local account instead of only logging in already-linked accounts. Advisory context: CVE-2026-16442 (SAML IdP-initiated broker login bypasses the link-only restriction) and CVE-2026-92358 (cross-browser fallback proof survives account linking and unlink); no broker login or linking attempt was performed.",
			"Enable Link Only for brokers unless automatic account linking is a documented requirement; review the first-broker-login flow for automatic linking steps and enable email verification/trust policies deliberately.",
			"linkOnly=false for: "+strings.Join(automaticLinkDetails, "; "),
			[]string{"CVE-2026-16442", "CVE-2026-92358"}))
	}
	if len(disabledTokenStorage) > 0 {
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"broker-disabled-token-storage-"+realm,
			"Disabled identity provider retains broker token storage",
			model.Info,
			"Disabled identity provider(s) "+strings.Join(disabledTokenStorage, ", ")+" in realm "+realm+" keep broker token storage enabled. Tokens stored from earlier broker logins remain valid until they expire even though new logins through the disabled provider cannot start, which is easy to overlook during broker retirement.",
			"Clear the stored broker tokens or remove the retired identity provider; keep token storage disabled unless offline broker token access is required.",
			"enabled=false storeToken=true for: "+strings.Join(disabledTokenStorageDetails, "; "), nil))
	}
	return findings
}

// ---------------------------------------------------------------------------
// Client-level advisories: CIBA, PAR and UMA resource servers
// ---------------------------------------------------------------------------

type advisoryClient struct {
	ClientID                     string            `json:"clientId"`
	AuthorizationServicesEnabled bool              `json:"authorizationServicesEnabled"`
	Attributes                   map[string]string `json:"attributes"`
}

func (m *adminAdvisoryAudit) auditClientAdvisories(ctx context.Context, tc *module.Context, token, realm string, cfg *advisoryRealmConfig) []*model.Finding {
	endpoint := m.adminRealmURL(tc, realm) + "/clients?first=0&max=" + strconv.Itoa(advisoryMaxClients)
	var clients []advisoryClient
	if !m.adminGetJSON(ctx, tc, token, endpoint, &clients) {
		return nil
	}
	var cibaClients, parClients, umaClients []string
	for _, client := range clients {
		clientID := strings.TrimSpace(client.ClientID)
		if clientID == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(client.Attributes["oidc.ciba.grant.enabled"]), "true") {
			cibaClients = append(cibaClients, clientID)
		}
		if strings.EqualFold(strings.TrimSpace(client.Attributes["require.pushed.authorization.requests"]), "true") {
			parClients = append(parClients, clientID)
		}
		if client.AuthorizationServicesEnabled {
			umaClients = append(umaClients, clientID)
		}
	}
	var findings []*model.Finding
	if len(cibaClients) > 0 {
		sort.Strings(cibaClients)
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"ciba-clients-"+realm,
			"CIBA backchannel authentication is enabled on clients",
			model.Info,
			"Client(s) "+strings.Join(cibaClients, ", ")+" in realm "+realm+" enable the Client-Initiated Backchannel Authentication grant. CIBA widens the authentication surface and has had request-injection and lockout-bypass flaws. Advisory context: CVE-2026-97174 (CIBA sub parameter injection issues victim tokens); no CIBA request was sent.",
			"Disable the CIBA grant on clients that do not require it, restrict CIBA clients to confidential clients, require signed backchannel authentication requests and keep brute-force lockout enabled.",
			"clients="+strings.Join(cibaClients, ",")+"; brute_force_protected="+strconv.FormatBool(cfg.BruteForceProtected),
			[]string{"CVE-2026-97174"}))
	}
	if len(parClients) > 0 {
		sort.Strings(parClients)
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"par-clients-"+realm,
			"Clients require pushed authorization requests (PAR)",
			model.Info,
			"Client(s) "+strings.Join(parClients, ", ")+" in realm "+realm+" require pushed authorization requests. PAR hardens authorization requests but its single-use/restart handling has been patched over time. Advisory context: CVE-2026-96446 (PAR single-use bypass via the login-actions restart endpoint); no PAR request was submitted.",
			"Keep PAR-enabled clients on a current Keycloak security release and review the login-actions restart behavior after upgrades.",
			"clients="+strings.Join(parClients, ","), []string{"CVE-2026-96446"}))
	}
	if len(umaClients) > 0 {
		sort.Strings(umaClients)
		findings = append(findings, m.advisoryFinding(tc, realm, endpoint,
			"uma-clients-"+realm,
			"UMA resource servers are configured",
			model.Info,
			"Client(s) "+strings.Join(umaClients, ", ")+" in realm "+realm+" enable authorization services (UMA). Revocation correctness for UMA request-party tokens has been patched over time. Advisory context: CVE-2026-133224 (pre-revocation ID tokens can mint fresh UMA RPTs after realm not-before).",
			"Keep authorization services clients on a current Keycloak security release; after revoking sessions or bumping realm not-before, verify that existing UMA request-party tokens fail.",
			"clients="+strings.Join(umaClients, ",")+"; realm_not_before="+strconv.Itoa(cfg.NotBefore),
			[]string{"CVE-2026-133224"}))
	}
	return findings
}

// ---------------------------------------------------------------------------
// Conditional OTP / authentication flows
// ---------------------------------------------------------------------------

type advisoryAuthFlow struct {
	Alias string `json:"alias"`
}

type advisoryAuthExecution struct {
	Requirement string `json:"requirement"`
	DisplayName string `json:"displayName"`
	Alias       string `json:"alias"`
	ProviderID  string `json:"providerId"`
}

// auditConditionalOTP looks for a conditional OTP execution in the realm's
// authentication flows. Proxy-header trust for conditional OTP is server-level
// configuration (--proxy-headers/--proxy-trusted-addresses) and is not exposed by
// the read-only admin API, so only the visible flow configuration is reported.
func (m *adminAdvisoryAudit) auditConditionalOTP(ctx context.Context, tc *module.Context, token, realm string) []*model.Finding {
	flowsURL := m.adminRealmURL(tc, realm) + "/authentication/flows"
	var flows []advisoryAuthFlow
	if !m.adminGetJSON(ctx, tc, token, flowsURL, &flows) {
		return nil
	}
	inspected := 0
	for _, flow := range flows {
		alias := strings.TrimSpace(flow.Alias)
		if alias == "" {
			continue
		}
		if inspected >= advisoryMaxAuthFlows {
			break
		}
		inspected++
		executionsURL := flowsURL + "/" + url.PathEscape(alias) + "/executions"
		var executions []advisoryAuthExecution
		if !m.adminGetJSON(ctx, tc, token, executionsURL, &executions) {
			continue
		}
		for _, execution := range executions {
			label := strings.ToLower(strings.TrimSpace(execution.DisplayName + " " + execution.Alias))
			if !strings.Contains(label, "otp") || !strings.Contains(label, "conditional") {
				continue
			}
			return []*model.Finding{m.advisoryFinding(tc, realm, executionsURL,
				"otp-conditional-"+realm,
				"Conditional OTP is configured in authentication flow "+alias,
				model.Info,
				"Realm "+realm+" includes a conditional OTP execution in authentication flow "+alias+". Conditional OTP decisions can be influenced by credential type, skip states and proxy headers; advisory context: CVE-2026-96445 (conditional OTP trusts skip headers on untrusted proxy paths) and CVE-2026-114438 (update user locale bypasses required OTP enrollment). No authentication attempt was made.",
				"Configure trusted proxy headers/addresses explicitly at the server level so clients cannot spoof the headers conditional OTP relies on, require OTP enrollment for sensitive users, and stay on a current Keycloak security release.",
				"flow="+alias+"; execution="+advisoryOrNone(execution.DisplayName)+"; alias="+advisoryOrNone(execution.Alias)+"; requirement="+advisoryOrNone(execution.Requirement)+"; providerId="+advisoryOrNone(execution.ProviderID),
				[]string{"CVE-2026-96445", "CVE-2026-114438"})}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Organizations and fine-grained admin permissions
// ---------------------------------------------------------------------------

func (m *adminAdvisoryAudit) auditRealmAdvisories(tc *module.Context, realm string, cfg *advisoryRealmConfig) []*model.Finding {
	if cfg.AdminPermissionsEnabled == nil || !*cfg.AdminPermissionsEnabled {
		return nil
	}
	evidence := "adminPermissionsEnabled=true"
	if cfg.AdminPermissionsClient != nil && strings.TrimSpace(cfg.AdminPermissionsClient.ClientID) != "" {
		evidence += "; adminPermissionsClient=" + cfg.AdminPermissionsClient.ClientID
	}
	return []*model.Finding{m.advisoryFinding(tc, realm, m.adminRealmURL(tc, realm),
		"fgap-enabled-"+realm,
		"Fine-grained admin permissions (FGAP v2) are enabled",
		model.Info,
		"Realm "+realm+" has adminPermissionsEnabled=true (fine-grained admin permissions v2). FGAPv2 changes how delegated administration is evaluated and has had privilege-escalation flaws. Advisory context: CVE-2026-9099 (group-admin escalation to realm-admin); the flag alone is not a vulnerability, but the permission graph should be reviewed.",
		"Review group hierarchies and realm-admin role assignments that delegate FGAPv2 permissions, remove unnecessary administrative group nesting and keep the deployment on a current Keycloak security release.",
		evidence, []string{"CVE-2026-9099"})}
}

type advisoryOrganization struct {
	Enabled bool `json:"enabled"`
	Domains []struct {
		Name     string `json:"name"`
		Verified bool   `json:"verified"`
	} `json:"domains"`
	IdentityProviders []struct {
		Alias string `json:"alias"`
	} `json:"identityProviders"`
}

func (m *adminAdvisoryAudit) auditOrganizations(ctx context.Context, tc *module.Context, token, realm string, cfg *advisoryRealmConfig) []*model.Finding {
	endpoint := m.adminRealmURL(tc, realm)
	evidence := "organizationsEnabled=true"
	listEndpoint := endpoint + "/organizations?first=0&max=" + strconv.Itoa(advisoryMaxOrgs)
	var organizations []advisoryOrganization
	if m.adminGetJSON(ctx, tc, token, listEndpoint, &organizations) {
		enabled, domainBound, linkedProviders := 0, 0, 0
		for _, organization := range organizations {
			if organization.Enabled {
				enabled++
			}
			if len(organization.Domains) > 0 {
				domainBound++
			}
			linkedProviders += len(organization.IdentityProviders)
		}
		evidence += fmt.Sprintf("; organizations=%d enabled=%d domain_bound=%d linked_identity_providers=%d",
			len(organizations), enabled, domainBound, linkedProviders)
	} else {
		evidence += "; organization list not readable with this token"
	}
	evidence += fmt.Sprintf("; registrationAllowed=%t verifyEmail=%t loginWithEmailAllowed=%t duplicateEmailsAllowed=%t",
		cfg.RegistrationAllowed, cfg.VerifyEmail, cfg.LoginWithEmailAllowed, cfg.DuplicateEmailsAllowed)
	return []*model.Finding{m.advisoryFinding(tc, realm, listEndpoint,
		"organizations-enabled-"+realm,
		"Organizations are enabled",
		model.Info,
		"Realm "+realm+" enables the Organizations feature. Organization membership and invitation-based onboarding add identity-linking paths that should be reviewed: invitation links are issued for a client, organization domains drive membership validation, and organization-linked identity providers can create or link users. This is inventory context; no misconfiguration is claimed from the flag alone.",
		"Review organization domains and enabled members, use a dedicated invitation client with an exact redirect URI, require verified email for invitations, and remove unused organization-linked identity providers.",
		evidence, nil)}
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

type advisoryRealmConfig struct {
	NotBefore               int   `json:"notBefore"`
	RegistrationAllowed     bool  `json:"registrationAllowed"`
	VerifyEmail             bool  `json:"verifyEmail"`
	LoginWithEmailAllowed   bool  `json:"loginWithEmailAllowed"`
	DuplicateEmailsAllowed  bool  `json:"duplicateEmailsAllowed"`
	BruteForceProtected     bool  `json:"bruteForceProtected"`
	OrganizationsEnabled    *bool `json:"organizationsEnabled"`
	AdminPermissionsEnabled *bool `json:"adminPermissionsEnabled"`
	AdminPermissionsClient  *struct {
		ClientID string `json:"clientId"`
	} `json:"adminPermissionsClient"`
}

func advisoryRiskyAllowedMappers(allowed []string) []string {
	var out []string
	for _, raw := range allowed {
		mapper := strings.ToLower(strings.TrimSpace(raw))
		for _, risky := range advisoryRiskyMapperTypes {
			if mapper == risky {
				out = append(out, mapper)
			}
		}
	}
	return out
}

func advisoryTrustedHostIssues(component advisoryComponent) []string {
	var issues []string
	if !strings.EqualFold(advisoryConfigValue(component.Config, "host-sending-registration-request-must-match"), "true") {
		issues = append(issues, "host-sending-registration-request-must-match is not true")
	}
	if !strings.EqualFold(advisoryConfigValue(component.Config, "client-uris-must-match"), "true") {
		issues = append(issues, "client-uris-must-match is not true")
	}
	for _, host := range component.Config["trusted-hosts"] {
		if strings.Contains(host, "*") {
			issues = append(issues, "trusted-hosts contains wildcard "+host)
		}
	}
	return issues
}

func advisoryConfigValue(config map[string][]string, key string) string {
	if values := config[key]; len(values) > 0 {
		return strings.TrimSpace(values[0])
	}
	return ""
}

func advisoryScopeLabel(state *advisoryDCRScope) string {
	if state != nil && state.anonymous {
		return advisoryDCRAnonymous
	}
	return advisoryDCRAuthenticated
}

func advisorySortedScopeKeys(scopes map[string]*advisoryDCRScope) []string {
	keys := make([]string, 0, len(scopes))
	for key := range scopes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func advisoryUniqueSorted(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func advisoryContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func advisoryOrNone(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "(unset)"
	}
	return value
}

func advisorySlug(raw string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case r == '-' || r == '_':
			b.WriteRune(r)
			lastDash = false
		default:
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}
