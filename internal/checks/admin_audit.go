package checks

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// adminConfigAudit inspects realm and client settings through the Keycloak
// Admin REST API when an admin token is available. Read-only.
type adminConfigAudit struct{ module.Base }

func (m *adminConfigAudit) Info() module.Info {
	return module.Info{
		ID:          "core-authenticated-config-audit",
		Name:        "Authenticated realm and client configuration audit",
		Description: "With an admin token, reads realm security settings and OIDC/SAML client definitions from the Keycloak Admin REST API and reports risky configuration (brute force, password policy, SSL, redirect/web-origin hygiene, grant types, PKCE, scopes, logout and SAML signature settings).",
		Severity:    model.High,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "admin", "config", "clients", "authenticated", "saml"},
		References:  []string{"https://www.keycloak.org/docs-api/latest/rest-api/index.html"},
		Remediation: "Apply the per-finding remediation from realm/client settings; prefer authorization code + PKCE, exact redirect URIs, signed SAML responses and strong password/brute-force policies.",
		Source:      "native",
	}
}

type adminRealmConfig struct {
	Realm                            string          `json:"realm"`
	BruteForceProtected              bool            `json:"bruteForceProtected"`
	SSLRequired                      string          `json:"sslRequired"`
	PasswordPolicy                   string          `json:"passwordPolicy"`
	DefaultSignatureAlgorithm        string          `json:"defaultSignatureAlgorithm"`
	AccessTokenLifespan              int             `json:"accessTokenLifespan"`
	SSOSessionMaxLifespan            int             `json:"ssoSessionMaxLifespan"`
	RevokeRefreshToken               bool            `json:"revokeRefreshToken"`
	RefreshTokenMaxReuse             int             `json:"refreshTokenMaxReuse"`
	OfflineSessionMaxLifespanEnabled bool            `json:"offlineSessionMaxLifespanEnabled"`
	OfflineSessionMaxLifespan        int             `json:"offlineSessionMaxLifespan"`
	ClientPolicies                   json.RawMessage `json:"clientPolicies"`
	ClientProfiles                   json.RawMessage `json:"clientProfiles"`
}

type adminClient struct {
	ClientID                  string            `json:"clientId"`
	Protocol                  string            `json:"protocol"`
	PublicClient              bool              `json:"publicClient"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	BearerOnly                bool              `json:"bearerOnly"`
	ConsentRequired           bool              `json:"consentRequired"`
	FullScopeAllowed          bool              `json:"fullScopeAllowed"`
	RedirectURIs              []string          `json:"redirectUris"`
	WebOrigins                []string          `json:"webOrigins"`
	DefaultClientScopes       []string          `json:"defaultClientScopes"`
	Attributes                map[string]string `json:"attributes"`
	Secret                    string            `json:"secret"`
}

var (
	passwordLengthRe = regexp.MustCompile(`(?i)(?:^|\s)length((\d+))`)
)

var defaultClients = map[string]bool{
	"account": true, "account-console": true, "admin-cli": true,
	"security-admin-console": true, "broker": true, "realm-management": true,
	"master-realm": true,
}

func (m *adminConfigAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	token := strings.TrimSpace(tc.Target.AdminToken)
	if token == "" {
		return nil, nil
	}
	adminBase := strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms"
	var findings []*model.Finding
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 5 {
		realms = realms[:5]
	}
	for _, realm := range realms {
		realmURL := adminBase + "/" + url.PathEscape(realm)
		raw, ok := m.getRaw(ctx, tc, token, realmURL)
		if !ok {
			findings = append(findings, m.finding(tc, "inconclusive-"+realm,
				"Authenticated configuration audit could not read realm "+realm, model.Info,
				"The admin token was supplied, but GET /admin/realms/"+realm+" did not return HTTP 200. Absence of audit findings for this realm is not evidence of a clean configuration.",
				"Verify that the supplied credentials have an admin role and that the admin REST API is reachable; re-run the audit with a valid admin token.",
				realm, realmURL, "admin API GET did not return 200 (token may lack an admin role)"))
			continue
		}
		var cfg adminRealmConfig
		if json.Unmarshal(raw, &cfg) != nil {
			continue
		}
		coverage := policyCoverage(string(raw))
		addRealm := func(suffix, name string, severity model.Severity, description, remediation, evidence string) {
			findings = append(findings, m.finding(tc, suffix, name, severity, description, remediation, realm, realmURL, evidence))
		}
		if !cfg.BruteForceProtected {
			addRealm("brute-force", "Brute-force protection is disabled", model.Low,
				"Realm "+realm+" has bruteForceProtected=false; password guessing and lockout detection are not enforced by Keycloak.",
				"Enable brute-force detection (Realm Settings > Security defenses > Brute force detection) and tune lockout thresholds.", "bruteForceProtected=false")
		}
		if strings.EqualFold(cfg.SSLRequired, "none") {
			addRealm("ssl", "Realm does not require HTTPS", model.Low,
				"Realm "+realm+" has sslRequired=none, so credentials and tokens can be sent over plaintext HTTP.",
				"Set SSL requirement to external or all in Realm Settings > Require SSL.", "sslRequired=none")
		}
		if minLen, ok := passwordMinLength(cfg.PasswordPolicy); !ok || minLen < 8 {
			severity := model.Low
			if !ok {
				severity = model.Medium
			}
			addRealm("password-policy", "Weak or missing password policy", severity,
				"Realm "+realm+" does not enforce a strong password policy (minimum length, complexity, history).",
				"Configure a password policy with length(12+), digits, lowerCase, upperCase, specialChars and passwordHistory.",
				"passwordPolicy="+quoteOrEmpty(cfg.PasswordPolicy))
		}

		// JWT / token lifecycle hardening.
		if alg := strings.TrimSpace(cfg.DefaultSignatureAlgorithm); alg != "" {
			lowerAlg := strings.ToLower(alg)
			if lowerAlg == "none" || strings.HasPrefix(lowerAlg, "hs") {
				addRealm("jwt-symmetric-signing", "Realm default JWT signing algorithm is symmetric or none", model.High,
					"Realm "+realm+" signs tokens with "+alg+"; symmetric algorithms make every verifier a potential forger and none disables signature validation entirely.",
					"Use an asymmetric default signature algorithm such as RS256, PS256 or ES256 and rotate realm keys.", "defaultSignatureAlgorithm="+alg)
			}
		}
		if cfg.AccessTokenLifespan > 3600 {
			addRealm("jwt-long-access-token", "Access tokens live longer than one hour", model.Low,
				"Realm "+realm+" issues access tokens valid for "+itoa(cfg.AccessTokenLifespan)+" seconds; long-lived bearer tokens enlarge the replay window.",
				"Reduce access token lifespan (typically 300-900 seconds) and use refresh tokens.", "accessTokenLifespan="+itoa(cfg.AccessTokenLifespan))
		}
		if cfg.SSOSessionMaxLifespan > 36000 {
			addRealm("jwt-long-sso-session", "SSO sessions live longer than ten hours", model.Low,
				"Realm "+realm+" allows SSO sessions of "+itoa(cfg.SSOSessionMaxLifespan)+" seconds, keeping stolen browser sessions alive for a long time.",
				"Shorten SSO session idle/max lifespans.", "ssoSessionMaxLifespan="+itoa(cfg.SSOSessionMaxLifespan))
		}
		if !cfg.RevokeRefreshToken {
			addRealm("jwt-refresh-not-rotated", "Refresh token rotation is not enforced", model.Low,
				"Realm "+realm+" has revokeRefreshToken=false, so refresh tokens can be replayed after rotation and stolen refresh tokens remain useful.",
				"Enable Revoke Refresh Token and set refreshTokenMaxReuse=0.", "revokeRefreshToken=false")
		}
		if cfg.RefreshTokenMaxReuse > 1 {
			addRealm("jwt-refresh-reuse", "Refresh tokens may be reused more than once", model.Low,
				"Realm "+realm+" allows a refresh token to be used "+itoa(cfg.RefreshTokenMaxReuse)+" times, weakening rotation-based theft detection.",
				"Set Refresh Token Max Reuse to 0.", "refreshTokenMaxReuse="+itoa(cfg.RefreshTokenMaxReuse))
		}
		if cfg.OfflineSessionMaxLifespanEnabled && cfg.OfflineSessionMaxLifespan > 30*24*3600 {
			addRealm("jwt-long-offline", "Offline sessions are valid for more than 30 days", model.Low,
				"Realm "+realm+" enables offline sessions with a lifespan of "+itoa(cfg.OfflineSessionMaxLifespan)+" seconds; offline tokens remain valid without user presence.",
				"Reduce offline session max lifespan and require consent for offline access.", "offlineSessionMaxLifespan="+itoa(cfg.OfflineSessionMaxLifespan))
		}
		m.auditRealmKeys(ctx, tc, token, realm, realmURL, &findings)
		m.auditIdentityProviders(ctx, tc, token, realm, realmURL, &findings)

		clientsURL := realmURL + "/clients?first=0&max=200"
		var clients []adminClient
		if rawClients, ok := m.getRaw(ctx, tc, token, clientsURL); ok {
			if err := json.Unmarshal(rawClients, &clients); err != nil {
				addRealm("inconclusive-clients-"+realm, "Authenticated audit could not parse client configuration for realm "+realm, model.Info,
					"The admin API returned a client list that could not be decoded; absence of client findings is not evidence of a clean configuration.",
					"Check the Keycloak version/API compatibility and re-run the audit.", "clients endpoint returned non-JSON or an unexpected shape")
				continue
			}
		} else {
			addRealm("inconclusive-clients-"+realm, "Authenticated audit could not read client configuration for realm "+realm, model.Info,
				"The admin token was supplied, but the client list endpoint did not return HTTP 200. Absence of client findings is not evidence of a clean configuration.",
				"Verify admin permissions and API reachability; re-run with a valid admin token.", "clients endpoint GET did not return 200")
		}
		for _, client := range clients {
			if strings.TrimSpace(client.Secret) != "" {
				f := m.finding(tc, "client-secret-leak-"+realm+"-"+client.ClientID,
					"Admin API returns raw client secret for client "+client.ClientID, model.High,
					"The client list endpoint returned a raw client secret. Keycloak issue #49220: any admin with view-clients can read secrets for all confidential clients, enabling impersonation via client_credentials.",
					"Upgrade to a Keycloak release that strips secrets from client GET responses, restrict view-clients to trusted admins and rotate exposed client secrets.",
					realm, clientsURL+"&clientId="+url.QueryEscape(client.ClientID), "client representation contains a non-empty secret")
				findings = append(findings, f)
			}
			m.auditClient(tc, realm, clientsURL, client, coverage, &findings)
			if len(findings) > 120 {
				return findings, nil
			}
		}
	}
	return filterUniqueAdminFindings(tc, findings), nil
}

// filterUniqueAdminFindings drops checks that are covered by the kcwarden
// modules in a live scan. The unique JWT/key/secret/SSL/IdP-CVE checks remain.
func filterUniqueAdminFindings(tc *module.Context, findings []*model.Finding) []*model.Finding {
	if tc == nil || tc.Target == nil || tc.Target.Metadata("kcwarden_modules_selected") != "1" {
		return findings
	}
	out := findings[:0]
	for _, finding := range findings {
		if finding == nil {
			continue
		}
		id := finding.ID
		keep := strings.Contains(id, "ssl") ||
			strings.Contains(id, "client-secret-leak") ||
			strings.Contains(id, "inconclusive") ||
			strings.Contains(id, "jwt-bearer-alg-confusion") ||
			strings.Contains(id, "jwt-weak-realm-key") ||
			strings.Contains(id, "jwt-symmetric-realm-key") ||
			strings.Contains(id, "jwt-expired-realm-key") ||
			strings.Contains(id, "jwt-symmetric-signing")
		if keep {
			out = append(out, finding)
		}
	}
	return out
}

func (m *adminConfigAudit) auditClient(tc *module.Context, realm, clientsURL string, client adminClient, coverage map[string]bool, findings *[]*model.Finding) {
	endpoint := clientsURL + "&clientId=" + url.QueryEscape(client.ClientID)
	add := func(suffix, name string, severity model.Severity, description, remediation, evidence string) {
		*findings = append(*findings, m.finding(tc, suffix+"-"+realm+"-"+client.ClientID, name, severity, description, remediation, realm, endpoint, evidence))
	}
	builtIn := defaultClients[client.ClientID]
	clientKind := "client"
	if client.PublicClient {
		clientKind = "public client"
	}
	_ = clientKind
	// Redirect URI hygiene.
	if client.StandardFlowEnabled && len(client.RedirectURIs) == 0 && strings.EqualFold(client.Protocol, "openid-connect") && !client.BearerOnly {
		add("redirect-missing", "Standard flow enabled but no redirect URIs on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" has Standard Flow enabled but no registered redirect URIs, so login cannot complete and configuration drift is likely.",
			"Register exact HTTPS redirect URIs and disable Standard Flow if the client is service-account only.", "redirectUris is empty")
	}
	for _, redirectURI := range client.RedirectURIs {
		m.auditRedirectURI(add, coverage, builtIn, client, redirectURI)
	}
	m.auditPostLogout(add, client)
	// Web origins.
	for _, origin := range client.WebOrigins {
		trimmed := strings.TrimSpace(origin)
		switch {
		case trimmed == "*":
			severity := model.Medium
			if client.PublicClient {
				severity = model.High
			}
			severity = downgrade(severity, coverage["redirect"])
			add("web-origin-wildcard", "Wildcard web origin on client "+client.ClientID, severity,
				"Client "+client.ClientID+" allows every web origin (webOrigins=[*]); any website can make cross-origin token requests for this client.",
				"Restrict Web Origins to the known application origins.", "webOrigins=[*]")
		case trimmed == "+":
			add("web-origin-plus", "Web origin inherits redirect URIs on client "+client.ClientID, model.Low,
				"Client "+client.ClientID+" uses the '+' web origin, which inherits all registered redirect URIs; a weak redirect URI becomes a weak origin.",
				"Replace '+' with an explicit allowlist of origins.", "webOrigins=[+]")
		case strings.HasPrefix(strings.ToLower(trimmed), "http://") && !isLoopbackURL(trimmed):
			add("web-origin-http", "Plaintext HTTP web origin on client "+client.ClientID, model.Medium,
				"Client "+client.ClientID+" allows a non-loopback HTTP origin, so tokens can be requested from an insecure origin.",
				"Use HTTPS origins only.", "webOrigins contains "+trimmed)
		}
	}
	// Flows.
	if client.ImplicitFlowEnabled {
		severity := model.High
		severity = downgrade(severity, coverage["implicit"])
		add("flow-implicit", "Implicit flow is enabled on client "+client.ClientID, severity,
			"Client "+client.ClientID+" uses the deprecated OAuth implicit flow; access tokens are exposed in the browser URL fragment and cannot use PKCE.",
			"Disable Implicit Flow and use authorization code + PKCE.", "implicitFlowEnabled=true")
	}
	if client.DirectAccessGrantsEnabled && !builtIn {
		severity := model.High
		severity = downgrade(severity, coverage["ropc"])
		add("flow-direct-access", "Direct access grants (password grant) enabled on client "+client.ClientID, severity,
			"Client "+client.ClientID+" permits the resource owner password grant (ROPC), exposing credentials directly to clients and enabling password guessing without the browser flow.",
			"Disable Direct Access Grants and use authorization code + PKCE.", "directAccessGrantsEnabled=true")
	}
	if attrTrue(client, "oauth2.device.authorization.grant.enabled") {
		add("flow-device", "Device authorization grant enabled on client "+client.ClientID, model.Medium,
			"Client "+client.ClientID+" allows the OAuth 2.0 device flow, which is often phishing- and brute-force-friendly.",
			"Disable the device grant unless the client genuinely runs on constrained devices.", "oauth2.device.authorization.grant.enabled=true")
	}
	if attrTrue(client, "oidc.ciba.grant.enabled") {
		add("flow-ciba", "CIBA grant enabled on client "+client.ClientID, model.Medium,
			"Client "+client.ClientID+" allows CIBA (backchannel authentication), widening the authentication surface.",
			"Disable CIBA unless required.", "oidc.ciba.grant.enabled=true")
	}
	if attrTrue(client, "standard.token.exchange.enabled") {
		add("flow-token-exchange", "Standard token exchange enabled on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" can exchange tokens for other tokens, which can broaden lateral access.",
			"Disable token exchange unless explicitly needed.", "standard.token.exchange.enabled=true")
	}
	if client.PublicClient && client.ServiceAccountsEnabled {
		add("flow-service-account-public", "Service account enabled on a public client "+client.ClientID, model.Medium,
			"Public client "+client.ClientID+" has a service account; public clients cannot keep secrets and should not hold service-account roles.",
			"Make the client confidential or remove its service account.", "publicClient=true serviceAccountsEnabled=true")
	} else if !client.PublicClient && client.ServiceAccountsEnabled && client.StandardFlowEnabled && !builtIn {
		add("flow-service-account-mixed", "Client "+client.ClientID+" combines interactive login and service account", model.Low,
			"Client "+client.ClientID+" both signs users in and acts as a service account, concentrating privileges.",
			"Split user-facing and machine-to-machine clients.", "serviceAccountsEnabled=true standardFlowEnabled=true")
	}
	// Client authentication / PKCE.
	if client.PublicClient && client.StandardFlowEnabled && !builtIn {
		pkce := strings.TrimSpace(strings.ToLower(client.Attributes["pkce.code.challenge.method"]))
		switch pkce {
		case "":
			severity := model.High
			severity = downgrade(severity, coverage["pkce"])
			add("auth-no-pkce", "PKCE is not enforced on public client "+client.ClientID, severity,
				"Public client "+client.ClientID+" does not require a PKCE code challenge; intercepted authorization codes can be redeemed.",
				"Set Advanced Settings > Proof Key for Code Exchange Code Challenge Method to S256.", "pkce.code.challenge.method is empty")
		case "plain":
			add("auth-pkce-plain", "PKCE uses the 'plain' method on client "+client.ClientID, model.Medium,
				"Public client "+client.ClientID+" allows PKCE plain; the verifier is exposed and interception protection is weak.",
				"Require S256 instead of plain.", "pkce.code.challenge.method=plain")
		}
	}
	// Scopes.
	if client.FullScopeAllowed && !builtIn {
		add("scopes-full-scope", "Full scope allowed on client "+client.ClientID, model.Medium,
			"Client "+client.ClientID+" has Full Scope Allowed on, so every realm role and client scope can end up in its tokens.",
			"Disable Full Scope Allowed and assign explicit scopes/roles.", "fullScopeAllowed=true")
	}
	for _, scope := range client.DefaultClientScopes {
		switch strings.ToLower(strings.TrimSpace(scope)) {
		case "offline_access":
			severity := model.Medium
			if client.ConsentRequired {
				severity = model.Low
			}
			add("scopes-offline-default", "offline_access is a default client scope on client "+client.ClientID, severity,
				"Client "+client.ClientID+" grants long-lived offline tokens by default"+func() string {
					if !client.ConsentRequired {
						return " without explicit user consent"
					}
					return ""
				}()+".",
				"Remove offline_access from default client scopes and require consent for offline tokens.", "defaultClientScopes contains offline_access")
		case "microprofile-jwt":
			add("scopes-microprofile-default", "microprofile-jwt is a default client scope on client "+client.ClientID, model.Info,
				"Client "+client.ClientID+" includes the microprofile-jwt scope by default, adding token claims that are usually unnecessary.",
				"Remove unused default scopes.", "defaultClientScopes contains microprofile-jwt")
		}
	}
	// Logout.
	frontURL := client.Attributes["frontchannel.logout.url"]
	backURL := client.Attributes["backchannel.logout.url"]
	if strings.HasPrefix(strings.ToLower(frontURL), "http://") || strings.HasPrefix(strings.ToLower(backURL), "http://") {
		add("logout-http", "Logout URL uses plaintext HTTP on client "+client.ClientID, model.Medium,
			"Client "+client.ClientID+" configures a logout or backchannel URL over HTTP, leaking session/token data in transit.",
			"Use HTTPS logout URLs.", "frontchannel="+frontURL+" backchannel="+backURL)
	}
	if frontURL != "" && backURL == "" {
		add("logout-front-no-url", "Front-channel logout configured without backchannel URL on client "+client.ClientID, model.Info,
			"Client "+client.ClientID+" enables front-channel logout but has no backchannel URL; logout is incomplete when the browser is gone.",
			"Configure backchannel logout or remove front-channel logout.", "frontchannel.logout.url="+frontURL)
	}
	// SAML hardening.
	if strings.EqualFold(client.Protocol, "saml") {
		m.auditSAMLClient(add, client)
	}
}

func (m *adminConfigAudit) auditRedirectURI(add func(string, string, model.Severity, string, string, string), coverage map[string]bool, builtIn bool, client adminClient, redirectURI string) {
	lower := strings.ToLower(strings.TrimSpace(redirectURI))
	baseSeverity := model.High
	if builtIn {
		baseSeverity = model.Low
	}
	switch {
	case redirectURI == "*" || lower == "*" || strings.Contains(lower, "://*"):
		severity := model.Critical
		if coverage["redirect"] {
			severity = model.Medium
		}
		add("redirect-wildcard-all", "Redirect URI allows an arbitrary host on client "+client.ClientID, severity,
			"Client "+client.ClientID+" registers a redirect URI that matches every host ("+redirectURI+"); authorization codes can be redirected to an attacker.",
			"Replace wildcard redirect URIs with exact HTTPS URLs.", "redirectUris contains "+redirectURI)
	case strings.Contains(lower, "http://") && !isLoopbackURL(lower):
		severity := baseSeverity
		if coverage["redirect"] {
			severity = model.Medium
		}
		add("redirect-http", "Plaintext HTTP redirect URI on client "+client.ClientID, severity,
			"Client "+client.ClientID+" registers an HTTP redirect URI ("+redirectURI+"); codes can be exposed on the network.",
			"Use HTTPS redirect URIs only.", "redirectUris contains "+redirectURI)
	case isLoopbackURL(lower):
		add("redirect-loopback", "Loopback redirect URI on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" registers a localhost/loopback redirect URI ("+redirectURI+"); this enables local development but is also abusable by local apps.",
			"Remove loopback redirect URIs from production clients.", "redirectUris contains "+redirectURI)
	default:
		parsed, err := url.Parse(redirectURI)
		if err != nil {
			return
		}
		if parsed.Hostname() == "*" || strings.HasPrefix(parsed.Hostname(), "*.") {
			add("redirect-wildcard-host", "Subdomain wildcard redirect URI on client "+client.ClientID, model.Low,
				"Client "+client.ClientID+" uses a subdomain wildcard ("+redirectURI+"); Keycloak wildcard matching is path-based, so this entry may not behave as intended.",
				"Use explicit HTTPS redirect URIs.", "redirectUris contains "+redirectURI)
			return
		}
		path := parsed.Path
		if path == "*" || strings.HasSuffix(path, "/*") {
			severity := model.Medium
			if path == "*" {
				severity = baseSeverity
			}
			if coverage["redirect"] {
				severity = model.Low
			}
			add("redirect-wildcard-path", "Path wildcard redirect URI on client "+client.ClientID, severity,
				"Client "+client.ClientID+" registers a path wildcard ("+redirectURI+"); any path under that host can receive authorization codes.",
				"Register exact callback paths.", "redirectUris contains "+redirectURI)
		}
	}
}

func (m *adminConfigAudit) auditPostLogout(add func(string, string, model.Severity, string, string, string), client adminClient) {
	raw := strings.TrimSpace(client.Attributes["post.logout.redirect.uris"])
	if raw == "" {
		return
	}
	for _, entry := range strings.Split(raw, "##") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if entry == "*" || strings.Contains(entry, "://*") {
			add("logout-post-wildcard", "Post-logout redirect URI allows arbitrary host on client "+client.ClientID, model.Medium,
				"Client "+client.ClientID+" permits a wildcard post-logout redirect ("+entry+"), enabling redirects after logout.",
				"Replace post-logout wildcards with exact HTTPS URLs.", "post.logout.redirect.uris="+raw)
			return
		}
	}
}

func (m *adminConfigAudit) auditSAMLClient(add func(string, string, model.Severity, string, string, string), client adminClient) {
	if attrFalse(client, "saml.server.signature") && attrFalse(client, "saml.assertion.signature") {
		add("saml-unsigned", "SAML responses and assertions are unsigned on client "+client.ClientID, model.Critical,
			"Client "+client.ClientID+" disables signing of both the SAML response and assertions, so SAML assertions can be forged.",
			"Require SAML server and assertion signatures.", "saml.server.signature=false saml.assertion.signature=false")
	}
	if attrFalse(client, "saml.assertion.signature") {
		add("saml-assertion-unsigned", "SAML assertions are not signed on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" does not sign individual SAML assertions.",
			"Enable assertion signing.", "saml.assertion.signature=false")
	}
	if attrFalse(client, "saml.client.signature") {
		add("saml-client-signature-off", "SAML client signature not required on client "+client.ClientID, model.Medium,
			"Client "+client.ClientID+" does not require signed SAML client requests.",
			"Require client signature.", "saml.client.signature=false")
	}
	if attrFalse(client, "saml.encrypt") {
		add("saml-not-encrypted", "SAML assertions are not encrypted on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" does not encrypt SAML assertions.",
			"Enable SAML encryption where the SP supports it.", "saml.encrypt=false")
	}
	alg := strings.ToLower(strings.TrimSpace(client.Attributes["saml.signature.algorithm"]))
	if strings.Contains(alg, "sha1") || strings.Contains(alg, "rsa-sha1") {
		add("saml-sha1", "SAML signature algorithm uses SHA-1 on client "+client.ClientID, model.Medium,
			"Client "+client.ClientID+" uses a SHA-1 SAML signature algorithm ("+alg+"), which is deprecated and collision-prone.",
			"Use RSA-SHA256 or ECDSA-SHA256.", "saml.signature.algorithm="+alg)
	}
	acs := strings.TrimSpace(client.Attributes["saml_assertion_consumer_url_post"])
	if strings.HasPrefix(strings.ToLower(acs), "http://") {
		add("saml-acs-http", "SAML assertion consumer service uses HTTP on client "+client.ClientID, model.High,
			"Client "+client.ClientID+" posts SAML assertions to a plaintext HTTP ACS URL ("+acs+").",
			"Use an HTTPS ACS URL.", "saml_assertion_consumer_url_post="+acs)
	}
	if acs == "" && len(client.RedirectURIs) == 0 {
		add("saml-acs-missing", "SAML client has no ACS URL and no redirect URIs on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" cannot complete SAML or OIDC login and is likely stale configuration.",
			"Remove the unused client or register a valid ACS/redirect URI.", "ACS empty and redirectUris empty")
	}
	if attrTrue(client, "saml.allow.ecp.flow") {
		add("saml-ecp", "SAML ECP flow is allowed on client "+client.ClientID, model.Low,
			"Client "+client.ClientID+" allows the SAML ECP profile, which can be abused for credential attacks.",
			"Disable ECP unless explicitly needed.", "saml.allow.ecp.flow=true")
	}
	if strings.TrimSpace(client.Attributes["saml_idp_initiated_sso_url_name"]) != "" {
		add("saml-idp-initiated", "IdP-initiated SSO is enabled on client "+client.ClientID, model.Info,
			"Client "+client.ClientID+" accepts unsolicited IdP-initiated SAML responses, which can be replayed or confused.",
			"Disable IdP-initiated SSO if the SP can initiate login.", "saml_idp_initiated_sso_url_name is set")
	}
	if attrFalse(client, "saml_force_name_id_format") {
		add("saml-nameid-not-forced", "SAML NameID format is not forced on client "+client.ClientID, model.Info,
			"Client "+client.ClientID+" does not force a NameID format, allowing format confusion between SP and IdP.",
			"Force a NameID format.", "saml_force_name_id_format=false")
	}
}

func (m *adminConfigAudit) getRaw(ctx context.Context, tc *module.Context, token, endpoint string) ([]byte, bool) {
	resp, err := tc.HTTP.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+token),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != 200 {
		return nil, false
	}
	return resp.Body, true
}

func (m *adminConfigAudit) finding(tc *module.Context, suffix, name string, severity model.Severity, description, remediation, realm, endpoint, evidence string) *model.Finding {
	info := m.Info()
	f := tc.NewFinding(info)
	f.ID = info.ID + "-" + sanitizeID(suffix)
	f.Name = name
	f.Severity = severity
	f.Realm = realm
	f.Endpoint = endpoint
	f.Confidence = model.Certain
	f.Description = description
	f.Remediation = remediation
	f.Evidence = evidence
	return f
}

func policyCoverage(raw string) map[string]bool {
	return map[string]bool{
		"implicit": strings.Contains(raw, "reject-implicit-grant"),
		"ropc":     strings.Contains(raw, "reject-ropc-grant"),
		"redirect": strings.Contains(raw, "secure-redirect-uris-enforcer"),
		"pkce":     strings.Contains(raw, "pkce-enforcer"),
	}
}

func downgrade(severity model.Severity, covered bool) model.Severity {
	if !covered {
		return severity
	}
	switch severity {
	case model.Critical:
		return model.Medium
	case model.High:
		return model.Low
	case model.Medium:
		return model.Low
	default:
		return severity
	}
}

func passwordMinLength(policy string) (int, bool) {
	matches := passwordLengthRe.FindStringSubmatch(policy)
	if len(matches) != 2 {
		return 0, false
	}
	n, err := strconv.Atoi(matches[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

func attrTrue(client adminClient, key string) bool {
	return strings.EqualFold(strings.TrimSpace(client.Attributes[key]), "true")
}

func attrFalse(client adminClient, key string) bool {
	return strings.EqualFold(strings.TrimSpace(client.Attributes[key]), "false")
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}

func sanitizeID(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := b.String()
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	return strings.Trim(out, "-")
}

func quoteOrEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(empty)"
	}
	return s
}

var cve202611800Fix = version.MustParse("26.6.4")

type adminRealmKey struct {
	ProviderID  string `json:"providerId"`
	Algorithm   string `json:"algorithm"`
	Size        int    `json:"size"`
	Active      bool   `json:"active"`
	Kid         string `json:"kid"`
	Certificate string `json:"certificate"`
}

func (m *adminConfigAudit) auditRealmKeys(ctx context.Context, tc *module.Context, token, realm, realmURL string, findings *[]*model.Finding) {
	keysURL := realmURL + "/keys"
	var doc struct {
		Keys []adminRealmKey `json:"keys"`
	}
	raw, ok := m.getRaw(ctx, tc, token, keysURL)
	if !ok || json.Unmarshal(raw, &doc) != nil {
		return
	}
	add := func(suffix, name string, severity model.Severity, description, remediation, evidence string) {
		*findings = append(*findings, m.finding(tc, suffix+"-"+realm, name, severity, description, remediation, realm, keysURL, evidence))
	}
	for _, key := range doc.Keys {
		if !key.Active {
			continue
		}
		provider := strings.ToLower(key.ProviderID)
		algorithm := strings.ToUpper(strings.TrimSpace(key.Algorithm))
		if strings.Contains(provider, "rsa") && key.Size > 0 && key.Size < 2048 {
			add("jwt-weak-realm-key", "Active realm signing key is below 2048 bits", model.High,
				"Realm "+realm+" has an active RSA key of "+itoa(key.Size)+" bits; short keys can be factored and used to forge tokens.",
				"Generate a new RSA >= 2048-bit (or EC/EdDSA) realm key and make it active.", "provider="+key.ProviderID+" size="+itoa(key.Size))
		}
		if algorithm == "NONE" || strings.HasPrefix(algorithm, "HS") || (algorithm == "" && strings.Contains(provider, "hmac")) {
			add("jwt-symmetric-realm-key", "Active realm signing key uses a symmetric/none algorithm", model.High,
				"Realm "+realm+" has an active key with algorithm "+algorithm+"; symmetric or unsigned JWT signing allows verifiers to forge tokens.",
				"Use an asymmetric signing algorithm and rotate the affected key.", "provider="+key.ProviderID+" algorithm="+algorithm)
		}
		if key.Certificate != "" {
			if block, _ := pem.Decode([]byte(key.Certificate)); block != nil {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil && time.Now().After(cert.NotAfter) {
					add("jwt-expired-realm-key", "Active realm signing certificate is expired", model.Medium,
						"An expired active realm key causes validation failures or encourages clients to disable checks.",
						"Rotate the realm key before expiry.", "kid="+key.Kid+" expired="+cert.NotAfter.Format(time.RFC3339))
				}
			}
		}
	}
}

func (m *adminConfigAudit) auditIdentityProviders(ctx context.Context, tc *module.Context, token, realm, realmURL string, findings *[]*model.Finding) {
	idpURL := realmURL + "/identity-provider/instances"
	resp, err := tc.HTTP.Get(ctx, idpURL,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+token),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != 200 {
		return
	}
	var instances []struct {
		Alias      string            `json:"alias"`
		ProviderID string            `json:"providerId"`
		Config     map[string]string `json:"config"`
	}
	if json.Unmarshal(resp.Body, &instances) != nil {
		return
	}
	for _, idp := range instances {
		useJwks := strings.EqualFold(strings.TrimSpace(idp.Config["useJwksUrl"]), "true")
		hardcodedKey := strings.TrimSpace(idp.Config["publicKeySignatureVerifier"]) != ""
		pinnedAlg := strings.TrimSpace(idp.Config["jwtAuthorizationGrantAssertionSignatureAlg"]) != ""
		if useJwks || !hardcodedKey || pinnedAlg {
			continue
		}
		severity := model.High
		confidence := model.Certain
		if tc.Target.Version != nil {
			if tc.Target.Version.GreaterOrEqual(cve202611800Fix) {
				continue // fixed release rejects symmetric algorithms even when unpinned
			}
		} else {
			severity = model.Medium
			confidence = model.Tentative
		}
		f := m.finding(tc, "jwt-bearer-alg-confusion-"+realm+"-"+idp.Alias,
			"JWT authorization-grant assertion algorithm is not pinned on IdP "+idp.Alias, severity,
			"Identity provider "+idp.Alias+" (realm "+realm+") uses a hardcoded public key (useJwksUrl=false) without jwtAuthorizationGrantAssertionSignatureAlg. On affected Keycloak versions a client can sign an assertion with HS256 using the public key bytes (CVE-2026-11800).",
			"Upgrade to Keycloak 26.6.4+ or pin jwtAuthorizationGrantAssertionSignatureAlg=RS256 and review the IdP public key configuration.",
			realm, idpURL, "useJwksUrl=false publicKeySignatureVerifier set jwtAuthorizationGrantAssertionSignatureAlg empty")
		f.Confidence = confidence
		f.CVEs = []string{"CVE-2026-11800"}
		f.CVSS = 8.1
		*findings = append(*findings, f)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
