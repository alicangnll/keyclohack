package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// oidcDiscoveryAudit audits security-relevant OIDC discovery metadata: issuer
// consistency, PKCE support, legacy implicit response types, signing algorithm
// advertisements, JWKS/TLS hygiene and request-object hardening. It is
// unauthenticated and read-only, and complements the JWKS and JWT self-test
// modules. The per-client settings are audited by core-authenticated-config-audit.
type oidcDiscoveryAudit struct{ module.Base }

func (m *oidcDiscoveryAudit) Info() module.Info {
	return module.Info{
		ID:          "core-oidc-discovery-audit",
		Name:        "OIDC discovery metadata hardening",
		Description: "Reads each realm's OpenID Connect discovery document and reports issuer inconsistencies, missing PKCE, legacy implicit response types, unsafe signing-algorithm advertisements, plaintext endpoints and request-object hardening gaps.",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "oidc", "jwt", "config"},
		References: []string{
			"https://openid.net/specs/openid-connect-discovery-1_0.html",
			"https://www.rfc-editor.org/rfc/rfc9700",
		},
		Remediation: "Align the issuer with the public URL, advertise and enforce S256 PKCE, disable implicit response types, keep signing algorithms asymmetric and never advertise none, serve every endpoint over HTTPS, and enable issuer-in-response/request-URI registration hardening where supported.",
		Source:      "native",
	}
}

func (m *oidcDiscoveryAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	targetHTTPS := strings.HasPrefix(strings.ToLower(tc.Target.BaseURL), "https://")
	var findings []*model.Finding
	for _, realm := range realms {
		endpoint := tc.Target.WellKnownURL(realm)
		doc, resp, ok := fetchJSONObject(ctx, tc, endpoint)
		if !ok {
			continue
		}
		add := func(idSuffix, name string, severity model.Severity, description, evidence string, confidence model.Confidence) {
			f := tc.NewFinding(m.Info())
			f.ID = m.Info().ID + "-" + realm + "-" + idSuffix
			f.Name = name
			f.Severity = severity
			f.Realm = realm
			f.Endpoint = endpoint
			f.Confidence = confidence
			f.Description = description
			f.Evidence = evidence
			if resp != nil && confidence != model.Tentative {
				f.Request, f.Response = resp.Evidence()
			}
			findings = append(findings, f)
		}
		issuer, _ := doc["issuer"].(string)
		expected := tc.Target.URL("/realms/" + realm)
		expected = strings.TrimRight(expected, "/")
		switch {
		case issuer == "":
			add("issuer-missing", "OIDC discovery is missing the issuer", model.Medium,
				"Clients cannot validate the iss claim without an issuer value.", "issuer is empty", model.Certain)
		case strings.TrimRight(issuer, "/") != expected:
			add("issuer-mismatch", "OIDC issuer does not match the target-derived issuer", model.Low,
				"The discovery issuer differs from the URL under which this scanner reached the realm; behind reverse proxies this often signals a hostname/proxy-header misconfiguration that makes clients reject tokens or mix up issuers.",
				fmt.Sprintf("issuer=%q expected~%q", issuer, expected), model.Tentative)
		}
		if targetHTTPS && issuer != "" {
			if u, err := url.Parse(issuer); err == nil && strings.EqualFold(u.Scheme, "http") {
				add("issuer-http", "OIDC issuer is advertised over plaintext HTTP", model.Medium,
					"Clients validating a plaintext issuer can be downgraded to HTTP; the issuer must match the HTTPS endpoint exactly.", "issuer="+issuer, model.Certain)
			}
		}
		// PKCE.
		methods := stringList(doc, "code_challenge_methods_supported")
		hasS256 := containsFold(methods, "S256")
		switch {
		case len(methods) == 0:
			add("pkce-missing", "PKCE is not advertised in OIDC discovery", model.Medium,
				"No code_challenge_methods_supported value is advertised; public clients may fall back to the authorization code flow without PKCE.", "code_challenge_methods_supported is absent", model.Firm)
		case !hasS256:
			plain := containsFold(methods, "plain")
			add("pkce-weak", "PKCE does not advertise S256", model.Medium,
				"PKCE is advertised without S256, so authorization-code interception protection is weak or absent.", "code_challenge_methods_supported="+strings.Join(methods, ",")+" plain="+fmt.Sprint(plain), model.Certain)
		case containsFold(methods, "plain"):
			add("pkce-plain", "PKCE plain code-challenge method is advertised", model.Low,
				"The provider accepts PKCE with the plain code-challenge method in addition to S256. An intercepted authorization code can be exchanged with the plain verifier, weakening PKCE; require S256 for public clients and reject plain in client policies.", "code_challenge_methods_supported="+strings.Join(methods, ","), model.Certain)
		}
		// Implicit response types.
		responseTypes := stringList(doc, "response_types_supported")
		for _, rt := range responseTypes {
			fields := strings.Fields(strings.ToLower(rt))
			implicit := false
			for _, field := range fields {
				if field == "token" {
					implicit = true
				}
			}
			if implicit {
				add("implicit-flow", "Implicit response type is advertised", model.Low,
					"The OIDC discovery document advertises an implicit response type (token or token id_token), which returns tokens in the browser URL fragment and cannot use PKCE. RFC 9700 recommends authorization code + PKCE.", "response_types_supported contains "+rt, model.Certain)
				break
			}
		}
		// Signing algorithm advertisements. id_token "none" is covered by
		// keycloak-oidc-unsigned-alg-none; this module avoids a duplicate.
		idAlgs := stringList(doc, "id_token_signing_alg_values_supported")
		if len(idAlgs) == 0 {
			add("id-algs-missing", "OIDC discovery does not advertise ID token signing algorithms", model.Low,
				"Without id_token_signing_alg_values_supported clients cannot pin expected ID token algorithms.", "id_token_signing_alg_values_supported is absent", model.Certain)
		} else if !containsFold(idAlgs, "none") {
			hasAsymmetric := false
			hasHMAC := false
			for _, alg := range idAlgs {
				upper := strings.ToUpper(strings.TrimSpace(alg))
				if strings.HasPrefix(upper, "HS") {
					hasHMAC = true
				}
				if strings.HasPrefix(upper, "RS") || strings.HasPrefix(upper, "PS") || strings.HasPrefix(upper, "ES") || strings.Contains(upper, "ED") {
					hasAsymmetric = true
				}
			}
			if hasHMAC && !hasAsymmetric {
				add("id-algs-hmac-only", "OIDC discovery advertises only HMAC ID token algorithms", model.Medium,
					"HMAC-only ID token signing means every verifier also holds a forging secret; prefer RS256/PS256/ES256/EdDSA.", "id_token_signing_alg_values_supported="+strings.Join(idAlgs, ","), model.Certain)
			}
		}
		for _, key := range []string{"request_object_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported", "userinfo_signing_alg_values_supported"} {
			algs := stringList(doc, key)
			if !containsFold(algs, "none") {
				continue
			}
			// Keycloak advertises "none" for request objects and userinfo by
			// default; unsigned userinfo over TLS is common and unsigned request
			// objects are only dangerous when the client/server actually accepts
			// them. Only token-endpoint client assertions are a direct bypass risk.
			severity := model.Low
			confidence := model.Firm
			description := "The discovery document advertises the unsigned 'none' algorithm for " + key + "; verify whether unsigned values are actually accepted and prefer signed assertions."
			if key == "token_endpoint_auth_signing_alg_values_supported" {
				severity = model.High
				confidence = model.Certain
				description = "The discovery document advertises unsigned client assertions for token-endpoint authentication; accepting an unsigned client assertion can bypass client authentication."
			}
			if key == "userinfo_signing_alg_values_supported" {
				severity = model.Info
			}
			add("unsigned-"+strings.ReplaceAll(key, "_", "-"), "OIDC discovery advertises the 'none' algorithm for "+key, severity,
				description, key+"="+strings.Join(algs, ","), confidence)
		}
		// JWKS and endpoints over TLS.
		jwksURI, _ := doc["jwks_uri"].(string)
		if jwksURI == "" {
			add("jwks-missing", "OIDC discovery has no jwks_uri", model.Medium,
				"Clients cannot fetch the realm's signing keys, which usually forces insecure fallback or breaks token validation.", "jwks_uri is absent", model.Certain)
		} else if targetHTTPS && strings.HasPrefix(strings.ToLower(jwksURI), "http://") {
			add("jwks-http", "OIDC jwks_uri uses plaintext HTTP", model.High,
				"Signing keys fetched over plaintext HTTP can be replaced by a network attacker, enabling forged tokens.", "jwks_uri="+jwksURI, model.Certain)
		}
		if targetHTTPS {
			var insecure []string
			for _, key := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint", "userinfo_endpoint", "registration_endpoint", "pushed_authorization_request_endpoint"} {
				if endpoint, _ := doc[key].(string); strings.HasPrefix(strings.ToLower(endpoint), "http://") {
					insecure = append(insecure, key+"="+endpoint)
				}
			}
			if len(insecure) > 0 {
				add("endpoints-http", "OIDC endpoints are advertised over plaintext HTTP", model.Medium,
					"One or more OIDC endpoints use HTTP while the deployment is served over HTTPS; credentials, codes or tokens can leak on the network.", strings.Join(insecure, " "), model.Certain)
			}
		}
		// Request-object / mix-up hardening.
		if issParam, ok := doc["authorization_response_iss_parameter_supported"].(bool); !ok || !issParam {
			add("iss-response-missing", "OIDC discovery does not advertise issuer identification in authorization responses", model.Info,
				"RFC 9207 issuer identification defends against mix-up attacks when a client uses multiple providers; absence is a hardening gap, not an immediate vulnerability.", "authorization_response_iss_parameter_supported is false/absent", model.Certain)
		}
		if requestURI, _ := doc["request_uri_parameter_supported"].(bool); requestURI {
			if requireReg, _ := doc["require_request_uri_registration"].(bool); !requireReg {
				add("request-uri-unregistered", "request_uri is accepted without requiring pre-registration", model.Low,
					"The provider accepts request objects by reference without requiring request_uri registration, widening the SSRF/redirect attack surface.", "require_request_uri_registration is false/absent", model.Certain)
			}
		}
		// OAuth 2.1 / attack-surface capabilities advertised by the provider.
		if registration, _ := doc["registration_endpoint"].(string); registration != "" {
			add("dynamic-client-registration", "Dynamic client registration endpoint is advertised", model.Low,
				"The provider advertises an RFC 7591 dynamic client registration endpoint. If it permits unauthenticated or weakly authenticated registration, an attacker can create clients with attacker-controlled redirect URIs and names, enabling consent phishing and authorization-code interception. Verify the registration policy and require initial access tokens/trusted registration.",
				"registration_endpoint="+registration, model.Certain)
		}
		if device, _ := doc["device_authorization_endpoint"].(string); device != "" {
			add("device-flow-enabled", "Device authorization grant endpoint is enabled", model.Info,
				"The device authorization grant is enabled. Device-code phishing can trick a victim into approving an attacker's device login; keep user-code verification and consent explicit and monitor device grants.", "device_authorization_endpoint="+device, model.Certain)
		}
		if ciba, _ := doc["backchannel_authentication_endpoint"].(string); ciba != "" {
			add("ciba-enabled", "CIBA backchannel authentication endpoint is enabled", model.Info,
				"CIBA permits out-of-band authentication initiated by a client. A compromised or malicious client can spam authentication requests; require signed authentication requests and user consent for sensitive scopes.", "backchannel_authentication_endpoint="+ciba, model.Certain)
		}
		if par, _ := doc["pushed_authorization_request_endpoint"].(string); par != "" {
			add("par-enabled", "Pushed authorization request endpoint is enabled", model.Info,
				"PAR is a hardening feature, but the endpoint extends the pre-authentication attack surface and must enforce client authentication, request_uri single use and size limits.", "pushed_authorization_request_endpoint="+par, model.Certain)
		}
		grants := stringList(doc, "grant_types_supported")
		for _, grant := range grants {
			if strings.EqualFold(strings.TrimSpace(grant), "urn:ietf:params:oauth:grant-type:token-exchange") {
				add("token-exchange-enabled", "Token exchange grant is enabled", model.Info,
					"The token exchange grant (RFC 8693) is advertised. Delegation/impersonation can widen privileges if policies are loose; require a specific source client and scope, restrict destination clients/audiences, and keep exchanged-token lifetimes short.", "grant_types_supported contains "+grant, model.Certain)
				break
			}
		}
		var legacyGrants []string
		for _, grant := range grants {
			switch strings.ToLower(strings.TrimSpace(grant)) {
			case "implicit", "password":
				legacyGrants = append(legacyGrants, grant)
			}
		}
		if len(legacyGrants) > 0 {
			add("legacy-grants", "Legacy OAuth grant types are advertised", model.Low,
				"The provider advertises implicit and/or resource-owner-password grants, both deprecated by OAuth 2.1. They expose tokens to the browser/URL fragment or collect user passwords directly; require authorization code + PKCE instead.", "grant_types_supported="+strings.Join(legacyGrants, ","), model.Certain)
		}
		// Token-endpoint CORS: browser JS must not be able to read token endpoint
		// responses from arbitrary origins.
		tokenEndpoint, _ := doc["token_endpoint"].(string)
		if tokenEndpoint != "" {
			if severity, evidence, ok := probeTokenEndpointCORS(ctx, tc, tokenEndpoint); ok {
				add("token-endpoint-cors", "Token endpoint allows cross-origin reads", severity,
					"The token endpoint returns CORS headers that allow browser JavaScript from an arbitrary origin to read responses. Combined with a stolen authorization code or client credentials, this enables token theft from the browser; restrict CORS to trusted first-party origins.", evidence, model.Firm)
			}
		}
	}
	return findings, nil
}

// probeTokenEndpointCORS checks whether the token endpoint reflects an
// arbitrary Origin in Access-Control-Allow-Origin. It uses OPTIONS and a
// deliberately invalid token POST; no token is minted.
func probeTokenEndpointCORS(ctx context.Context, tc *module.Context, tokenEndpoint string) (model.Severity, string, bool) {
	const origin = "https://keyclohack.invalid"
	check := func(resp *httpclient.Response) (model.Severity, string, bool) {
		if resp == nil || resp.Header == nil {
			return model.Info, "", false
		}
		acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
		if acao == "" {
			return model.Info, "", false
		}
		if acao == "*" {
			return model.Low, "Access-Control-Allow-Origin=* credentials=" + fmt.Sprint(acac), true
		}
		if acao != origin {
			return model.Info, "", false
		}
		if acac {
			return model.Medium, "Access-Control-Allow-Origin=" + acao + " Access-Control-Allow-Credentials=true", true
		}
		return model.Low, "Access-Control-Allow-Origin=" + acao, true
	}
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {"keyclohack-cors-probe"},
		"client_id":    {"account"},
		"redirect_uri": {"https://keyclohack.invalid/callback"},
	}
	resp, err := tc.HTTP.PostForm(ctx, tokenEndpoint, form,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Origin", origin),
		httpclient.WithHeader("Accept", "application/json"))
	if err == nil {
		if severity, evidence, ok := check(resp); ok {
			return severity, "POST " + evidence, true
		}
	}
	// An OPTIONS preflight that reflects Origin is not sufficient: the browser
	// also requires Access-Control-Allow-Origin on the actual token response.
	return model.Info, "", false
}

func fetchJSONObject(ctx context.Context, tc *module.Context, endpoint string) (map[string]any, *httpclient.Response, bool) {
	resp, err := tc.HTTP.Get(ctx, endpoint, httpclient.WithNoCache(), httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil || resp.Status != 200 {
		return nil, resp, false
	}
	var doc map[string]any
	if json.Unmarshal(resp.Body, &doc) != nil {
		return nil, resp, false
	}
	return doc, resp, true
}

func stringList(doc map[string]any, key string) []string {
	raw, ok := doc[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), want) {
			return true
		}
	}
	return false
}
