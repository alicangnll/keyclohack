package checks

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// configModules returns misconfiguration checks.
func configModules() []module.Module {
	return []module.Module{
		&openRegistration{},
		&forgotPassword{},
		&directGrant{},
		&securityHeaders{},
		&sourceMapAudit{},
		&transportSecurity{},
		&verboseErrors{},
		&reverseProxyHeaderInjection{},
		&selfEnrollment{},
		&cve11736Config{},
		&hostHeaderResetPoisoning{},
		&edgeWAF{},
	}
}

type openRegistration struct{ module.Base }

func (m *openRegistration) Info() module.Info {
	return module.Info{
		ID:          "core-open-registration",
		Name:        "Self-service user registration is enabled",
		Description: "The realm renders the registration form, allowing anyone who can reach Keycloak to create user accounts.",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "registration", "misconfig"},
		Remediation: "Disable self-registration (Realm Settings > Login > User registration) unless it is a business requirement. If it is required, add reCAPTCHA, email verification and a restrictive registration policy.",
		References:  []string{"https://www.keycloak.org/docs/latest/server_admin/#_user-registration"},
		Source:      "native",
	}
}

func (m *openRegistration) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	var findings []*model.Finding
	for _, realm := range tc.Target.RealmsOrPrimary() {
		if tc.Target.Discovery(realm) == nil {
			continue
		}
		issuer := realmIssuer(tc.Target, realm)
		q := url.Values{
			"client_id":     {"account"},
			"redirect_uri":  {issuer + "/account/"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		regURL := tc.Target.RealmPath(realm, "protocol/openid-connect/registrations") + "?" + q.Encode()
		resp, err := tc.HTTP.Get(ctx, regURL,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(true))
		usedURL := regURL
		enabled := err == nil && resp.Status == 200 && containsRegistrationForm(resp)
		if !enabled {
			// Fallback: ask the authorization endpoint to open the registration action.
			authURL := tc.Target.Endpoint(realm, "authorization")
			if authURL == "" {
				continue
			}
			q.Set("kc_action", "register")
			resp2, err2 := tc.HTTP.Get(ctx, authURL+"?"+q.Encode(),
				httpclient.WithNoCache(),
				httpclient.WithFollowRedirects(true))
			if err2 != nil || resp2.Status != 200 || !containsRegistrationForm(resp2) {
				continue
			}
			resp = resp2
			usedURL = resp2.URL
			enabled = true
		}
		if !enabled {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = realm
		f.Endpoint = usedURL
		f.Confidence = model.Certain
		f.Request, f.Response = resp.Evidence()
		f.Evidence = "registration form was served by the realm without authentication"
		findings = append(findings, f)
	}
	return findings, nil
}

func containsRegistrationForm(resp *httpclient.Response) bool {
	body := strings.ToLower(string(resp.Body))
	return strings.Contains(body, "password-confirm") && strings.Contains(body, "registration")
}

type forgotPassword struct{ module.Base }

func (m *forgotPassword) Info() module.Info {
	return module.Info{
		ID:          "core-forgot-password-enabled",
		Name:        "Password reset flow is enabled",
		Description: "The realm exposes the forgot-password / reset-credentials flow. This is expected in most deployments but is also the attack surface abused by reset-flow vulnerabilities such as CVE-2026-18963.",
		Severity:    model.Info,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "reset-password", "misconfig"},
		Remediation: "Keep Keycloak fully patched. If password recovery is not required, disable Forgot password in Realm Settings > Login. For CVE-2026-18963 (Keycloak 26.x) upgrading is the only complete fix.",
		Source:      "native",
	}
}

func (m *forgotPassword) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	var findings []*model.Finding
	for _, realm := range tc.Target.RealmsOrPrimary() {
		if tc.Target.Discovery(realm) == nil {
			continue
		}
		resetURL := tc.Target.RealmPath(realm, "login-actions/reset-credentials") + "?client_id=account"
		resp, err := tc.HTTP.Get(ctx, resetURL,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(true))
		if err != nil || resp.Status != 200 {
			continue
		}
		body := strings.ToLower(string(resp.Body))
		if !strings.Contains(body, "forgot your password") && !strings.Contains(body, "name=\"email\"") {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = realm
		f.Endpoint = resetURL
		f.Confidence = model.Certain
		f.Request, f.Response = resp.Evidence()
		f.Evidence = "reset-credentials form served without authentication"
		if v := tc.Target.VersionString(); strings.HasPrefix(v, "26.") {
			f.Evidence += "; running Keycloak " + v + " - verify fix status for CVE-2026-18963"
		}
		findings = append(findings, f)
	}
	return findings, nil
}

type directGrant struct{ module.Base }

func (m *directGrant) Info() module.Info {
	return module.Info{
		ID:          "core-direct-grant-enabled",
		Name:        "Direct access grant (resource owner password) is enabled",
		Description: "A public client allows the password grant on the token endpoint, so user credentials can be tested and exchanged for tokens programmatically without a browser flow.",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "ropc", "bruteforce", "misconfig"},
		Remediation: "Disable Direct Access Grants on public clients unless required (Clients > <client> > Settings > Direct Access Grants). Prefer authorization code + PKCE.",
		References:  []string{"https://www.keycloak.org/docs/latest/server_admin/#_oidc_clients"},
		Source:      "native",
	}
}

func (m *directGrant) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	var findings []*model.Finding
	candidates := append([]string{"admin-cli", "security-admin-console", "account-console", "account"}, tc.Target.Clients...)
	for _, realm := range tc.Target.RealmsOrPrimary() {
		if tc.Target.Discovery(realm) == nil {
			continue
		}
		tokenURL := tc.Target.Endpoint(realm, "token")
		if tokenURL == "" {
			continue
		}
		seen := map[string]bool{}
		var enabled []string
		var firstResp *httpclient.Response
		for _, clientID := range candidates {
			clientID = strings.TrimSpace(clientID)
			if clientID == "" || seen[clientID] {
				continue
			}
			seen[clientID] = true
			if len(enabled) >= 6 {
				break
			}
			form := url.Values{
				"grant_type": {"password"},
				"client_id":  {clientID},
				"username":   {"keyclohack-probe-user"},
				"password":   {"keyclohack-probe-pass"},
				"scope":      {"openid"},
			}
			resp, err := tc.HTTP.PostForm(ctx, tokenURL, form,
				httpclient.WithNoCache(),
				httpclient.WithFollowRedirects(false),
				httpclient.WithHeader("Accept", "application/json"))
			if err != nil {
				continue
			}
			var tokenErr struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(resp.Body, &tokenErr) != nil {
				continue
			}
			if tokenErr.Error == "invalid_grant" {
				enabled = append(enabled, clientID)
				if firstResp == nil {
					firstResp = resp
				}
			}
		}
		if len(enabled) == 0 {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = realm
		f.Endpoint = tokenURL
		f.Confidence = model.Certain
		if firstResp != nil {
			f.Request, f.Response = firstResp.Evidence()
		}
		f.Evidence = "direct access grant enabled for: " + strings.Join(enabled, ", ")
		findings = append(findings, f)
	}
	return findings, nil
}

type edgeWAF struct{ module.Base }

func (m *edgeWAF) Info() module.Info {
	return module.Info{
		ID:          "core-edge-waf-blocked",
		Name:        "Edge firewall blocks exploit-like probes (negative CVE results may be incomplete)",
		Description: "A web application firewall or edge gateway rejected an exploit-like probe with HTTP 403. Active vulnerability checks that rely on payload reflection or malformed requests may therefore be blocked, and their negative results should not be treated as proof that the target is patched.",
		Severity:    model.Info,
		Category:    "recon",
		Tags:        []string{"keycloak", "waf", "limitations", "recon"},
		Remediation: "Re-run active checks from an allow-listed source network or with the scanner user-agent allowed, or validate the blocked scenarios manually. Do not rely on an edge WAF as the only protection for application-layer vulnerabilities.",
		Source:      "native",
	}
}

func (m *edgeWAF) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	edge, err := tc.Target.DetectEdgeWAF(ctx)
	if err != nil || !edge.WAF {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = tc.Realm()
	f.Endpoint = tc.Target.Endpoint(tc.Realm(), "authorization")
	f.Confidence = model.Certain
	f.Evidence = edge.Detail + "; active CVE checks that need payload reflection may be inconclusive. Re-test from an allow-listed network."
	return []*model.Finding{f}, nil
}

type securityHeaders struct{ module.Base }

func (m *securityHeaders) Info() module.Info {
	return module.Info{
		ID:          "core-security-headers",
		Name:        "Missing web security headers",
		Description: "The Keycloak login/admin pages are served without some browser hardening headers.",
		Severity:    model.Low,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "headers", "misconfig"},
		Remediation: "Terminate TLS at a reverse proxy that adds HSTS, X-Content-Type-Options: nosniff, a CSP with frame-ancestors, and Referrer-Policy. Keep Keycloak updated so its built-in headers stay current.",
		Source:      "native",
	}
}

func (m *securityHeaders) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	realm := tc.Realm()
	resp, err := loginPage(ctx, tc, realm)
	if err != nil || resp == nil || resp.Status != 200 {
		consoleURL := tc.Target.URL("/admin/" + url.PathEscape(realm) + "/console/")
		resp, err = tc.HTTP.Get(ctx, consoleURL,
			httpclient.WithFollowRedirects(false),
			httpclient.WithNoCache())
		if err != nil || resp == nil {
			return nil, nil
		}
	}
	missing := missingSecurityHeaders(resp, strings.HasPrefix(strings.ToLower(tc.Target.BaseURL), "https://"))
	if len(missing) == 0 {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = realm
	f.Endpoint = resp.URL
	f.Confidence = model.Firm
	f.Request, f.Response = resp.Evidence()
	f.Evidence = "missing: " + strings.Join(missing, ", ")
	return []*model.Finding{f}, nil
}

func missingSecurityHeaders(resp *httpclient.Response, https bool) []string {
	var missing []string
	csp := strings.ToLower(resp.Header.Get("Content-Security-Policy"))
	xfo := resp.Header.Get("X-Frame-Options")
	if strings.TrimSpace(resp.Header.Get("X-XSS-Protection")) != "0" {
		missing = append(missing, "X-XSS-Protection: 0")
	}
	referrer := strings.ToLower(strings.TrimSpace(resp.Header.Get("Referrer-Policy")))
	switch referrer {
	case "":
		missing = append(missing, "Referrer-Policy")
	case "no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin":
	default:
		missing = append(missing, "strict Referrer-Policy (got "+referrer+")")
	}
	if https {
		hsts := strings.ToLower(resp.Header.Get("Strict-Transport-Security"))
		if hsts == "" {
			missing = append(missing, "Strict-Transport-Security")
		} else if strings.Contains(hsts, "max-age=") {
			value := strings.TrimSpace(strings.SplitN(strings.SplitN(hsts, "max-age=", 2)[1], ";", 2)[0])
			var age int
			for _, r := range value {
				if r < '0' || r > '9' {
					age = -1
					break
				}
				age = age*10 + int(r-'0')
			}
			if age >= 0 && age < 15552000 {
				missing = append(missing, "Strict-Transport-Security max-age >= 15552000")
			}
		}
	}
	if csp != "" && !strings.Contains(csp, "object-src") && !strings.Contains(csp, "default-src") {
		missing = append(missing, "CSP object-src/default-src")
	}
	if csp == "" && xfo == "" {
		missing = append(missing, "clickjacking protection (CSP frame-ancestors / X-Frame-Options)")
	} else if !strings.Contains(csp, "frame-ancestors") && xfo == "" {
		missing = append(missing, "clickjacking protection (CSP frame-ancestors / X-Frame-Options)")
	} else if strings.Contains(csp, "frame-ancestors *") || strings.Contains(csp, "frame-ancestors http:") {
		missing = append(missing, "restrictive CSP frame-ancestors (wildcard allows clickjacking)")
	}
	if https && resp.Header.Get("Strict-Transport-Security") == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	if resp.Header.Get("X-Content-Type-Options") == "" {
		missing = append(missing, "X-Content-Type-Options")
	}
	if resp.Header.Get("Referrer-Policy") == "" {
		missing = append(missing, "Referrer-Policy")
	}
	return missing
}
