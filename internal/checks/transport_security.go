package checks

import (
	"context"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

type transportSecurity struct{ module.Base }

func (m *transportSecurity) Info() module.Info {
	return module.Info{
		ID:          "core-transport-cookie-security",
		Name:        "Plaintext transport or insecure session cookies",
		Description: "The login flow is reachable over HTTP, or Keycloak authentication cookies lack Secure/HttpOnly/SameSite protections. A network attacker can intercept or replay the session cookie (HTTP MitM cookie hijacking).",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "tls", "cookie", "mitm", "session", "misconfig"},
		Remediation: "Serve Keycloak exclusively over HTTPS with HSTS, set SSL requirement to external/all, and ensure AUTH_SESSION_ID, KEYCLOAK_IDENTITY and KEYCLOAK_SESSION cookies are Secure, HttpOnly and SameSite=Lax/Strict (None only when required, always with Secure).",
		References: []string{
			"https://www.keycloak.org/server/reverseproxy",
			"https://owasp.org/www-community/controls/SecureCookieAttribute",
		},
		Source: "native",
	}
}

func (m *transportSecurity) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realm := tc.Realm()
	https := strings.HasPrefix(strings.ToLower(tc.Target.BaseURL), "https://")
	var findings []*model.Finding
	if !https {
		f := tc.NewFinding(m.Info())
		f.ID = "core-transport-cookie-security-plaintext"
		f.Realm = realm
		f.Endpoint = tc.Target.BaseURL
		f.Confidence = model.Certain
		f.Name = "Keycloak is reachable over plaintext HTTP"
		f.Evidence = "base_url=" + tc.Target.BaseURL + "; credentials and session cookies can be intercepted by a network attacker"
		findings = append(findings, f)
	}
	authURL := tc.Target.Endpoint(realm, "authorization")
	if authURL == "" {
		return findings, nil
	}
	q := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {realmIssuer(tc.Target, realm) + "/account/"},
		"response_type": {"code"},
		"scope":         {"openid"},
	}
	resp, err := tc.HTTP.Get(ctx, authURL+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	if err != nil || resp == nil {
		return findings, nil
	}
	for _, cookie := range resp.Header.Values("Set-Cookie") {
		name := strings.TrimSpace(strings.SplitN(cookie, "=", 2)[0])
		if name == "" {
			continue
		}
		lower := strings.ToLower(cookie)
		secure := hasCookieAttribute(cookie, "secure")
		httpOnly := hasCookieAttribute(cookie, "httponly")
		sameSiteNone := strings.Contains(lower, "samesite=none")
		if !secure {
			f := tc.NewFinding(m.Info())
			f.ID = "core-transport-cookie-security-" + strings.ToLower(name) + "-secure"
			f.Realm = realm
			f.Endpoint = resp.URL
			f.Confidence = model.Certain
			f.Name = "Authentication cookie is missing the Secure attribute: " + name
			f.Evidence = "Set-Cookie: " + redactCookieValue(cookie)
			findings = append(findings, f)
		}
		if !httpOnly {
			f := tc.NewFinding(m.Info())
			f.ID = "core-transport-cookie-security-" + strings.ToLower(name) + "-httponly"
			f.Realm = realm
			f.Endpoint = resp.URL
			f.Confidence = model.Firm
			f.Severity = model.Low
			f.Name = "Authentication cookie is missing HttpOnly: " + name
			f.Evidence = "Set-Cookie: " + redactCookieValue(cookie)
			findings = append(findings, f)
		}
		if sameSiteNone && !secure {
			f := tc.NewFinding(m.Info())
			f.ID = "core-transport-cookie-security-" + strings.ToLower(name) + "-samesite-none"
			f.Realm = realm
			f.Endpoint = resp.URL
			f.Confidence = model.Firm
			f.Name = "SameSite=None cookie lacks Secure: " + name
			f.Evidence = "Set-Cookie: " + redactCookieValue(cookie)
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func hasCookieAttribute(cookie, name string) bool {
	parts := strings.Split(cookie, ";")
	for _, part := range parts[1:] {
		if strings.EqualFold(strings.TrimSpace(part), name) {
			return true
		}
	}
	return false
}

func redactCookieValue(cookie string) string {
	parts := strings.SplitN(cookie, "=", 2)
	if len(parts) != 2 {
		return cookie
	}
	rest := parts[1]
	if semi := strings.Index(rest, ";"); semi >= 0 {
		return parts[0] + "=<redacted>" + rest[semi:]
	}
	return parts[0] + "=<redacted>"
}
