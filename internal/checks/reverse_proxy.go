package checks

import (
	"context"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// reverseProxyHeaderInjection checks whether Keycloak trusts X-Forwarded-* /
// Forwarded headers without an allow-listed proxy, changing discovery/login
// URLs to an attacker-controlled host. This is a reverse-proxy configuration
// hazard (password-reset/cookie domain poisoning), not a proof of exploit.
type reverseProxyHeaderInjection struct{ module.Base }

func (m *reverseProxyHeaderInjection) Info() module.Info {
	return module.Info{
		ID:          "core-reverse-proxy-header-injection",
		Name:        "Forwarded host header reflected by Keycloak",
		Description: "Keycloak accepted X-Forwarded-Host/Forwarded and reflected an attacker-controlled host in discovery metadata or login redirects. Misconfigured reverse proxies that trust forwarded headers from untrusted clients can poison generated URLs, reset links and cookie domains.",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "proxy", "host-header", "misconfig"},
		Remediation: "Set --proxy-headers to the exact reverse proxy, configure --proxy-trusted-addresses, strip client-supplied X-Forwarded-*/Forwarded headers at the edge, and pin the public hostname/issuer. Never trust forwarded headers from arbitrary clients.",
		References:  []string{"https://www.keycloak.org/server/reverseproxy"},
		Source:      "native",
	}
}

const reverseProxyCanaryHost = "keyclohack.invalid"

func (m *reverseProxyHeaderInjection) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realm := tc.Realm()
	discoveryURL := tc.Target.WellKnownURL(realm)
	headers := map[string]string{
		"X-Forwarded-Host":  reverseProxyCanaryHost,
		"X-Forwarded-Proto": "https",
		"Forwarded":         "host=" + reverseProxyCanaryHost + ";proto=https",
	}
	resp, err := tc.HTTP.Get(ctx, discoveryURL,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeaders(headers),
		httpclient.WithHeader("Accept", "application/json"))
	if err == nil && resp != nil {
		body := strings.ToLower(resp.Text())
		if strings.Contains(body, reverseProxyCanaryHost) {
			f := tc.NewFinding(m.Info())
			f.ID = "core-reverse-proxy-header-injection-discovery-" + realm
			f.Realm = realm
			f.Endpoint = discoveryURL
			f.Confidence = model.Firm
			f.Name = "Discovery metadata reflects X-Forwarded-Host"
			f.Evidence = "X-Forwarded-Host=" + reverseProxyCanaryHost + " was reflected in discovery metadata"
			f.Request, f.Response = resp.Evidence()
			return []*model.Finding{f}, nil
		}
	}
	authURL := tc.Target.Endpoint(realm, "authorization")
	if authURL == "" {
		return nil, nil
	}
	q := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {"https://" + reverseProxyCanaryHost + "/callback"},
		"response_type": {"code"},
		"scope":         {"openid"},
	}
	// Baseline without forwarded headers: if the same canary redirect_uri is
	// echoed by the generic error page in both cases, that is input reflection,
	// not proxy-header trust.
	baseline, _ := tc.HTTP.Get(ctx, authURL+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	baselineReflected := baseline != nil && (strings.Contains(strings.ToLower(baseline.Location()), reverseProxyCanaryHost) ||
		strings.Contains(strings.ToLower(baseline.Text()), reverseProxyCanaryHost))
	resp, err = tc.HTTP.Get(ctx, authURL+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeaders(headers))
	if err != nil || resp == nil {
		return nil, nil
	}
	reflected := strings.Contains(strings.ToLower(resp.Location()), reverseProxyCanaryHost) ||
		strings.Contains(strings.ToLower(resp.Text()), reverseProxyCanaryHost)
	if !reflected || baselineReflected {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.ID = "core-reverse-proxy-header-injection-auth-" + realm
	f.Realm = realm
	f.Endpoint = resp.URL
	f.Confidence = model.Firm
	f.Name = "Login flow reflects X-Forwarded-Host"
	f.Evidence = "X-Forwarded-Host=" + reverseProxyCanaryHost + " was reflected in the authorization response; verify proxy header trust."
	f.Request, f.Response = resp.Evidence()
	return []*model.Finding{f}, nil
}
