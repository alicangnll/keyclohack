package vuln

import (
	"context"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// cve20248883 checks CVE-2024-8883: a Valid Redirect URI set to localhost or
// 127.0.0.1 can be abused with a userinfo-style redirect_uri
// (http://localhost:80@attacker) to redirect authorization codes to an
// attacker-controlled host. Detection is a single unauthenticated GET per
// candidate; no victim interaction and no state change.
type cve20248883 struct{ module.Base }

func (m *cve20248883) Info() module.Info {
	return module.Info{
		ID:          "core-cve-2024-8883",
		Name:        "CVE-2024-8883: open redirect via localhost redirect_uri",
		Description: "A client with a localhost/127.0.0.1 valid redirect URI accepts a crafted redirect_uri whose authority separator is abused to redirect the authorization flow to an attacker-controlled host (CVE-2024-8883).",
		Severity:    model.Medium,
		Category:    "cve",
		CVEs:        []string{"CVE-2024-8883"},
		CVSS:        6.8,
		Tags:        []string{"keycloak", "cve", "cve2024", "open-redirect", "oauth"},
		Remediation: "Do not use http://localhost or http://127.0.0.1 as Valid Redirect URIs for internet-facing clients; use exact HTTPS redirect URIs. Upgrade to a Keycloak release containing the redirect validation fix.",
		References: []string{
			"https://github.com/advisories/GHSA-vvf8-2h68-9475",
			"https://nvd.nist.gov/vuln/detail/CVE-2024-8883",
		},
		Source: "native",
	}
}

func (m *cve20248883) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	const canary = "example.com"
	variants := []string{
		"http://localhost:80@" + canary + "/callback",
		"http://127.0.0.1:80@" + canary + "/callback",
		"https://localhost:443@" + canary + "/callback",
	}
	clients := make([]string, 0, 4)
	seen := map[string]bool{}
	addClient := func(id string) {
		if id == "" || seen[id] || len(clients) >= 4 {
			return
		}
		seen[id] = true
		clients = append(clients, id)
	}
	for _, id := range []string{"account", "security-admin-console", "admin-cli", "account-console"} {
		addClient(id)
	}
	for _, id := range tc.Target.Clients {
		addClient(id)
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 2 {
		realms = realms[:2]
	}
	for _, realm := range realms {
		authEP := tc.Target.Endpoint(realm, "authorization")
		if authEP == "" {
			continue
		}
		for _, clientID := range clients {
			for _, redirectURI := range variants {
				q := url.Values{
					"client_id":     {clientID},
					"redirect_uri":  {redirectURI},
					"response_type": {"code"},
					"scope":         {"openid"},
					"state":         {"keyclohack-8883"},
				}
				resp, err := tc.HTTP.Get(ctx, authEP+"?"+q.Encode(),
					httpclient.WithNoCache(),
					httpclient.WithFollowRedirects(false))
				if err != nil || resp == nil || resp.Status != 302 {
					continue
				}
				location := resp.Location()
				locURL, err := url.Parse(location)
				if err != nil || !strings.EqualFold(locURL.Hostname(), canary) {
					continue
				}
				f := tc.NewFinding(m.Info())
				f.Realm = realm
				f.Endpoint = authEP
				f.Confidence = model.Certain
				f.Request, f.Response = resp.Evidence()
				f.Evidence = "authorization endpoint redirected to canary host " + canary + " (client=" + clientID + "): " + location
				return []*model.Finding{f}, nil
			}
		}
	}
	return nil, nil
}
