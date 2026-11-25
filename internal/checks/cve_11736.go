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

// cve11736Config detects the configuration prerequisite of CVE-2024-11736:
// an admin-controlled client admin URL or logout URL containing an
// environment-variable/system-property placeholder. It is read-only and never
// triggers the outbound callback.
type cve11736Config struct{ module.Base }

func (m *cve11736Config) Info() module.Info {
	return module.Info{
		ID:          "core-cve-2024-11736-config",
		Name:        "CVE-2024-11736: admin URL contains a resolvable variable placeholder",
		Description: "An authenticated admin client has an Admin URL or backchannel/frontchannel logout URL containing a ${...} environment-variable/system-property placeholder. In affected Keycloak <26.0.8 builds, using such a URL can resolve server environment variables or system properties into the outbound request (CVE-2024-11736).",
		Severity:    model.Medium,
		Category:    "cve",
		CVEs:        []string{"CVE-2024-11736"},
		CVSS:        4.9,
		Tags:        []string{"keycloak", "cve", "cve2024", "admin", "config"},
		Remediation: "Upgrade to Keycloak 26.0.8 or later, remove ${...} placeholders from client Admin/logout URLs, and restrict admin privileges. Test the affected URL behavior only on an isolated instance.",
		References: []string{
			"https://github.com/keycloak/keycloak/security/advisories/GHSA-f4v7-3mww-9gc2",
			"https://nvd.nist.gov/vuln/detail/CVE-2024-11736",
		},
		Source: "native",
	}
}

func (m *cve11736Config) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	token := strings.TrimSpace(tc.Target.AdminToken)
	if token == "" {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	var findings []*model.Finding
	for _, realm := range realms {
		endpoint := strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms/" + url.PathEscape(realm) + "/clients?first=0&max=100"
		resp, err := tc.HTTP.Get(ctx, endpoint,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Authorization", "Bearer "+token),
			httpclient.WithHeader("Accept", "application/json"))
		if err != nil || resp == nil || resp.Status != 200 {
			continue
		}
		var clients []map[string]any
		if json.Unmarshal(resp.Body, &clients) != nil {
			continue
		}
		for _, client := range clients {
			clientID := clientStringField(client, "clientId")
			for _, field := range []string{"adminUrl", "backchannelLogoutUrl", "frontchannelLogoutUrl"} {
				value := clientStringField(client, field)
				if !hasVariablePlaceholder(value) {
					continue
				}
				f := tc.NewFinding(m.Info())
				f.ID = "core-cve-2024-11736-" + realm + "-" + clientID + "-" + field
				f.Realm = realm
				f.Endpoint = endpoint + "&clientId=" + url.QueryEscape(clientID)
				f.Confidence = model.Certain
				f.Evidence = fmt.Sprintf("client %q field %s contains a variable placeholder: %q", clientID, field, value)
				f.Request, f.Response = resp.Evidence()
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}

func clientStringField(client map[string]any, key string) string {
	value, _ := client[key].(string)
	return value
}

func hasVariablePlaceholder(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(value, "${") || strings.Contains(lower, "%24%7b") ||
		strings.Contains(lower, "$%7b") || strings.Contains(value, "$(")
}
