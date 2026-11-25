package vuln

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// cve2026117691 grades CVE-2026-117691, a SAML HTTP-Redirect binding signature
// bypass fixed in Keycloak 26.8.2. It is version-based and confirm-only: SAML
// usage is proven through the read-only admin API (clients/IdPs) when an admin
// token is available. Merely publishing the realm IdP descriptor is normal for
// every realm and is not treated as proof of SAML federation.
type cve2026117691 struct{ module.Base }

var cve2026117691Fix = version.MustParse("26.8.2")
var cve2026117691Floor = version.MustParse("26.4.0")

func (m *cve2026117691) Info() module.Info {
	return module.Info{
		ID:          "core-cve-2026-117691",
		Name:        "CVE-2026-117691: SAML HTTP-Redirect binding signature bypass",
		Description: "Keycloak processes percent-encoded SAML parameter names while verifying only literal names, allowing an unauthenticated attacker to smuggle an unsigned SAML message before a signed one and take over federated users (CVE-2026-117691). Fixed in 26.8.2; 26.6.9 and 26.4.18 backports do not contain the fix.",
		Severity:    model.Critical,
		Category:    "cve",
		CVEs:        []string{"CVE-2026-117691"},
		CVSS:        9.1,
		Tags:        []string{"keycloak", "cve", "cve2026", "saml", "signature-bypass"},
		Remediation: "Upgrade to Keycloak 26.8.2 or later. Treat 26.6.9/26.4.18 backports as unfixed. If SAML HTTP-Redirect binding is not used, disable SAML clients/brokers or document that exposure is unreachable.",
		References: []string{
			"https://github.com/advisories/GHSA-c85j-3hq2-q6wj",
			"https://phasetwo.io/blog/keycloak-2682-33-cves-critical-saml-bypass/",
			"https://www.keycloak.org/2026/11/keycloak-2682-released",
		},
		Source: "native",
	}
}

func (m *cve2026117691) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	ver := tc.Target.Version
	if ver == nil {
		return nil, nil
	}
	if ver.GreaterOrEqual(cve2026117691Fix) {
		return nil, nil
	}
	samlInUse, evidence, publicDescriptor := m.confirmSAMLUsage(ctx, tc)
	if ver.Less(cve2026117691Floor) {
		if !samlInUse {
			return nil, nil
		}
		f := tc.NewFinding(m.Info())
		f.ID = m.Info().ID + "-unknown-below-264"
		f.Name = "CVE-2026-117691: SAML exposure is ungraded for this Keycloak version"
		f.Severity = model.Low
		f.Confidence = model.Tentative
		f.Evidence = "Keycloak " + ver.String() + " is below the advisory's 26.4.0 grading floor, but SAML federation is configured (" + evidence + "). The advisory carries no affected-range data for this line and no fixed release exists for it; assume exposure when SAML HTTP-Redirect binding is enabled and upgrade to 26.8.2."
		return []*model.Finding{f}, nil
	}
	if samlInUse {
		f := tc.NewFinding(m.Info())
		f.Confidence = model.Certain
		f.Evidence = "Keycloak " + ver.String() + " is in the affected 26.4.0-26.8.1 range and SAML federation is configured (" + evidence + "). A crafted unsigned SAML message can be processed before the signed one; the only fix is 26.8.2 (26.6.9/26.4.18 backports are unfixed)."
		return []*model.Finding{f}, nil
	}
	f := tc.NewFinding(m.Info())
	f.ID = m.Info().ID + "-saml-unconfirmed"
	f.Name = "CVE-2026-117691: affected Keycloak version, SAML usage unconfirmed"
	f.Severity = model.Info
	f.Confidence = model.Tentative
	detail := "Keycloak " + ver.String() + " is in the graded 26.4.0-26.8.1 range but no SAML client or SAML identity-provider broker was confirmed. "
	if publicDescriptor {
		detail += "The public IdP descriptor is served, but Keycloak publishes it for every realm, so this does not prove that SAML federation is used. "
	}
	detail += "Confirm SAML clients/IdP brokering (admin API or configuration review); if present this is critical and only 26.8.2 fixes it. Note that the advisory carries no affected-range data below 26.4."
	f.Evidence = detail
	return []*model.Finding{f}, nil
}

// confirmSAMLUsage checks the read-only admin API for SAML clients or SAML
// identity-provider brokers. Without an admin token it only reports whether the
// public descriptor is reachable (which is not proof of usage).
func (m *cve2026117691) confirmSAMLUsage(ctx context.Context, tc *module.Context) (bool, string, bool) {
	token := strings.TrimSpace(tc.Target.AdminToken)
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	publicDescriptor := false
	if token != "" {
		adminBase := strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms"
		var evidence []string
		for _, realm := range realms {
			clientsURL := adminBase + "/" + url.PathEscape(realm) + "/clients?first=0&max=200"
			if resp, err := m.getAdmin(ctx, tc, token, clientsURL); err == nil {
				var clients []struct {
					ClientID string `json:"clientId"`
					Protocol string `json:"protocol"`
				}
				if json.Unmarshal(resp.Body, &clients) == nil {
					for _, client := range clients {
						if strings.EqualFold(client.Protocol, "saml") {
							evidence = append(evidence, "SAML client "+client.ClientID+" in realm "+realm)
						}
					}
				}
			}
			idpURL := adminBase + "/" + url.PathEscape(realm) + "/identity-provider/instances"
			if resp, err := m.getAdmin(ctx, tc, token, idpURL); err == nil {
				if strings.Contains(strings.ToLower(resp.Text()), "saml") {
					evidence = append(evidence, "SAML identity-provider broker configured in realm "+realm)
				}
			}
		}
		if len(evidence) > 0 {
			return true, strings.Join(evidence, "; "), publicDescriptor
		}
	}
	for _, realm := range realms {
		endpoint := tc.Target.RealmPath(realm, "protocol/saml/descriptor")
		resp, err := tc.HTTP.Get(ctx, endpoint, httpclient.WithNoCache(), httpclient.WithFollowRedirects(true))
		if err == nil && resp != nil && resp.Status == 200 && strings.Contains(strings.ToLower(resp.Text()), "entitydescriptor") {
			publicDescriptor = true
		}
	}
	return false, "", publicDescriptor
}

func (m *cve2026117691) getAdmin(ctx context.Context, tc *module.Context, token, endpoint string) (*httpclient.Response, error) {
	return tc.HTTP.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+token),
		httpclient.WithHeader("Accept", "application/json"))
}
