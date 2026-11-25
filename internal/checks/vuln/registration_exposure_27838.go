package vuln

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// cve202027838 checks CVE-2020-27838: Keycloak before 13.0.0 allowed an
// unauthenticated GET on the client registration endpoint for a public client,
// leaking its representation including a secret if it later became
// confidential. Detection is a read-only GET of the public clients'
// registration representations.
type cve202027838 struct{ module.Base }

func (m *cve202027838) Info() module.Info {
	return module.Info{
		ID:          "core-cve-2020-27838",
		Name:        "CVE-2020-27838: unauthenticated client registration information exposure",
		Description: "The client registration endpoint returns a public client's representation (including a secret) to unauthenticated callers, exposing sensitive configuration (CVE-2020-27838).",
		Severity:    model.Medium,
		Category:    "cve",
		CVEs:        []string{"CVE-2020-27838"},
		CVSS:        6.5,
		Tags:        []string{"keycloak", "cve", "cve2020", "exposure", "client-registration"},
		Remediation: "Upgrade to Keycloak 13.0.0 or later. Keep client registration endpoints protected by an initial access token and never treat a public client's representation as non-sensitive.",
		References: []string{
			"https://bugzilla.redhat.com/show_bug.cgi?id=1906797",
			"https://nvd.nist.gov/vuln/detail/CVE-2020-27838",
		},
		Affected: []string{"<13.0.0"},
		Source:   "native",
	}
}

func (m *cve202027838) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	paths := []string{
		"clients-registrations/default/security-admin-console",
		"clients-registrations/default/account",
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	for _, realm := range realms {
		for _, p := range paths {
			endpoint := tc.Target.RealmPath(realm, p)
			resp, err := tc.HTTP.Get(ctx, endpoint,
				httpclient.WithNoCache(),
				httpclient.WithFollowRedirects(false),
				httpclient.WithHeader("Accept", "application/json"))
			if err != nil || resp == nil || resp.Status != 200 {
				continue
			}
			var doc map[string]any
			if err := json.Unmarshal(resp.Body, &doc); err != nil {
				continue
			}
			secret, _ := doc["secret"].(string)
			clientID, _ := doc["clientId"].(string)
			if strings.TrimSpace(secret) == "" || clientID == "" {
				continue
			}
			f := tc.NewFinding(m.Info())
			f.Realm = realm
			f.Endpoint = endpoint
			f.Confidence = model.Certain
			f.Request, f.Response = resp.Evidence()
			f.Evidence = "unauthenticated GET returned client representation for client " + clientID + " with a non-empty secret"
			return []*model.Finding{f}, nil
		}
	}
	return nil, nil
}
