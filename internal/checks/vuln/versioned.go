package vuln

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// realmIssuer returns the realm issuer URL, deriving it from the base URL and
// realm when the discovery document is not cached.
func realmIssuer(tc *module.Context) string {
	if tc == nil || tc.Target == nil {
		return ""
	}
	realm := tc.Realm()
	if d := tc.Target.Discovery(realm); d != nil && d.Issuer != "" {
		return strings.TrimRight(d.Issuer, "/")
	}
	return strings.TrimRight(tc.Target.URL("/realms/"+url.PathEscape(realm)), "/")
}

func ssrf10770Info() module.Info {
	return module.Info{
		ID:       "core-ssrf-cve-2020-10770",
		Name:     "CVE-2020-10770: blind SSRF via the OIDC request_uri parameter",
		Severity: model.Medium,
		Category: "cve",
		CVEs:     []string{"CVE-2020-10770"},
		CVSS:     5.3,
		Affected: []string{"<13.0.0"},
		Tags:     []string{"keycloak", "cve", "ssrf", "oauth"},
		Description: "Keycloak releases before 13.0.0 fetch an unverified request_uri value on the authorization " +
			"endpoint, which is a blind server-side request forgery. The check sends an inert canary URL and never " +
			"contacts an external host unless the operator supplied --oob-url.",
		Impact: "The Keycloak server can be forced to issue HTTP requests to internal services, which may expose " +
			"internal endpoints or confirm network reachability to an attacker.",
		Remediation: "Upgrade to Keycloak 13.0.0 or later and keep request_uri registration enforced.",
		References: []string{
			"https://github.com/advisories/GHSA-jh7q-5mwf-qvhw",
			"https://nvd.nist.gov/vuln/detail/CVE-2020-10770",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type ssrf10770 struct{ module.Base }

func newSSRF10770() *ssrf10770 {
	return &ssrf10770{Base: module.NewBase(ssrf10770Info())}
}

func (m *ssrf10770) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	affected, known := tc.Affected(m.Info())
	oob := ""
	if tc.Options != nil {
		oob = strings.TrimSpace(tc.Options.OOBURL)
	}
	if known && !affected {
		return nil, nil
	}
	if !known && oob == "" {
		// Without a version or an out-of-band canary the blind SSRF cannot be
		// assessed at all; stay silent instead of guessing.
		return nil, nil
	}
	authEP := authEndpointFor(tc)
	if authEP == "" {
		return nil, nil
	}
	canary := oob
	if canary == "" {
		canary = "http://127.0.0.1:1/keyclohack-" + randHex(6)
	}
	query := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {realmIssuer(tc) + "/account/"},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {randState()},
		"request_uri":   {canary},
	}
	resp, err := tc.HTTP.Get(ctx, authEP+"?"+query.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
	if err != nil {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = tc.Realm()
	f.Confidence = model.Tentative
	attachEvidence(f, resp)
	detail := fmt.Sprintf("request_uri canary sent to the authorization endpoint (canary %s; HTTP %d)", canary, resp.Status)
	if oob != "" {
		detail += "; check the out-of-band interaction log for a request from the Keycloak server"
	} else {
		detail += "; blind SSRF was inferred from the detected version, no out-of-band canary was configured"
	}
	f.Evidence = detail
	return []*model.Finding{f}, nil
}

func brokenAccess3656Info() module.Info {
	return module.Info{
		ID:       "core-broken-access-cve-2024-3656",
		Name:     "CVE-2024-3656: missing authorization on admin REST endpoints (version-based)",
		Severity: model.Medium,
		Category: "cve",
		CVEs:     []string{"CVE-2024-3656"},
		CVSS:     5.0,
		Affected: []string{"<24.0.5"},
		Tags:     []string{"keycloak", "cve", "access-control", "admin"},
		Description: "Low-privilege realm users could call administrative REST endpoints such as " +
			"/admin/realms/{realm}/testLDAPConnection on affected releases. The check confirms that the endpoint " +
			"exists (401 without a token) and correlates it with the detected version; it never sends an LDAP request.",
		Impact: "A low-privilege user could trigger administrative functionality, including blind SSRF through " +
			"LDAP connection tests.",
		Remediation: "Upgrade to Keycloak 24.0.5 or later.",
		References: []string{
			"https://github.com/advisories/GHSA-2cww-fgmg-4jqc",
			"https://nvd.nist.gov/vuln/detail/CVE-2024-3656",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type brokenAccess3656 struct{ module.Base }

func newBrokenAccess3656() *brokenAccess3656 {
	return &brokenAccess3656{Base: module.NewBase(brokenAccess3656Info())}
}

func (m *brokenAccess3656) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	affected, known := tc.Affected(m.Info())
	if !known || !affected {
		return nil, nil
	}
	realm := tc.Realm()
	endpoint := tc.Target.URL("/admin/realms/" + url.PathEscape(realm) + "/testLDAPConnection")
	// GET without a token only: never send an LDAP connection test body.
	resp, err := tc.HTTP.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil {
		return nil, nil
	}
	if resp.Status != 401 && resp.Status != 403 {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = realm
	f.Confidence = model.Tentative
	attachEvidence(f, resp)
	f.Evidence = fmt.Sprintf("detected version %s is inside the affected range and the testLDAPConnection endpoint "+
		"exists (HTTP %d without a token). The authorization gap itself needs a low-privilege token to confirm; "+
		"no LDAP request was sent.", tc.Target.VersionString(), resp.Status)
	return []*model.Finding{f}, nil
}

func sessionHijack0264Info() module.Info {
	return module.Info{
		ID:       "core-session-hijack-cve-2023-0264",
		Name:     "CVE-2023-0264: account takeover via client session id (version-based)",
		Severity: model.Low,
		Category: "cve",
		CVEs:     []string{"CVE-2023-0264"},
		CVSS:     8.7,
		Affected: []string{"<21.0.1"},
		Tags:     []string{"keycloak", "cve", "session", "impersonation"},
		Description: "Affected Keycloak releases allow an authenticated user to reuse another user's client session " +
			"identifier and hijack the session. The check is version-based only and performs no exploitation.",
		Impact:      "A low-privilege authenticated attacker can take over other users' sessions, including privileged ones.",
		Remediation: "Upgrade to Keycloak 21.0.1 or later. Restrict session identifiers to trusted components.",
		References: []string{
			"https://github.com/advisories/GHSA-9g98-5mj6-f9mv",
			"https://nvd.nist.gov/vuln/detail/CVE-2023-0264",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type sessionHijack0264 struct{ module.Base }

func newSessionHijack0264() *sessionHijack0264 {
	return &sessionHijack0264{Base: module.NewBase(sessionHijack0264Info())}
}

func (m *sessionHijack0264) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil {
		return nil, nil
	}
	affected, known := tc.Affected(m.Info())
	if !known || !affected {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = tc.Realm()
	f.Confidence = model.Tentative
	f.Endpoint = tc.Target.WellKnownURL(tc.Realm())
	f.Evidence = fmt.Sprintf("detected version %s is inside the affected range (CVSS 8.7 per GHSA). "+
		"No exploitation was attempted: demonstrating the issue requires an authenticated attacker and a victim session.",
		tc.Target.VersionString())
	return []*model.Finding{f}, nil
}
