package checks

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

// reconModules returns informational discovery modules.
func reconModules() []module.Module {
	return []module.Module{
		&keycloakDetected{},
		&oidcDiscovery{},
		&clientEnumeration{},
		&versionFingerprint{},
		&adminConsoleReachable{},
		&spaKeycloakConfig{},
		&seclistsPaths{},
	}
}

func realmIssuer(t *target.Target, realm string) string {
	if d := t.Discovery(realm); d != nil && d.Issuer != "" {
		return strings.TrimRight(d.Issuer, "/")
	}
	return strings.TrimRight(t.URL("/realms/"+url.PathEscape(realm)), "/")
}

// loginPage fetches a realm login page using the built-in account client.
func loginPage(ctx context.Context, tc *module.Context, realm string) (*httpclient.Response, error) {
	issuer := realmIssuer(tc.Target, realm)
	authURL := tc.Target.Endpoint(realm, "authorization")
	if authURL == "" {
		return nil, fmt.Errorf("realm %s has no authorization endpoint", realm)
	}
	q := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {issuer + "/account/"},
		"response_type": {"code"},
		"scope":         {"openid"},
	}
	resp, err := tc.HTTP.Get(ctx, authURL+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(true))
	if err != nil {
		return nil, err
	}
	return resp, nil
}

type keycloakDetected struct{ module.Base }

func (m *keycloakDetected) Info() module.Info {
	return module.Info{
		ID:          "core-keycloak-detected",
		Name:        "Keycloak instance detected",
		Description: "The target serves Keycloak OIDC discovery metadata and login endpoints.",
		Severity:    model.Info,
		Category:    "recon",
		Tags:        []string{"keycloak", "recon"},
		Source:      "native",
	}
}

func (m *keycloakDetected) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	t := tc.Target
	f := tc.NewFinding(m.Info())
	f.Realm = t.Realm
	f.Endpoint = t.WellKnownURL(t.Realm)
	f.Confidence = model.Certain
	f.Evidence = fmt.Sprintf("base_url=%s auth_prefix=%q primary_realm=%s", t.BaseURL, t.AuthPrefix, t.Realm)
	if d := t.Discovery(t.Realm); d != nil {
		f.Evidence += " issuer=" + d.Issuer
	}
	return []*model.Finding{f}, nil
}

type oidcDiscovery struct{ module.Base }

func (m *oidcDiscovery) Info() module.Info {
	return module.Info{
		ID:          "core-oidc-discovery",
		Name:        "OIDC discovery document exposed",
		Description: "The realm publishes an OpenID Connect discovery document with its endpoint map.",
		Severity:    model.Info,
		Category:    "recon",
		Tags:        []string{"keycloak", "oidc", "recon"},
		Source:      "native",
	}
}

func (m *oidcDiscovery) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	var findings []*model.Finding
	realms := tc.Target.RealmsOrPrimary()
	for _, realm := range realms {
		d := tc.Target.Discovery(realm)
		if d == nil {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = realm
		f.Endpoint = tc.Target.WellKnownURL(realm)
		f.Confidence = model.Certain
		f.Evidence = "issuer=" + d.Issuer + " grant_types=" + strings.Join(d.GrantTypesSupported, ",")
		if resp, err := tc.HTTP.Get(ctx, f.Endpoint, httpclient.WithNoCache()); err == nil {
			f.Request, f.Response = resp.Evidence()
		}
		f.Realm = realm
		findings = append(findings, f)
	}
	return findings, nil
}

type clientEnumeration struct{ module.Base }

func (m *clientEnumeration) Info() module.Info {
	return module.Info{
		ID:          "core-client-enumeration",
		Name:        "OIDC client identifiers enumerated",
		Description: "Public OIDC client identifiers were discovered through the token endpoint response oracle.",
		Severity:    model.Info,
		Category:    "recon",
		Tags:        []string{"keycloak", "client", "recon"},
		Source:      "native",
	}
}

func (m *clientEnumeration) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if len(tc.Target.Clients) == 0 {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = tc.Realm()
	f.Endpoint = tc.Target.Endpoint(tc.Realm(), "token")
	f.Confidence = model.Certain
	f.Evidence = "clients=" + strings.Join(tc.Target.Clients, ", ")
	if direct := tc.Target.Metadata("clients_direct_grant"); direct != "" {
		f.Evidence += "; direct-grant=" + direct
	}
	return []*model.Finding{f}, nil
}

type versionFingerprint struct{ module.Base }

func (m *versionFingerprint) Info() module.Info {
	return module.Info{
		ID:          "core-version-fingerprint",
		Name:        "Keycloak version fingerprint",
		Description: "Reports the detected Keycloak version or the available unauthenticated fingerprint indicators.",
		Severity:    model.Info,
		Category:    "recon",
		Tags:        []string{"keycloak", "version", "recon"},
		Source:      "native",
	}
}

func (m *versionFingerprint) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	t := tc.Target
	f := tc.NewFinding(m.Info())
	f.Realm = t.Realm
	f.Confidence = model.Firm
	if v := t.VersionString(); v != "" {
		f.Evidence = fmt.Sprintf("detected version %s via %s", v, t.VersionSource)
		if t.VersionSource != "" && strings.Contains(t.VersionSource, "authenticated") {
			f.Evidence += " (requires credentials, not unauthenticated disclosure)"
		}
		return []*model.Finding{f}, nil
	}
	if t.VersionHint != "" {
		f.Evidence = "version not directly disclosed; fingerprint hints: " + t.VersionHint
		f.Confidence = model.Tentative
		return []*model.Finding{f}, nil
	}
	f.Evidence = "version could not be determined without credentials; behaviour checks were used where possible"
	f.Confidence = model.Tentative
	return []*model.Finding{f}, nil
}

type spaKeycloakConfig struct{ module.Base }

func (m *spaKeycloakConfig) Info() module.Info {
	return module.Info{
		ID:   "core-spa-keycloak-config",
		Name: "Keycloak realm and client identity exposed in the front-end bundle",
		Description: "The application's JavaScript bundle contains the Keycloak adapter configuration (auth server URL, realm and client id). " +
			"Any unauthenticated visitor can extract the tenant realm, OIDC client and login/token endpoints from it.",
		Severity: model.Info,
		Category: "recon",
		Tags:     []string{"keycloak", "spa", "exposure", "recon"},
		Remediation: "This is normal for browser-based OIDC clients, but treat the realm/client as public information: " +
			"disable the password grant, keep redirect URIs strict, enable brute-force protection, and avoid exposing admin/master realms publicly.",
		Source: "native",
	}
}

func (m *spaKeycloakConfig) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	realm := tc.Target.Metadata("spa_realm")
	clientID := tc.Target.Metadata("spa_client")
	endpoint := tc.Target.Metadata("spa_endpoint")
	if realm == "" && clientID == "" && endpoint == "" {
		return nil, nil
	}
	parts := make([]string, 0, 3)
	if endpoint != "" {
		parts = append(parts, "url="+endpoint)
	}
	if realm != "" {
		parts = append(parts, "realm="+realm)
	}
	if clientID != "" {
		parts = append(parts, "clientId="+clientID)
	}
	f := tc.NewFinding(m.Info())
	f.Realm = realm
	f.Endpoint = endpoint
	f.Confidence = model.Certain
	f.Evidence = "SPA bundle exposes the Keycloak adapter config (" + strings.Join(parts, ", ") +
		"); the tenant realm, client id and login/token endpoints are enumerable without authentication"
	return []*model.Finding{f}, nil
}

type adminConsoleReachable struct{ module.Base }

func (m *adminConsoleReachable) Info() module.Info {
	return module.Info{
		ID:          "core-admin-console-reachable",
		Name:        "Keycloak admin console is reachable",
		Description: "The administration console path answers without authentication and remains internet reachable.",
		Severity:    model.Info,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "admin", "exposure"},
		Source:      "native",
	}
}

func (m *adminConsoleReachable) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	var findings []*model.Finding
	for _, realm := range tc.Target.RealmsOrPrimary() {
		consoleURL := tc.Target.URL("/admin/" + url.PathEscape(realm) + "/console/")
		resp, err := tc.HTTP.Get(ctx, consoleURL,
			httpclient.WithFollowRedirects(false),
			httpclient.WithNoCache())
		if err != nil || resp.Status != 200 {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = realm
		f.Endpoint = consoleURL
		f.Confidence = model.Certain
		f.Request, f.Response = resp.Evidence()
		f.Evidence = "console responds with the admin console single page application; restrict /admin to trusted networks"
		findings = append(findings, f)
	}
	return findings, nil
}
