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

// redirectCanary is the off-site destination used by the open redirect checks.
const redirectCanary = "https://example.com/"

// redirectCanaryHost is the host accepted by the open redirect checks.
const redirectCanaryHost = "example.com"

// isRedirectStatus reports whether status is an HTTP redirect status.
func isRedirectStatus(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// logoutEndpoint returns the realm logout endpoint, falling back to the
// standard well-known path when discovery is unavailable.
func logoutEndpoint(tc *module.Context) string {
	if tc == nil || tc.Target == nil {
		return ""
	}
	realm := tc.Realm()
	if ep := tc.Target.Endpoint(realm, "logout"); ep != "" {
		return ep
	}
	return tc.Target.RealmPath(realm, "protocol/openid-connect/logout")
}

// withQuery appends a query string to an endpoint that may already carry one.
func withQuery(endpoint, query string) string {
	if query == "" {
		return endpoint
	}
	if strings.Contains(endpoint, "?") {
		return endpoint + "&" + query
	}
	return endpoint + "?" + query
}

func openRedirectLogoutInfo() module.Info {
	return module.Info{
		ID:       "core-open-redirect-logout",
		Name:     "Logout endpoint open redirect via redirect_uri",
		Severity: model.Medium,
		Category: "misconfig",
		Tags:     []string{"keycloak", "open-redirect", "oauth", "logout"},
		Description: "Keycloak releases before 18.0.0 accepted an arbitrary redirect_uri on the OIDC logout " +
			"endpoint. This check requests the logout endpoint with an off-site redirect_uri and reports a " +
			"finding only when the server answers with a redirect to that host.",
		Impact: "An attacker can craft a trusted Keycloak logout link that forwards the victim to an attacker " +
			"controlled site, which enables phishing and OAuth flow abuse. On current releases the same " +
			"behaviour would require a proxy or custom deployment that reintroduced the parameter.",
		Remediation: "Upgrade to Keycloak 18.0.0 or later. On current releases use post_logout_redirect_uri " +
			"together with id_token_hint and keep the client logout redirect list strict.",
		References: []string{
			"https://www.keycloak.org/docs/latest/securing_apps/#logout-endpoint",
			"https://github.com/advisories/GHSA-rvjg-gxwx-j5gf",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type openRedirectLogout struct{ module.Base }

func newOpenRedirectLogout() *openRedirectLogout {
	return &openRedirectLogout{Base: module.NewBase(openRedirectLogoutInfo())}
}

func (m *openRedirectLogout) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	endpoint := logoutEndpoint(tc)
	if endpoint == "" {
		return nil, nil
	}
	target := withQuery(endpoint, "redirect_uri="+url.QueryEscape(redirectCanary))
	resp, err := tc.HTTP.Get(ctx, target,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
	if err != nil {
		return nil, nil
	}
	if !isRedirectStatus(resp.Status) || !offsiteRedirect(resp.Location(), redirectCanaryHost) {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.Realm = tc.Realm()
	f.Confidence = model.Certain
	attachEvidence(f, resp)
	f.Evidence = fmt.Sprintf("logout endpoint answered HTTP %d with Location %s", resp.Status, resp.Location())
	return []*model.Finding{f}, nil
}

func openRedirectPostLogoutInfo() module.Info {
	return module.Info{
		ID:       "core-open-redirect-post-logout",
		Name:     "Logout endpoint open redirect via post_logout_redirect_uri",
		Severity: model.Medium,
		Category: "misconfig",
		Tags:     []string{"keycloak", "open-redirect", "oauth", "logout"},
		Description: "Requests the OIDC logout endpoint with an off-site post_logout_redirect_uri and a known " +
			"client_id. A finding is reported only when the server immediately redirects to that host without " +
			"a logout confirmation page or a valid id_token_hint.",
		Impact: "A crafted logout link can bounce the victim to an attacker controlled site (phishing, " +
			"credential harvesting) if the client logout redirect list is too permissive.",
		Remediation: "Keep post-logout redirect URIs strict, require id_token_hint, and upgrade to a current " +
			"Keycloak release where unauthenticated post_logout_redirect_uri is not followed.",
		References: []string{
			"https://www.keycloak.org/docs/latest/securing_apps/#logout-endpoint",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type openRedirectPostLogout struct{ module.Base }

func newOpenRedirectPostLogout() *openRedirectPostLogout {
	return &openRedirectPostLogout{Base: module.NewBase(openRedirectPostLogoutInfo())}
}

func (m *openRedirectPostLogout) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	endpoint := logoutEndpoint(tc)
	if endpoint == "" {
		return nil, nil
	}
	clients := clientCandidates(tc, "account")
	if len(clients) > 6 {
		clients = clients[:6]
	}
	for _, clientID := range clients {
		query := "post_logout_redirect_uri=" + url.QueryEscape(redirectCanary) + "&client_id=" + url.QueryEscape(clientID)
		resp, err := tc.HTTP.Get(ctx, withQuery(endpoint, query),
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
		if err != nil {
			return nil, nil
		}
		if !isRedirectStatus(resp.Status) || !offsiteRedirect(resp.Location(), redirectCanaryHost) {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = tc.Realm()
		f.Confidence = model.Certain
		attachEvidence(f, resp)
		f.Evidence = fmt.Sprintf("logout endpoint with client_id=%s answered HTTP %d with Location %s",
			clientID, resp.Status, resp.Location())
		return []*model.Finding{f}, nil
	}
	return nil, nil
}

func redirectURIWildcardInfo() module.Info {
	return module.Info{
		ID:       "core-redirect-uri-wildcard",
		Name:     "OAuth client accepts an arbitrary foreign redirect_uri",
		Severity: model.High,
		Category: "auth",
		Tags:     []string{"keycloak", "oauth", "redirect-uri", "open-redirect", "code-interception"},
		Description: "For every known OAuth client the authorization endpoint is asked to accept an " +
			"attacker-chosen redirect_uri on an unrelated host. A client that renders the login page instead " +
			"of a redirect_uri validation error has a permissive redirect URI allowlist (wildcard or missing).",
		Impact: "A permissive redirect URI allowlist lets an attacker receive the authorization code or token " +
			"for a logged-in victim, which enables account takeover of the connected application.",
		Remediation: "Restrict Valid Redirect URIs on every client to exact HTTPS URLs (no wildcards, no " +
			"http://localhost entries unless required). Review clients created by self-service registration.",
		References: []string{
			"https://www.keycloak.org/docs/latest/server_admin/#_oidc_clients",
			"https://github.com/advisories/GHSA-mpwq-j3xf-7m5w",
			"https://github.com/advisories/GHSA-mrv8-pqfj-7gp5",
			"https://github.com/advisories/GHSA-72vp-xfrc-42xm",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type redirectURIWildcard struct{ module.Base }

func newRedirectURIWildcard() *redirectURIWildcard {
	return &redirectURIWildcard{Base: module.NewBase(redirectURIWildcardInfo())}
}

func (m *redirectURIWildcard) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	authEP := ""
	if tc.Target.Discovery(tc.Realm()) != nil {
		authEP = tc.Target.Discovery(tc.Realm()).AuthorizationEndpoint
	}
	if authEP == "" {
		authEP = tc.Target.Endpoint(tc.Realm(), "authorization")
	}
	if authEP == "" {
		return nil, nil
	}
	client := tc.Fork()
	if client == nil {
		client = tc.HTTP
	}
	clients := clientCandidates(tc, "account", "security-admin-console", "admin-cli")
	if len(clients) > 8 {
		clients = clients[:8]
	}
	var findings []*model.Finding
	for _, clientID := range clients {
		probe := "https://" + redirectCanaryHost + "/kc-" + randHex(6)
		query := url.Values{
			"client_id":     {clientID},
			"redirect_uri":  {probe},
			"response_type": {"code"},
			"scope":         {"openid"},
			"state":         {randState()},
		}
		resp, err := client.Get(ctx, authEP+"?"+query.Encode(),
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
		if err != nil {
			return findings, nil
		}
		accepted := false
		switch {
		case resp.Status == 200 && !looksLikeAuthError(resp.Text()) && firstForm(resp.Text()) != nil:
			accepted = true
		case isRedirectStatus(resp.Status) && offsiteRedirect(resp.Location(), redirectCanaryHost):
			accepted = true
		}
		if !accepted {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.Realm = tc.Realm()
		f.Confidence = model.Firm
		attachEvidence(f, resp)
		f.Evidence = fmt.Sprintf("client %q accepted redirect_uri %s (HTTP %d)", clientID, probe, resp.Status)
		findings = append(findings, f)
	}
	return findings, nil
}
