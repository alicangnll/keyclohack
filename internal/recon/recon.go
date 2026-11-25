// Package recon gathers and renders a rich Keycloak reconnaissance summary:
// realms, clients, endpoints, version fingerprints and per-realm login settings.
package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/build"
	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

// Report is the complete reconnaissance result for one target.
type Report struct {
	Tool            string          `json:"tool"`
	ToolVersion     string          `json:"tool_version"`
	URL             string          `json:"url"`
	BaseURL         string          `json:"base_url"`
	AuthPrefix      string          `json:"auth_prefix,omitempty"`
	PrimaryRealm    string          `json:"primary_realm"`
	Version         string          `json:"version,omitempty"`
	VersionSource   string          `json:"version_source,omitempty"`
	VersionHints    []string        `json:"version_hints,omitempty"`
	Server          string          `json:"server,omitempty"`
	Edge            target.EdgeInfo `json:"edge"`
	Frontend        *Frontend       `json:"frontend,omitempty"`
	LoginTheme      string          `json:"login_theme,omitempty"`
	LoginTitle      string          `json:"login_title,omitempty"`
	SocialProviders int             `json:"social_providers"`
	ExternalIDP     string          `json:"external_idp,omitempty"`
	AccountTheme    string          `json:"account_theme,omitempty"`
	AdminTheme      string          `json:"admin_theme,omitempty"`
	Realms          []Realm         `json:"realms"`
}

// Frontend is the Keycloak adapter configuration found in the SPA bundle.
type Frontend struct {
	Realm    string `json:"realm,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

// Realm is the reconnaissance summary of one realm.
type Realm struct {
	Name           string              `json:"name"`
	Issuer         string              `json:"issuer"`
	Endpoints      map[string]string   `json:"endpoints,omitempty"`
	Scopes         []string            `json:"scopes,omitempty"`
	GrantTypes     []string            `json:"grant_types,omitempty"`
	ResponseTypes  []string            `json:"response_types,omitempty"`
	ResponseModes  []string            `json:"response_modes,omitempty"`
	AuthMethods    []string            `json:"token_endpoint_auth_methods,omitempty"`
	PKCEMethods    []string            `json:"code_challenge_methods,omitempty"`
	Claims         []string            `json:"claims_supported,omitempty"`
	OAuthMetadata  string              `json:"oauth_authorization_server_metadata,omitempty"`
	WebFinger      string              `json:"webfinger,omitempty"`
	Registration   string              `json:"registration"`
	ForgotPassword string              `json:"forgot_password"`
	AccountConsole string              `json:"account_console"`
	AdminConsole   string              `json:"admin_console"`
	Clients        []target.ClientInfo `json:"clients"`
}

// Gather performs the reconnaissance queries (all non-destructive GETs plus the
// existing client enumeration oracle).
func Gather(ctx context.Context, t *target.Target, opts *config.Options) (*Report, error) {
	if t == nil {
		return nil, fmt.Errorf("nil target")
	}
	rep := &Report{
		Tool:          "keyclohack",
		ToolVersion:   build.Version,
		URL:           t.InputURL,
		BaseURL:       t.BaseURL,
		AuthPrefix:    t.AuthPrefix,
		PrimaryRealm:  t.Realm,
		Version:       t.VersionString(),
		VersionSource: t.VersionSource,
		VersionHints:  splitHints(t.VersionHint),
		Server:        t.Metadata("server_header"),
	}
	if edge, err := t.DetectEdgeWAF(ctx); err == nil {
		rep.Edge = edge
	}
	if realm, clientID, endpoint := t.Metadata("spa_realm"), t.Metadata("spa_client"), t.Metadata("spa_endpoint"); realm != "" || clientID != "" || endpoint != "" {
		rep.Frontend = &Frontend{Realm: realm, ClientID: clientID, Endpoint: endpoint}
	}
	login := inspectLoginPage(ctx, t)
	rep.LoginTheme = login.theme
	rep.LoginTitle = login.title
	rep.SocialProviders = login.socialProviders
	rep.ExternalIDP = login.externalIDP
	rep.AccountTheme = detectTheme(ctx, t, "account")
	rep.AdminTheme = detectTheme(ctx, t, "admin")

	realms := t.RealmsOrPrimary()
	sort.SliceStable(realms, func(i, j int) bool {
		if realms[i] == t.Realm {
			return true
		}
		if realms[j] == t.Realm {
			return false
		}
		return realms[i] < realms[j]
	})
	for _, name := range realms {
		d := t.Discovery(name)
		if d == nil {
			continue
		}
		realm := Realm{
			Name:           name,
			Issuer:         d.Issuer,
			Endpoints:      endpoints(d),
			Scopes:         d.ScopesSupported,
			GrantTypes:     d.GrantTypesSupported,
			ResponseTypes:  d.ResponseTypesSupported,
			ResponseModes:  d.ResponseModesSupported,
			AuthMethods:    d.TokenEndpointAuthMethodsSupported,
			PKCEMethods:    d.CodeChallengeMethodsSupported,
			Claims:         d.ClaimsSupported,
			OAuthMetadata:  probeOAuthMetadata(ctx, t, name),
			WebFinger:      probeWebFinger(ctx, t),
			Registration:   probeRegistration(ctx, t, name, d.Issuer),
			ForgotPassword: probeForgotPassword(ctx, t, name),
			AccountConsole: probeAccountConsole(ctx, t, name),
			AdminConsole:   probeAdminConsole(ctx, t, name),
			Clients:        target.EnumerateClients(ctx, t, name, opts),
		}
		rep.Realms = append(rep.Realms, realm)
	}
	sort.Slice(rep.Realms, func(i, j int) bool {
		if rep.Realms[i].Name == t.Realm {
			return true
		}
		if rep.Realms[j].Name == t.Realm {
			return false
		}
		return rep.Realms[i].Name < rep.Realms[j].Name
	})
	return rep, nil
}

func splitHints(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func endpoints(d *target.OIDCConfig) map[string]string {
	if d == nil {
		return nil
	}
	out := map[string]string{}
	set := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			out[key] = value
		}
	}
	set("issuer", d.Issuer)
	set("authorization", d.AuthorizationEndpoint)
	set("token", d.TokenEndpoint)
	set("logout", d.EndSessionEndpoint)
	set("userinfo", d.UserinfoEndpoint)
	set("registration", d.RegistrationEndpoint)
	set("jwks", d.JWKSURI)
	set("device", d.DeviceAuthorizationEndpoint)
	set("introspection", d.IntrospectionEndpoint)
	set("revocation", d.RevocationEndpoint)
	set("par", d.PushedAuthorizationRequestEndpoint)
	set("ciba", d.BackchannelAuthenticationEndpoint)
	return out
}

func probeRegistration(ctx context.Context, t *target.Target, realm, issuer string) string {
	q := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {strings.TrimRight(issuer, "/") + "/account/"},
		"response_type": {"code"},
		"scope":         {"openid"},
	}
	u := t.RealmPath(realm, "protocol/openid-connect/registrations") + "?" + q.Encode()
	resp, err := t.HTTP.Get(ctx, u,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil {
		return "unknown"
	}
	body := strings.ToLower(resp.Text())
	if resp.Status == 200 && strings.Contains(body, "password-confirm") && strings.Contains(body, "registration") {
		return "enabled"
	}
	if resp.Status == 400 || strings.Contains(body, "sign in to") {
		return "disabled"
	}
	return "unknown"
}

func probeForgotPassword(ctx context.Context, t *target.Target, realm string) string {
	u := t.RealmPath(realm, "login-actions/reset-credentials") + "?client_id=account"
	resp, err := t.HTTP.Get(ctx, u,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil {
		return "unknown"
	}
	body := strings.ToLower(resp.Text())
	switch {
	case resp.Status == 200 && (strings.Contains(body, "forgot your password") || strings.Contains(body, "password")):
		return "enabled"
	case resp.Status == 400 || strings.Contains(body, "sign in to"):
		return "disabled"
	}
	return "unknown"
}

func probeAccountConsole(ctx context.Context, t *target.Target, realm string) string {
	resp, err := t.HTTP.Get(ctx, t.AccountURL(realm),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	if err != nil || resp == nil {
		return "unknown"
	}
	loc := strings.ToLower(resp.Location())
	body := strings.ToLower(resp.Text())
	switch {
	case resp.Status >= 300 && resp.Status < 400 && strings.Contains(loc, "protocol/openid-connect/auth"):
		return "enabled (login redirect)"
	case resp.Status == 200 && (strings.Contains(body, "keycloak account management") || strings.Contains(body, "account/keycloak")):
		return "enabled"
	case resp.Status == 404:
		return "disabled"
	}
	return "unknown"
}

func probeAdminConsole(ctx context.Context, t *target.Target, realm string) string {
	u := t.URL("/admin/" + url.PathEscape(realm) + "/console/")
	resp, err := t.HTTP.Get(ctx, u,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	if err != nil || resp == nil {
		return "unknown"
	}
	switch {
	case resp.Status == 200:
		return "reachable"
	case resp.Status >= 300 && resp.Status < 400:
		return "reachable (redirect)"
	case resp.Status == 403 || resp.Status == 404:
		return "restricted"
	}
	return "unknown"
}

// detectTheme fetches a Keycloak UI page and extracts the theme name used.
func detectTheme(ctx context.Context, t *target.Target, kind string) string {
	realm := t.Realm
	if realm == "" {
		realm = "master"
	}
	var targetURL string
	switch kind {
	case "admin":
		targetURL = t.URL("/admin/" + url.PathEscape(realm) + "/console/")
	case "account":
		targetURL = t.AccountURL(realm)
	case "login":
		authEP := t.Endpoint(realm, "authorization")
		if authEP == "" {
			return ""
		}
		issuer := realmIssuer(t, realm)
		q := url.Values{
			"client_id":     {"account"},
			"redirect_uri":  {issuer + "/account/"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		targetURL = authEP + "?" + q.Encode()
	}
	resp, err := t.HTTP.Get(ctx, targetURL,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil || resp.Status != 200 {
		return ""
	}
	body := resp.Text()
	themePattern := regexp.MustCompile("(?i)/" + regexp.QuoteMeta(kind) + "/([A-Za-z0-9._-]+)/")
	if m := themePattern.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	return ""
}

func realmIssuer(t *target.Target, realm string) string {
	if d := t.Discovery(realm); d != nil && d.Issuer != "" {
		return strings.TrimRight(d.Issuer, "/")
	}
	return strings.TrimRight(t.URL("/realms/"+url.PathEscape(realm)), "/")
}

type loginPageInfo struct {
	theme           string
	title           string
	socialProviders int
	externalIDP     string
}

var (
	titleRe          = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	themeRe          = regexp.MustCompile(`(?i)/login/([A-Za-z0-9._-]+)/`)
	socialProviderRe = regexp.MustCompile(`(?i)class=["'][^"']*kc-social-provider(?:["' ])`)
)

// inspectLoginPage loads the realm login page (via the built-in account
// client) and extracts the theme, title and whether external identity
// providers are configured.
func inspectLoginPage(ctx context.Context, t *target.Target) loginPageInfo {
	info := loginPageInfo{externalIDP: "unknown"}
	realm := t.Realm
	if realm == "" {
		realm = "master"
	}
	authEP := t.Endpoint(realm, "authorization")
	if authEP == "" {
		return info
	}
	issuer := realmIssuer(t, realm)
	q := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {issuer + "/account/"},
		"response_type": {"code"},
		"scope":         {"openid"},
	}
	resp, err := t.HTTP.Get(ctx, authEP+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil || resp.Status != 200 {
		return info
	}
	body := resp.Text()
	if m := titleRe.FindStringSubmatch(body); len(m) == 2 {
		info.title = strings.TrimSpace(m[1])
	}
	if m := themeRe.FindStringSubmatch(body); len(m) == 2 {
		info.theme = m[1]
	}
	lower := strings.ToLower(body)
	info.socialProviders = len(socialProviderRe.FindAllString(body, -1))
	if strings.Contains(lower, "kc-social-providers") {
		if info.socialProviders > 0 {
			info.externalIDP = fmt.Sprintf("%d configured", info.socialProviders)
		} else {
			info.externalIDP = "none detected"
		}
	}
	return info
}

// RenderJSON writes the report as indented JSON.
func RenderJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// probeOAuthMetadata checks RFC 8414 metadata for capability inventory.
func probeOAuthMetadata(ctx context.Context, t *target.Target, realm string) string {
	resp, err := t.HTTP.Get(ctx, t.OAuthMetadataURL(realm), httpclient.WithNoCache(), httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil || resp.Status != 200 || !resp.IsJSON() {
		return ""
	}
	return "available: " + strings.TrimSpace(t.OAuthMetadataURL(realm))
}

// probeWebFinger checks whether email/account discovery is exposed.
func probeWebFinger(ctx context.Context, t *target.Target) string {
	q := url.Values{"resource": {"acct:keyclohack@example.invalid"}}
	resp, err := t.HTTP.Get(ctx, t.WebFingerURL()+"?"+q.Encode(), httpclient.WithNoCache(), httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil {
		return ""
	}
	switch resp.Status {
	case 200:
		return "enabled (HTTP 200)"
	case 400, 404:
		return "not exposed (HTTP " + strings.TrimSpace(fmt.Sprint(resp.Status)) + ")"
	}
	return ""
}
