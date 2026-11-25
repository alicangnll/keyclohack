package target

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// builtinRealms are common realm names probed during discovery.
var builtinRealms = []string{
	"master", "admin", "keycloak", "test", "dev", "demo", "app", "internal",
	"staging", "stage", "prod", "production", "employees", "customers",
	"default", "sso", "realm", "main", "users", "portal", "api", "security",
}

// builtinClients are common OIDC client ids probed during discovery.
var builtinClients = []string{
	"admin-cli", "account", "account-console", "security-admin-console",
	"broker", "realm-management", "master-realm", "direct-grant", "web",
	"frontend", "app", "mobile", "api", "cli", "grafana", "kubernetes",
	"kubernetes-bearer", "token-exchange", "backend", "spa", "console",
}

// TokenResponse is a Keycloak token endpoint response.
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	SessionState     string `json:"session_state"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// ServerInfo is the subset of /admin/serverinfo used by the scanner.
type ServerInfo struct {
	SystemInfo struct {
		Version    string `json:"version"`
		ServerTime string `json:"serverTime"`
		Uptime     string `json:"uptime"`
	} `json:"systemInfo"`
}

// Discover locates the Keycloak context path, realms, OIDC clients and version.
func Discover(ctx context.Context, t *Target, opts *config.Options) error {
	if t == nil || t.HTTP == nil {
		return fmt.Errorf("target has no HTTP client")
	}
	if opts == nil {
		d := config.Default()
		opts = &d
	}
	base, prefix, locatedRealm, cfg, serverHeader, err := locate(ctx, t)
	if err != nil {
		return err
	}
	t.BaseURL = base
	t.AuthPrefix = prefix
	if serverHeader != "" {
		t.SetMetadata("server_header", serverHeader)
	}
	if locatedRealm != "" {
		t.AddRealm(locatedRealm)
		t.SetDiscovery(locatedRealm, cfg)
		t.Realm = locatedRealm
	}
	if len(opts.Realms) > 0 {
		t.Realm = opts.Realms[0]
	}

	// Realm enumeration.
	hits := probeRealms(ctx, t, realmCandidates(opts, locatedRealm))
	for _, hit := range hits {
		if hit.cfg != nil {
			t.AddRealm(hit.realm)
			t.SetDiscovery(hit.realm, hit.cfg)
		}
	}
	if t.Discovery(t.Realm) == nil && locatedRealm != "" && t.Discovery(locatedRealm) != nil {
		t.Realm = locatedRealm
	}
	if t.Discovery(t.Realm) == nil {
		for _, realm := range t.RealmsOrPrimary() {
			if t.Discovery(realm) != nil {
				t.Realm = realm
				break
			}
		}
	}

	enumerateClients(ctx, t, opts)
	detectVersion(ctx, t, opts)
	t.Log.Info("discovery complete",
		"base", t.BaseURL, "realm", t.Realm, "realms", t.Realms,
		"clients", t.Clients, "version", t.VersionString(), "authenticated", t.Authenticated)
	return nil
}

// locate finds the Keycloak context path and the initial realm discovery.
func locate(ctx context.Context, t *Target) (base, prefix, realm string, cfg *OIDCConfig, server string, err error) {
	candidates := baseCandidates(t)
	var lastErr error
	for _, candidate := range candidates {
		body, header, status, gerr := fetchWellKnown(ctx, t, candidate, "master")
		if gerr != nil {
			lastErr = gerr
			continue
		}
		if status != 200 {
			lastErr = fmt.Errorf("realm master discovery at %s returned HTTP %d", candidate, status)
			continue
		}
		parsed := parseOIDC(body)
		if parsed == nil || parsed.Issuer == "" {
			lastErr = fmt.Errorf("realm master discovery at %s is not a valid OIDC document", candidate)
			continue
		}
		u, uerr := url.Parse(candidate)
		if uerr != nil {
			lastErr = uerr
			continue
		}
		foundRealm := realmFromIssuer(parsed.Issuer)
		if foundRealm == "" {
			foundRealm = "master"
		}
		return candidate, strings.TrimRight(u.Path, "/"), foundRealm, parsed, header.Get("Server"), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no Keycloak OIDC discovery endpoint found")
	}
	return "", "", "", nil, "", fmt.Errorf("keycloak discovery failed: %w", lastErr)
}

func baseCandidates(t *Target) []string {
	base := strings.TrimRight(t.BaseURL, "/")
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimRight(s, "/")
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(base)
	if strings.HasSuffix(base, "/auth") {
		add(strings.TrimSuffix(base, "/auth"))
	} else {
		add(base + "/auth")
	}
	if strings.HasPrefix(base, "https://") {
		httpBase := "http://" + strings.TrimPrefix(base, "https://")
		add(httpBase)
		if !strings.HasSuffix(httpBase, "/auth") {
			add(httpBase + "/auth")
		}
	}
	return out
}

func fetchWellKnown(ctx context.Context, t *Target, base, realm string) ([]byte, http.Header, int, error) {
	u := strings.TrimRight(base, "/") + "/realms/" + url.PathEscape(realm) + "/.well-known/openid-configuration"
	resp, err := t.HTTP.Get(ctx, u,
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "application/json"),
		httpclient.WithNoCache())
	if err != nil {
		return nil, nil, 0, err
	}
	return resp.Body, resp.Header, resp.Status, nil
}

func parseOIDC(body []byte) *OIDCConfig {
	var cfg OIDCConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err == nil {
		cfg.Raw = raw
	}
	return &cfg
}

func realmFromIssuer(issuer string) string {
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil {
		return ""
	}
	p := strings.TrimRight(u.Path, "/")
	idx := strings.LastIndex(p, "/realms/")
	if idx < 0 {
		return ""
	}
	realm := strings.Trim(strings.TrimPrefix(p[idx:], "/realms/"), "/")
	if i := strings.Index(realm, "/"); i >= 0 {
		realm = realm[:i]
	}
	if unescaped, uerr := url.PathUnescape(realm); uerr == nil {
		realm = unescaped
	}
	return realm
}

func realmCandidates(opts *config.Options, located string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	for _, r := range opts.Realms {
		add(r)
	}
	add(located)
	for _, r := range builtinRealms {
		add(r)
	}
	for _, r := range readLines(opts.RealmWordlist) {
		add(r)
	}
	return out
}

type realmHit struct {
	realm string
	cfg   *OIDCConfig
	err   error
}

func probeRealms(ctx context.Context, t *Target, candidates []string) []realmHit {
	const workers = 8
	hits := make([]realmHit, len(candidates))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, realm := range candidates {
		wg.Add(1)
		go func(i int, realm string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			body, _, status, err := fetchWellKnown(ctx, t, t.BaseURL, realm)
			if err != nil {
				hits[i] = realmHit{realm: realm, err: err}
				return
			}
			if status != 200 {
				hits[i] = realmHit{realm: realm}
				return
			}
			cfg := parseOIDC(body)
			if cfg == nil || cfg.Issuer == "" {
				hits[i] = realmHit{realm: realm}
				return
			}
			hits[i] = realmHit{realm: realm, cfg: cfg}
		}(i, realm)
	}
	wg.Wait()
	return hits
}

// enumerateClients discovers public OIDC clients through the token endpoint
// error oracle (unknown clients answer invalid_client).
func enumerateClients(ctx context.Context, t *Target, opts *config.Options) {
	tokenURL := t.Endpoint(t.Realm, "token")
	if tokenURL == "" {
		return
	}
	var candidates []string
	if d := t.Discovery(t.Realm); d != nil {
		candidates = append(candidates, d.ScopesSupported...)
	}
	candidates = append(candidates, builtinClients...)
	candidates = append(candidates, readLines(opts.ClientWordlist)...)
	seen := map[string]bool{}
	var directGrant []string
	for _, id := range candidates {
		id = strings.TrimSpace(id)
		if id == "" || seen[strings.ToLower(id)] {
			continue
		}
		seen[strings.ToLower(id)] = true
		status, errCode, err := probeClient(ctx, t, tokenURL, id)
		if err != nil {
			continue
		}
		exists := false
		switch {
		case status == 200:
			exists = true
		case status == 401 && strings.EqualFold(errCode, "invalid_client"):
			exists = false
		case status == 403:
			exists = true
		case strings.EqualFold(errCode, "unauthorized_client"),
			strings.EqualFold(errCode, "invalid_grant"),
			strings.EqualFold(errCode, "unsupported_grant_type"),
			strings.EqualFold(errCode, "invalid_request"):
			exists = true
		}
		if !exists {
			continue
		}
		t.AddClient(id)
		if strings.EqualFold(errCode, "invalid_grant") {
			directGrant = append(directGrant, id)
		}
	}
	if len(directGrant) > 0 {
		t.SetMetadata("clients_direct_grant", strings.Join(directGrant, ","))
	}
}

func probeClient(ctx context.Context, t *Target, tokenURL, clientID string) (int, string, error) {
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {clientID},
		"username":   {"keyclohack-probe-user"},
		"password":   {"keyclohack-probe-pass"},
		"scope":      {"openid"},
	}
	resp, err := t.HTTP.PostForm(ctx, tokenURL, form,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil {
		return 0, "", err
	}
	var tokenErr struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(resp.Body, &tokenErr); err != nil {
		return resp.Status, "", nil
	}
	return resp.Status, tokenErr.Error, nil
}

// DirectGrant performs a resource owner password credential grant.
func (t *Target) DirectGrant(ctx context.Context, realm, clientID, username, password string) (*TokenResponse, error) {
	tokenURL := t.Endpoint(realm, "token")
	if tokenURL == "" {
		return nil, fmt.Errorf("realm %s has no token endpoint", realm)
	}
	if strings.TrimSpace(clientID) == "" {
		clientID = "admin-cli"
	}
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {clientID},
		"username":   {username},
		"password":   {password},
		"scope":      {"openid"},
	}
	resp, err := t.HTTP.PostForm(ctx, tokenURL, form,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil {
		return nil, err
	}
	tr := &TokenResponse{}
	if err := json.Unmarshal(resp.Body, tr); err != nil {
		return nil, fmt.Errorf("decode token response (HTTP %d): %w", resp.Status, err)
	}
	if tr.AccessToken == "" {
		if tr.Error != "" {
			return tr, fmt.Errorf("token endpoint: %s: %s", tr.Error, tr.ErrorDescription)
		}
		return tr, fmt.Errorf("token endpoint returned HTTP %d without access_token", resp.Status)
	}
	return tr, nil
}

// ProbeServerInfo reads /admin/serverinfo with the stored admin token and
// records the exact Keycloak version.
func (t *Target) ProbeServerInfo(ctx context.Context) (*ServerInfo, error) {
	if strings.TrimSpace(t.AdminToken) == "" {
		return nil, fmt.Errorf("no admin access token available")
	}
	resp, err := t.HTTP.Get(ctx, t.ServerInfoURL(),
		httpclient.WithHeader("Authorization", "Bearer "+t.AdminToken),
		httpclient.WithHeader("Accept", "application/json"),
		httpclient.WithFollowRedirects(false),
		httpclient.WithNoCache())
	if err != nil {
		return nil, err
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("serverinfo returned HTTP %d", resp.Status)
	}
	var si ServerInfo
	if err := json.Unmarshal(resp.Body, &si); err != nil {
		return nil, fmt.Errorf("decode serverinfo: %w", err)
	}
	if si.SystemInfo.Version == "" {
		return nil, fmt.Errorf("serverinfo carries no version")
	}
	v, err := version.Parse(si.SystemInfo.Version)
	if err != nil {
		return nil, fmt.Errorf("parse serverinfo version %q: %w", si.SystemInfo.Version, err)
	}
	t.SetVersion(v, "admin/serverinfo (authenticated)")
	t.Authenticated = true
	if si.SystemInfo.ServerTime != "" {
		t.SetMetadata("server_time", si.SystemInfo.ServerTime)
	}
	return &si, nil
}

// detectVersion resolves the Keycloak version when possible and otherwise
// records non-authoritative fingerprint hints.
func detectVersion(ctx context.Context, t *Target, opts *config.Options) {
	if strings.TrimSpace(opts.AdminToken) != "" {
		t.AdminToken = strings.TrimSpace(opts.AdminToken)
		if _, err := t.ProbeServerInfo(ctx); err != nil {
			t.Log.Debug("serverinfo with supplied token failed", "error", err)
		}
	}
	if t.Version == nil && opts.AdminUser != "" {
		realms := []string{t.Realm}
		if !strings.EqualFold(t.Realm, "master") {
			realms = append(realms, "master")
		}
		for _, realm := range realms {
			tr, err := t.DirectGrant(ctx, realm, opts.AdminClientID, opts.AdminUser, opts.AdminPassword)
			if err != nil || tr == nil || tr.AccessToken == "" {
				continue
			}
			t.AdminToken = tr.AccessToken
			if _, err := t.ProbeServerInfo(ctx); err == nil {
				break
			}
		}
	}
	if t.Version == nil {
		// Some deployments expose serverinfo without authentication.
		resp, err := t.HTTP.Get(ctx, t.ServerInfoURL(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithNoCache())
		if err == nil && resp.Status == 200 {
			var si ServerInfo
			if json.Unmarshal(resp.Body, &si) == nil && si.SystemInfo.Version != "" {
				if v, perr := version.Parse(si.SystemInfo.Version); perr == nil {
					t.SetVersion(v, "/admin/serverinfo (unauthenticated)")
				}
			}
		}
	}
	if t.Version == nil {
		t.VersionHint = detectVersionHints(ctx, t)
	}
}

// detectVersionHints gathers behavioural version indicators.
func detectVersionHints(ctx context.Context, t *Target) string {
	var hints []string
	if t.AuthPrefix != "" {
		hints = append(hints, "legacy context path "+t.AuthPrefix+" (pre-17 style deployment)")
	}
	if logoutURL := t.Endpoint(t.Realm, "logout"); logoutURL != "" {
		u := logoutURL
		if strings.Contains(u, "?") {
			u += "&"
		} else {
			u += "?"
		}
		u += "redirect_uri=" + url.QueryEscape("https://example.com/")
		resp, err := t.HTTP.Get(ctx, u, httpclient.WithFollowRedirects(false), httpclient.WithNoCache())
		if err == nil {
			switch {
			case resp.Status >= 300 && resp.Status < 400 && strings.Contains(resp.Location(), "example.com"):
				hints = append(hints, "logout redirect_uri is followed (consistent with <18.0.0)")
			case resp.Status == 200:
				hints = append(hints, "logout shows a confirmation page (consistent with >=18)")
			}
		}
	}
	consoleURL := t.URL("/admin/" + url.PathEscape(t.Realm) + "/console/")
	if resp, err := t.HTTP.Get(ctx, consoleURL, httpclient.WithFollowRedirects(false), httpclient.WithNoCache()); err == nil && resp.Status == 200 {
		body := string(resp.Body)
		switch {
		case strings.Contains(body, "admin/keycloak.v2"):
			hints = append(hints, "admin console uses the keycloak.v2 theme (consistent with >=19)")
		case strings.Contains(body, "admin/keycloak/"):
			hints = append(hints, "admin console uses the legacy theme (consistent with <19)")
		}
	}
	return strings.Join(hints, "; ")
}

func readLines(path string) []string {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
