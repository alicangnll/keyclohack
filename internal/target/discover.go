package target

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// builtinRealms are common realm names probed during discovery.
var builtinRealms = []string{
	"master", "admin", "keycloak", "test", "dev", "demo", "app", "internal",
	"staging", "stage", "prod", "production", "employees", "customers",
	"default", "sso", "realm", "main", "users", "portal", "api", "security",
	"auth", "identity", "idp", "iam", "login", "application", "apps", "web",
	"webapp", "frontend", "backend", "services", "service", "platform", "cloud",
	"integration", "integrations", "partners", "partner", "external", "internals",
	"corporate", "staff", "workforce", "customer", "clients", "client", "tenant",
	"tenants", "licensing", "billing", "payments", "finance", "hr", "crm", "erp",
	"data", "analytics", "reporting", "monitoring", "ops", "devops", "sandbox",
	"qa", "uat", "preprod", "preproduction", "nonprod", "production1", "stage1",
	"demo1", "test1", "dev1", "suppliers", "vendors", "public", "private",
	"managed", "shared", "banking", "insurance", "government", "gov", "enterprise",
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
	tracker := t.Progress()
	if tracker != nil {
		tracker.StartPhase("Keycloak discovery", 0)
		tracker.SetDetail("probing discovery endpoints, redirects and the SPA bundle")
	}
	base, prefix, locatedRealm, cfg, serverHeader, err := discoverBase(ctx, t, opts)
	if err != nil {
		if tracker != nil {
			tracker.Logf("Discovery failed: %v", err)
			tracker.EndPhase()
		}
		return err
	}
	if tracker != nil {
		tracker.SetDetail("base=%s | realm=%s", base, locatedRealm)
		tracker.Logf("Keycloak found: base=%s realm=%s", base, locatedRealm)
		tracker.EndPhase()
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
	realmCandidateList := realmCandidates(t, opts, locatedRealm)
	var foundRealms atomic.Int64
	if tracker != nil {
		tracker.StartPhase("Realm enumeration", len(realmCandidateList))
		tracker.SetDetail("checking %d candidate realms", len(realmCandidateList))
	}
	hits := probeRealms(ctx, t, realmCandidateList, func(realm string, found bool) {
		if found {
			foundRealms.Add(1)
		}
		if tracker != nil {
			tracker.Advance(1)
			tracker.SetDetail("found: %d | last: %s", foundRealms.Load(), realm)
		}
	})
	for _, hit := range hits {
		if hit.cfg != nil {
			t.AddRealm(hit.realm)
			t.SetDiscovery(hit.realm, hit.cfg)
		}
	}
	if tracker != nil {
		// Log after merging the hits; logging before AddRealm historically
		// showed only the seed realm even when enumeration found more.
		tracker.Logf("Realms discovered: %v", t.Realms)
		tracker.EndPhase()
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
	if len(opts.Realms) == 0 {
		if suggested := t.Metadata("suggested_realm"); suggested != "" && t.Discovery(suggested) != nil {
			t.Realm = suggested
		}
	}

	enumerateClients(ctx, t, opts)
	detectVersion(ctx, t, opts)
	if tracker != nil {
		if version := t.VersionString(); version != "" {
			tracker.Logf("Version: %s (%s)", version, t.VersionSource)
		} else if t.VersionHint != "" {
			tracker.Logf("Version: not disclosed (%s)", t.VersionHint)
		} else {
			tracker.Logf("Version: not disclosed")
		}
	}
	t.Log.Info("discovery complete",
		"base", t.BaseURL, "realm", t.Realm, "realms", t.Realms,
		"clients", t.Clients, "version", t.VersionString(), "authenticated", t.Authenticated)
	return nil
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

func realmCandidates(t *Target, opts *config.Options, located string) []string {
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
	for _, r := range hostRealmCandidates(t) {
		add(r)
	}
	for _, r := range builtinRealms {
		add(r)
	}
	for _, r := range readLines(opts.RealmWordlist) {
		add(r)
	}
	return out
}

// hostRealmCandidates derives realm name guesses from the target hostname so
// that an application realm such as "maistro" is found on
// maistro-platform.example.com even when the front-end hides it.
func hostRealmCandidates(t *Target) []string {
	if t == nil {
		return nil
	}
	u, err := url.Parse(t.BaseURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	label := strings.Split(host, ".")[0]
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 2 || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(label)
	for _, part := range strings.FieldsFunc(label, func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	}) {
		add(part)
	}
	return out
}

type realmHit struct {
	realm string
	cfg   *OIDCConfig
	err   error
}

func probeRealms(ctx context.Context, t *Target, candidates []string, onResult func(realm string, found bool)) []realmHit {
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
			found := false
			if err == nil && status == 200 {
				if cfg := parseOIDC(body); cfg != nil && cfg.Issuer != "" {
					hits[i] = realmHit{realm: realm, cfg: cfg}
					found = true
				}
			}
			if !found {
				hits[i] = realmHit{realm: realm, err: err}
			}
			if onResult != nil {
				onResult(realm, found)
			}
		}(i, realm)
	}
	wg.Wait()
	return hits
}

// enumerateClients discovers the clients of the primary realm and records
// them on the target, including which ones allow the password grant.
func enumerateClients(ctx context.Context, t *Target, opts *config.Options) {
	infos := EnumerateClients(ctx, t, t.Realm, opts)
	var directGrant []string
	for _, info := range infos {
		if !info.Exists {
			continue
		}
		t.AddClient(info.ID)
		if info.DirectGrant {
			directGrant = append(directGrant, info.ID)
		}
	}
	if len(directGrant) > 0 {
		t.SetMetadata("clients_direct_grant", strings.Join(directGrant, ","))
	}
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
	var versionProbeErrors []string
	if strings.TrimSpace(opts.AdminToken) != "" {
		t.AdminToken = strings.TrimSpace(opts.AdminToken)
		if _, err := t.ProbeServerInfo(ctx); err != nil {
			t.Log.Debug("serverinfo with supplied token failed", "error", err)
			versionProbeErrors = append(versionProbeErrors, "supplied admin token: "+err.Error())
		}
	}
	if t.Version == nil && opts.AdminUser != "" {
		// Try every discovered realm, not just the primary and master. This
		// matters when the supplied admin user belongs to a non-primary realm.
		realms := versionCandidateRealms(t)
		clients := versionAuthClients(opts.AdminClientID)
		authSucceeded := false
		var authErrors []string
		for _, realm := range realms {
			for _, clientID := range clients {
				tr, err := t.DirectGrant(ctx, realm, clientID, opts.AdminUser, opts.AdminPassword)
				if err != nil || tr == nil || tr.AccessToken == "" {
					if err != nil {
						authErrors = append(authErrors, "realm "+realm+", client "+clientID+": "+err.Error())
					}
					continue
				}
				authSucceeded = true
				t.AdminToken = tr.AccessToken
				t.Authenticated = true
				if _, err := t.ProbeServerInfo(ctx); err == nil {
					return
				} else {
					versionProbeErrors = append(versionProbeErrors, "realm "+realm+", client "+clientID+": serverinfo: "+err.Error())
				}
			}
		}
		if t.Version == nil {
			if authSucceeded {
				hint := "admin/user credentials authenticated, but /admin/serverinfo was not readable; supply a realm-admin token/role if the account is a normal user"
				if len(versionProbeErrors) > 0 {
					hint += " (" + versionProbeErrors[len(versionProbeErrors)-1] + ")"
				}
				t.VersionHint = appendHint(t.VersionHint, hint)
			} else {
				hint := "supplied admin/user credentials did not produce an access token; direct grant may be disabled or the realm/client is wrong"
				if len(authErrors) > 0 {
					hint += " (" + authErrors[len(authErrors)-1] + ")"
				}
				t.VersionHint = appendHint(t.VersionHint, hint)
			}
		}
	}
	if t.Version == nil && len(versionProbeErrors) > 0 {
		t.VersionHint = appendHint(t.VersionHint, "admin token could not read /admin/serverinfo: "+versionProbeErrors[len(versionProbeErrors)-1])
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
		if v := detectThemeVersion(ctx, t); v != nil {
			t.SetVersion(v, "theme resources path (unauthenticated)")
		}
	}
	if t.Version == nil {
		t.VersionHint = detectVersionHints(ctx, t)
	}
}

func versionCandidateRealms(t *Target) []string {
	seen := map[string]bool{}
	var realms []string
	add := func(realm string) {
		realm = strings.TrimSpace(realm)
		if realm == "" || seen[strings.ToLower(realm)] {
			return
		}
		seen[strings.ToLower(realm)] = true
		realms = append(realms, realm)
	}
	add(t.Realm)
	for _, realm := range t.Realms {
		add(realm)
	}
	add("master")
	return realms
}

func versionAuthClients(configured string) []string {
	seen := map[string]bool{}
	var clients []string
	add := func(clientID string) {
		clientID = strings.TrimSpace(clientID)
		if clientID == "" || seen[strings.ToLower(clientID)] {
			return
		}
		seen[strings.ToLower(clientID)] = true
		clients = append(clients, clientID)
	}
	add(configured)
	add("admin-cli")
	add("security-admin-console")
	add("account")
	return clients
}

func appendHint(existing, hint string) string {
	if strings.TrimSpace(existing) == "" {
		return hint
	}
	if strings.Contains(existing, hint) {
		return existing
	}
	return existing + "; " + hint
}

var themeVersionRe = regexp.MustCompile(`(?i)resources/(\d+\.\d+\.\d+(?:[-._a-zA-Z0-9+]*)?)/`)

// detectThemeVersion extracts the Keycloak version from the resource path that
// Keycloak itself prints in its welcome and login pages. This is a reliable
// unauthenticated signal because Keycloak uses the running version as the
// resource version (e.g. /resources/26.8.1/login/...).
func detectThemeVersion(ctx context.Context, t *Target) *version.Version {
	pages := []string{
		strings.TrimRight(t.BaseURL, "/") + "/welcome",
		strings.TrimRight(t.BaseURL, "/") + "/",
	}
	if realm := t.Realm; realm != "" {
		if authEP := t.Endpoint(realm, "authorization"); authEP != "" {
			issuer := issuerForRealm(t, realm)
			q := url.Values{
				"client_id":     {"account"},
				"redirect_uri":  {issuer + "/account/"},
				"response_type": {"code"},
				"scope":         {"openid"},
			}
			pages = append(pages, authEP+"?"+q.Encode())
		}
	}
	seen := map[string]bool{}
	for _, page := range pages {
		if page == "" || seen[page] {
			continue
		}
		seen[page] = true
		resp, err := t.HTTP.Get(ctx, page,
			httpclient.WithFollowRedirects(true),
			httpclient.WithNoCache())
		if err != nil || resp == nil || resp.Status != 200 {
			continue
		}
		for _, match := range themeVersionRe.FindAllStringSubmatch(resp.Text(), -1) {
			if len(match) != 2 {
				continue
			}
			if v, perr := version.Parse(match[1]); perr == nil {
				return v
			}
		}
	}
	return nil
}

// detectVersionHints gathers behavioural version indicators.
func detectVersionHints(ctx context.Context, t *Target) string {
	var hints []string
	if t.AuthPrefix != "" {
		if strings.EqualFold(strings.TrimRight(t.AuthPrefix, "/"), "/auth") {
			hints = append(hints, "context path /auth (WildFly-era deployments often used /auth; not conclusive)")
		} else {
			hints = append(hints, "reverse-proxy context path "+t.AuthPrefix+" (not itself a version signal)")
		}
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
