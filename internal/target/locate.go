package target

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

// discoverBase resolves the Keycloak base URL, context path, primary realm and
// discovery document. An explicit --discovery-url wins; otherwise discovery
// walks candidate base URLs and realms, inspects the landing page/redirect for
// a Keycloak login URL and finally probes common reverse-proxy prefixes.
func discoverBase(ctx context.Context, t *Target, opts *config.Options) (base, prefix, realm string, cfg *OIDCConfig, server string, err error) {
	if opts != nil && strings.TrimSpace(opts.DiscoveryURL) != "" {
		return discoverFromURL(ctx, t, strings.TrimSpace(opts.DiscoveryURL))
	}
	return locate(ctx, t, opts)
}

// discoverFromURL loads an explicitly supplied OIDC issuer or discovery URL.
func discoverFromURL(ctx context.Context, t *Target, raw string) (base, prefix, realm string, cfg *OIDCConfig, server string, err error) {
	u, err := normalizeDiscoveryURL(raw)
	if err != nil {
		return "", "", "", nil, "", err
	}
	resp, err := t.HTTP.Get(ctx, u,
		httpclient.WithFollowRedirects(true),
		httpclient.WithHeader("Accept", "application/json"),
		httpclient.WithNoCache())
	if err != nil {
		return "", "", "", nil, "", fmt.Errorf("fetch discovery url %s: %w", u, err)
	}
	if resp.Status != 200 {
		return "", "", "", nil, "", fmt.Errorf("discovery url %s returned HTTP %d (expected 200 JSON)", u, resp.Status)
	}
	parsed := parseOIDC(resp.Body)
	if parsed == nil || parsed.Issuer == "" {
		return "", "", "", nil, "", fmt.Errorf("discovery url %s did not return a Keycloak OIDC document", u)
	}
	realm = realmFromIssuer(parsed.Issuer)
	if realm == "" {
		realm = realmFromDiscoveryPath(u)
	}
	if realm == "" {
		realm = "master"
	}
	base, prefix = baseFromIssuer(parsed.Issuer)
	if base == "" {
		base, prefix = baseFromRealmURL(u)
	}
	if base == "" {
		return "", "", "", nil, "", fmt.Errorf("could not derive the Keycloak base URL from issuer %q", parsed.Issuer)
	}
	return base, prefix, realm, parsed, resp.Header.Get("Server"), nil
}

func normalizeDiscoveryURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty discovery url")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid discovery url %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("discovery url %q has no host", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	lower := strings.ToLower(u.Path)
	if strings.Contains(lower, ".well-known/openid-configuration") {
		return u.String(), nil
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/realms/master/.well-known/openid-configuration"
	} else {
		u.Path += "/.well-known/openid-configuration"
	}
	return u.String(), nil
}

func realmFromDiscoveryPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	lower := strings.ToLower(u.Path)
	idx := strings.Index(lower, "/realms/")
	if idx < 0 {
		return ""
	}
	rest := u.Path[idx+len("/realms/"):]
	if i := strings.Index(rest, "/"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// baseFromIssuer strips /realms/<realm> from an issuer URL.
func baseFromIssuer(issuer string) (base, prefix string) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(issuer), "/"))
	if err != nil || u.Host == "" {
		return "", ""
	}
	lower := strings.ToLower(u.Path)
	idx := strings.LastIndex(lower, "/realms/")
	if idx < 0 {
		p := strings.TrimRight(u.Path, "/")
		return u.Scheme + "://" + u.Host + p, p
	}
	p := u.Path[:idx]
	return u.Scheme + "://" + u.Host + p, p
}

// baseFromRealmURL strips everything from /realms/ onwards.
func baseFromRealmURL(raw string) (base, prefix string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", ""
	}
	lower := strings.ToLower(u.Path)
	idx := strings.Index(lower, "/realms/")
	if idx < 0 {
		return "", ""
	}
	p := u.Path[:idx]
	return u.Scheme + "://" + u.Host + p, p
}

// locate probes discovery documents for candidate base URLs and realms, then
// inspects the landing page/redirect, then probes common reverse-proxy prefixes.
func locate(ctx context.Context, t *Target, opts *config.Options) (base, prefix, realm string, cfg *OIDCConfig, server string, err error) {
	var attempts []string
	record := func(format string, args ...any) {
		if len(attempts) < 12 {
			attempts = append(attempts, fmt.Sprintf(format, args...))
		}
	}
	tried := map[string]bool{}
	try := func(b, r string) (bool, string, string, *OIDCConfig, string) {
		key := strings.TrimRight(b, "/") + "|" + strings.ToLower(r)
		if tried[key] {
			return false, "", "", nil, ""
		}
		tried[key] = true
		body, hdr, status, gerr := fetchWellKnown(ctx, t, b, r)
		if gerr != nil {
			record("%s/realms/%s: %v", b, r, gerr)
			return false, "", "", nil, ""
		}
		if status != 200 {
			loc := ""
			if l := hdr.Get("Location"); l != "" {
				loc = " (redirect to " + l + ")"
			}
			record("%s/realms/%s: HTTP %d%s", b, r, status, loc)
			return false, "", "", nil, ""
		}
		parsed := parseOIDC(body)
		if parsed == nil || parsed.Issuer == "" {
			record("%s/realms/%s: not an OIDC document", b, r)
			return false, "", "", nil, ""
		}
		foundRealm := realmFromIssuer(parsed.Issuer)
		if foundRealm == "" {
			foundRealm = r
		}
		canonicalBase, canonicalPrefix := baseFromIssuer(parsed.Issuer)
		if canonicalBase == "" {
			canonicalBase, canonicalPrefix = b, pathOnly(b)
		}
		return true, canonicalBase, canonicalPrefix, parsed, hdr.Get("Server")
	}

	// 1. Candidate base URLs x configured/known realms (root and /auth context).
	for _, b := range baseCandidates(t) {
		for _, r := range locateRealmCandidates(t, opts) {
			if ok, base2, prefix2, cfg2, server2 := try(b, r); ok {
				return base2, prefix2, realmFor(cfg2, r), cfg2, server2, nil
			}
		}
	}

	// 2. Landing page / redirect inspection: find the Keycloak login URL the
	//    application jumps to (HTTP redirect, JS location, meta refresh, HTML).
	landing := inspectLanding(ctx, t)
	if landing.finalURL != "" || len(landing.bases) > 0 || len(landing.realms) > 0 {
		t.Log.Debug("discovery landing inspection",
			"final_url", landing.finalURL,
			"bases", landing.bases,
			"realms", landing.realms,
			"auth_urls", landing.authURLs)
	}
	landingRealms := landing.realms
	if len(landingRealms) == 0 {
		landingRealms = append(landingRealms, hostRealmCandidates(t)...)
		landingRealms = append(landingRealms, "master")
	}
	for _, b := range landing.bases {
		for _, r := range landingRealms {
			if ok, base2, prefix2, cfg2, server2 := try(b, r); ok {
				return base2, prefix2, realmFor(cfg2, r), cfg2, server2, nil
			}
		}
	}

	// 3. Common reverse-proxy prefixes: Keycloak mounted at /keycloak/auth,
	//    /idp, /sso, ... behind an application host that returns an SPA shell.
	prefixes := append([]string{}, landing.prefixes...)
	prefixes = append(prefixes, commonPrefixes()...)
	prefixes = append(prefixes, "/auth")
	origins := landing.origins
	if len(origins) == 0 {
		if o := originOf(t.BaseURL); o != "" {
			origins = append(origins, o)
		}
	}
	var probeRealms []string
	if opts != nil {
		probeRealms = append(probeRealms, opts.Realms...)
	}
	probeRealms = append(probeRealms, hostRealmCandidates(t)...)
	probeRealms = append(probeRealms, landing.realms...)
	probeRealms = append(probeRealms, "master")
	probeRealms = dedupeStrings(probeRealms)
	if len(probeRealms) > 4 {
		probeRealms = probeRealms[:4]
	}
	prefixSeen := map[string]bool{}
	for _, origin := range origins {
		for _, p := range prefixes {
			p = strings.TrimRight(p, "/")
			if prefixSeen[origin+p] {
				continue
			}
			prefixSeen[origin+p] = true
			for _, r := range probeRealms {
				if ok, base2, prefix2, cfg2, server2 := try(origin+p, r); ok {
					return base2, prefix2, realmFor(cfg2, r), cfg2, server2, nil
				}
			}
		}
	}

	hint := "the target does not look like a Keycloak server (no OIDC discovery document)."
	if len(landing.authURLs) > 0 {
		hint += " A Keycloak login URL was observed: " + landing.authURLs[0] + ". Try --discovery-url " + issuerFromAuthURL(landing.authURLs[0]) + "/.well-known/openid-configuration"
	} else {
		hint += " If this URL is an application front-end, scan the Keycloak base URL shown in its login redirect (for example https://sso.example.com) or pass --discovery-url <keycloak-base>/realms/<realm>/.well-known/openid-configuration"
	}
	if len(attempts) > 0 {
		hint = strings.Join(attempts, "; ") + ". " + hint
	}
	return "", "", "", nil, "", fmt.Errorf("keycloak discovery failed: %s", hint)
}

func realmFor(cfg *OIDCConfig, fallback string) string {
	if cfg != nil {
		if realm := realmFromIssuer(cfg.Issuer); realm != "" {
			return realm
		}
	}
	return fallback
}

func issuerFromAuthURL(authURL string) string {
	if base, prefix := baseFromRealmURL(authURL); base != "" {
		realm := ""
		if u, err := url.Parse(authURL); err == nil {
			lower := strings.ToLower(u.Path)
			if idx := strings.Index(lower, "/realms/"); idx >= 0 {
				rest := u.Path[idx+len("/realms/"):]
				if i := strings.Index(rest, "/"); i >= 0 {
					rest = rest[:i]
				}
				realm = rest
			}
		}
		if realm != "" {
			return base + "/realms/" + realm
		}
		_ = prefix
		return base
	}
	return ""
}

// locateRealmCandidates returns realms tried while looking for discovery.
func locateRealmCandidates(t *Target, opts *config.Options) []string {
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
	if opts != nil {
		for _, r := range opts.Realms {
			add(r)
		}
	}
	for _, r := range hostRealmCandidates(t) {
		add(r)
	}
	add("master")
	for _, r := range []string{"admin", "keycloak", "test", "app", "internal"} {
		add(r)
	}
	return out
}

func commonPrefixes() []string {
	return []string{
		"/keycloak/auth", "/keycloak", "/idp", "/iam", "/sso", "/identity",
		"/auth", "/realms", "/keycloak/realms", "/admin", "/sso/auth",
	}
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	return out
}

const maxAssetBundleBytes = 24 << 20 // 24 MB; enough for common SPA bundles

var (
	clientParamRe = regexp.MustCompile(`(?i)[?&]client_id=([A-Za-z0-9._~%!$&'()*+,;=@-]+)`)
	realmLinkRe   = regexp.MustCompile(`(?i)/realms/([A-Za-z0-9._~%!$&'()*+,;=@-]+)`)
	scriptSrcRe   = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	keycloakEnvRe = regexp.MustCompile(`(?i)(?:VITE_)?KEYCLOAK_(AUDIENCE_CLIENT|CLIENT|ENDPOINT|URL|REALM)\s*[:=]\s*["']([^"']+)["']`)
	// Keycloak JS adapter config: { url, realm, clientId } / keycloak.json style.
	jsRealmRe   = regexp.MustCompile(`(?i)\brealm\s*[:=]\s*[^"'\n]{0,40}?["']([A-Za-z0-9][A-Za-z0-9._~%!$&'()*+,;=@-]{1,63})["']`)
	jsClientRe  = regexp.MustCompile(`(?i)\b(?:clientId|client_id|client-id|resource)\s*[:=]\s*[^"'\n]{0,40}?["']([A-Za-z0-9][A-Za-z0-9._~%!$&'()*+,;=@-]{1,127})["']`)
	jsAuthURLRe = regexp.MustCompile(`(?i)\b(?:auth-server-url|authServerUrl|keycloakUrl|keycloak_url|keycloakEndpoint|url|issuer)\s*[:=]\s*[^"'\n]{0,40}?["'](https?://[^"'\s]+)["']`)
	// relativeAuthRe finds ".../realms/<realm>/protocol/openid-connect/auth"
	// anywhere (HTML attributes, JS strings, redirect locations) and captures
	// the path prefix the reverse proxy mounts Keycloak under.
	relativeAuthRe = regexp.MustCompile(`(?i)((?:/[A-Za-z0-9._~%!$&'()*+,;=@-]+)+)/realms/([A-Za-z0-9._~%!$&'()*+,;=@-]+)/protocol/openid-connect/auth`)
	absoluteAuthRe = regexp.MustCompile(`(?i)(https?://[A-Za-z0-9._~%!$&'()*+,;=:@\[\]-]+)((?:/[A-Za-z0-9._~%!$&'()*+,;=@-]+)+)/realms/([A-Za-z0-9._~%!$&'()*+,;=@-]+)/protocol/openid-connect/auth`)
)

type landingInfo struct {
	finalURL string
	origins  []string
	bases    []string
	realms   []string
	prefixes []string
	authURLs []string
	clients  []string

	adapterRealm    string
	adapterClient   string
	adapterEndpoint string
}

// inspectLanding follows the target's landing page redirects and extracts every
// hint about a Keycloak login endpoint: final URL, absolute/relative auth URLs
// embedded in HTML or JavaScript, mounts prefixes and realm names.
func inspectLanding(ctx context.Context, t *Target) landingInfo {
	info := landingInfo{}
	seenBase := map[string]bool{}
	seenRealm := map[string]bool{}
	seenPrefix := map[string]bool{}
	seenOrigin := map[string]bool{}
	seenAuth := map[string]bool{}
	addOrigin := func(raw string) {
		o := originOf(raw)
		if o == "" || seenOrigin[o] {
			return
		}
		seenOrigin[o] = true
		info.origins = append(info.origins, o)
	}
	addBase := func(rawBase string) {
		rawBase = strings.TrimRight(rawBase, "/")
		if rawBase == "" || seenBase[rawBase] {
			return
		}
		seenBase[rawBase] = true
		info.bases = append(info.bases, rawBase)
		addOrigin(rawBase)
	}
	addRealm := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" || seenRealm[strings.ToLower(r)] {
			return
		}
		seenRealm[strings.ToLower(r)] = true
		info.realms = append(info.realms, r)
	}
	addPrefix := func(p string) {
		p = strings.TrimRight(strings.TrimSpace(p), "/")
		if seenPrefix[p] {
			return
		}
		seenPrefix[p] = true
		info.prefixes = append(info.prefixes, p)
	}
	addAuthURL := func(raw string) {
		if raw == "" || seenAuth[raw] {
			return
		}
		seenAuth[raw] = true
		info.authURLs = append(info.authURLs, raw)
	}
	seenClient := map[string]bool{}
	addClient := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seenClient[strings.ToLower(id)] {
			return
		}
		seenClient[strings.ToLower(id)] = true
		info.clients = append(info.clients, id)
	}
	processBlob := func(blob, pageURL string) {
		for _, m := range realmLinkRe.FindAllStringSubmatch(blob, -1) {
			addRealm(m[1])
		}
		for _, m := range absoluteAuthRe.FindAllStringSubmatch(blob, -1) {
			origin, prefix, realm := m[1], m[2], m[3]
			addPrefix(prefix)
			addRealm(realm)
			addBase(origin + strings.TrimRight(prefix, "/"))
			addAuthURL(origin + strings.TrimRight(prefix, "/") + "/realms/" + realm + "/protocol/openid-connect/auth")
		}
		for _, m := range relativeAuthRe.FindAllStringSubmatch(blob, -1) {
			prefix, realm := m[1], m[2]
			origin := originOf(pageURL)
			addPrefix(prefix)
			addRealm(realm)
			addBase(origin + strings.TrimRight(prefix, "/"))
			addAuthURL(origin + strings.TrimRight(prefix, "/") + "/realms/" + realm + "/protocol/openid-connect/auth")
		}
		for _, m := range clientParamRe.FindAllStringSubmatch(blob, -1) {
			if decoded, err := url.QueryUnescape(m[1]); err == nil {
				addClient(decoded)
			} else {
				addClient(m[1])
			}
		}
		// Keycloak JS adapter config commonly embedded in the SPA bundle, e.g.
		// {url:"https://host/keycloak/auth", realm:"tenant", clientId:"app"}.
		for _, m := range jsRealmRe.FindAllStringSubmatch(blob, -1) {
			addRealm(m[1])
			if info.adapterRealm == "" {
				info.adapterRealm = m[1]
			}
		}
		for _, m := range jsClientRe.FindAllStringSubmatch(blob, -1) {
			addClient(m[1])
			if info.adapterClient == "" {
				info.adapterClient = m[1]
			}
		}
		for _, m := range jsAuthURLRe.FindAllStringSubmatch(blob, -1) {
			candidate := strings.TrimRight(m[1], "/")
			if !looksLikeKeycloakURL(candidate) {
				continue
			}
			addBase(candidate)
			if base, _ := baseFromRealmURL(candidate); base != "" {
				addBase(base)
			}
			if info.adapterEndpoint == "" {
				info.adapterEndpoint = candidate
			}
		}
		// SPA build-time environment hints such as
		// VITE_KEYCLOAK_CLIENT / VITE_KEYCLOAK_ENDPOINT / VITE_KEYCLOAK_REALM.
		for _, m := range keycloakEnvRe.FindAllStringSubmatch(blob, -1) {
			key := strings.ToUpper(m[1])
			value := strings.TrimSpace(m[2])
			if value == "" {
				continue
			}
			switch key {
			case "CLIENT", "AUDIENCE_CLIENT":
				addClient(value)
				if info.adapterClient == "" {
					info.adapterClient = value
				}
			case "ENDPOINT", "URL":
				addBase(value)
				if base, _ := baseFromRealmURL(value); base != "" {
					addBase(base)
				}
				if info.adapterEndpoint == "" {
					info.adapterEndpoint = strings.TrimRight(value, "/")
				}
			case "REALM":
				addRealm(value)
				if info.adapterRealm == "" {
					info.adapterRealm = value
				}
			}
		}
	}
	for _, candidate := range baseCandidates(t) {
		resp, err := t.HTTP.Get(ctx, candidate+"/",
			httpclient.WithFollowRedirects(true),
			httpclient.WithNoCache())
		if err != nil || resp == nil {
			continue
		}
		if info.finalURL == "" {
			info.finalURL = resp.URL
		}
		if base, _ := baseFromRealmURL(resp.URL); base != "" {
			addBase(base)
		}
		addBase(originOf(resp.URL))
		processBlob(resp.URL+"\n"+string(resp.Body), resp.URL)

		// A modern SPA shell usually only references its JS bundle; the
		// Keycloak realm/client/endpoint then live in the bundle's env config.
		if (len(info.clients) == 0 || len(info.realms) == 0) && isHTMLResponse(resp) {
			body := string(resp.Body)
			assets := scriptSrcRe.FindAllStringSubmatch(body, -1)
			for index, match := range assets {
				if index >= 4 {
					break
				}
				assetURL := resolveAssetURL(resp.URL, match[1])
				if assetURL == "" || originOf(assetURL) != originOf(resp.URL) {
					continue
				}
				asset, err := t.HTTP.Get(ctx, assetURL,
					httpclient.WithFollowRedirects(true),
					httpclient.WithNoCache(),
					httpclient.WithMaxBodyBytes(maxAssetBundleBytes))
				if err != nil || asset == nil || asset.Status != 200 {
					continue
				}
				processBlob(assetURL+"\n"+string(asset.Body), asset.URL)
				if len(info.clients) > 0 && len(info.realms) > 0 {
					break
				}
			}
		}
	}
	if len(info.realms) > 0 && t != nil {
		t.SetMetadata("suggested_realm", info.realms[0])
	}
	if len(info.clients) > 0 && t != nil {
		t.SetMetadata("suggested_clients", strings.Join(info.clients, ","))
	}
	if t != nil {
		if info.adapterRealm != "" {
			t.SetMetadata("spa_realm", info.adapterRealm)
		}
		if info.adapterClient != "" {
			t.SetMetadata("spa_client", info.adapterClient)
		}
		if info.adapterEndpoint != "" {
			t.SetMetadata("spa_endpoint", info.adapterEndpoint)
		}
	}
	return info
}

// looksLikeKeycloakURL filters generic config URLs down to likely Keycloak
// bases so arbitrary analytics/API URLs do not pollute discovery.
func looksLikeKeycloakURL(raw string) bool {
	lower := strings.ToLower(raw)
	for _, marker := range []string{"keycloak", "/auth", "/realms/", "sso.", "/idp", "/iam"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isHTMLResponse(resp *httpclient.Response) bool {
	if resp == nil {
		return false
	}
	if strings.Contains(strings.ToLower(resp.ContentType()), "html") {
		return true
	}
	body := strings.ToLower(string(resp.Body))
	return strings.Contains(body, "<html") || strings.Contains(body, "<script")
}

func resolveAssetURL(pageURL, ref string) string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return base.ResolveReference(r).String()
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

func pathOnly(rawBase string) string {
	u, err := url.Parse(rawBase)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}
