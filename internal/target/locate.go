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
// walks candidate base URLs and realms and finally inspects the landing page
// for a redirect to a Keycloak login page.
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
// falls back to inspecting the landing page for a Keycloak login redirect.
func locate(ctx context.Context, t *Target, opts *config.Options) (base, prefix, realm string, cfg *OIDCConfig, server string, err error) {
	var attempts []string
	record := func(format string, args ...any) {
		if len(attempts) < 10 {
			attempts = append(attempts, fmt.Sprintf(format, args...))
		}
	}
	bases := baseCandidates(t)
	realms := locateRealmCandidates(opts)
	for _, b := range bases {
		for _, r := range realms {
			body, hdr, status, gerr := fetchWellKnown(ctx, t, b, r)
			if gerr != nil {
				record("%s/realms/%s: %v", b, r, gerr)
				continue
			}
			if status != 200 {
				loc := ""
				if l := hdr.Get("Location"); l != "" {
					loc = " (redirect to " + l + ")"
				}
				record("%s/realms/%s: HTTP %d%s", b, r, status, loc)
				continue
			}
			parsed := parseOIDC(body)
			if parsed == nil || parsed.Issuer == "" {
				record("%s/realms/%s: not an OIDC document", b, r)
				continue
			}
			foundRealm := realmFromIssuer(parsed.Issuer)
			if foundRealm == "" {
				foundRealm = r
			}
			canonicalBase, canonicalPrefix := baseFromIssuer(parsed.Issuer)
			if canonicalBase == "" {
				canonicalBase, canonicalPrefix = b, pathOnly(b)
			}
			return canonicalBase, canonicalPrefix, foundRealm, parsed, hdr.Get("Server"), nil
		}
	}

	// Fallback: follow the front-end's redirect and look for a Keycloak login
	// URL, then probe discovery on the host it points at. This handles the
	// common case where the user scans the application URL instead of the IdP.
	landingBases, landingRealms := inspectLanding(ctx, t)
	for _, b := range landingBases {
		tryRealms := landingRealms
		if len(tryRealms) == 0 {
			tryRealms = []string{"master"}
		}
		for _, r := range tryRealms {
			body, hdr, status, gerr := fetchWellKnown(ctx, t, b, r)
			if gerr != nil {
				record("%s/realms/%s: %v", b, r, gerr)
				continue
			}
			if status != 200 {
				record("%s/realms/%s: HTTP %d", b, r, status)
				continue
			}
			parsed := parseOIDC(body)
			if parsed == nil || parsed.Issuer == "" {
				continue
			}
			foundRealm := realmFromIssuer(parsed.Issuer)
			if foundRealm == "" {
				foundRealm = r
			}
			canonicalBase, canonicalPrefix := baseFromIssuer(parsed.Issuer)
			if canonicalBase == "" {
				canonicalBase, canonicalPrefix = b, pathOnly(b)
			}
			return canonicalBase, canonicalPrefix, foundRealm, parsed, hdr.Get("Server"), nil
		}
	}

	hint := "the target does not look like a Keycloak server (no OIDC discovery document). If this URL is an application front-end, scan the Keycloak base URL shown in its login redirect (for example https://sso.example.com), or pass --discovery-url https://sso.example.com/realms/<realm>/.well-known/openid-configuration"
	if len(attempts) > 0 {
		hint = strings.Join(attempts, "; ") + ". " + hint
	}
	return "", "", "", nil, "", fmt.Errorf("keycloak discovery failed: %s", hint)
}

// locateRealmCandidates returns realms tried while looking for discovery.
func locateRealmCandidates(opts *config.Options) []string {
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
	add("master")
	for _, r := range []string{"admin", "keycloak", "test", "app", "internal"} {
		add(r)
	}
	return out
}

var realmLinkRe = regexp.MustCompile(`(?i)/realms/([A-Za-z0-9._~%!$&'()*+,;=@-]+)`)

// inspectLanding follows the target's landing page redirects and extracts
// Keycloak base URLs / realm names from the final URL and HTML.
func inspectLanding(ctx context.Context, t *Target) (bases []string, realms []string) {
	seenBase := map[string]bool{}
	seenRealm := map[string]bool{}
	addBase := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		p := u.Path
		if idx := strings.Index(strings.ToLower(p), "/realms/"); idx >= 0 {
			p = p[:idx]
		}
		base := u.Scheme + "://" + u.Host + strings.TrimRight(p, "/")
		if base == "" || seenBase[base] {
			return
		}
		seenBase[base] = true
		bases = append(bases, base)
	}
	addRealm := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" || seenRealm[r] {
			return
		}
		seenRealm[r] = true
		realms = append(realms, r)
	}
	for _, candidate := range baseCandidates(t) {
		resp, err := t.HTTP.Get(ctx, candidate+"/",
			httpclient.WithFollowRedirects(true),
			httpclient.WithNoCache())
		if err != nil || resp == nil {
			continue
		}
		addBase(resp.URL)
		blob := resp.URL + "\n" + string(resp.Body)
		for _, m := range realmLinkRe.FindAllStringSubmatch(blob, -1) {
			addRealm(m[1])
		}
	}
	return bases, realms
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
