package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// sourceMapAudit looks for production .js.map source maps exposed by the login,
// account or admin theme. Keycloak issue #47545 / PR #48301: customized UIs can
// leak original source when maps are served outside dev mode.
type sourceMapAudit struct{ module.Base }

func (m *sourceMapAudit) Info() module.Info {
	return module.Info{
		ID:          "core-source-map-exposure",
		Name:        "Frontend JavaScript source maps exposed",
		Description: "The Keycloak login, account or admin UI serves .js.map source maps to unauthenticated users. Stock Keycloak source is public, but customized themes/builds can expose internal frontend logic and file structure.",
		Severity:    model.Low,
		Category:    "exposure",
		Tags:        []string{"keycloak", "sourcemap", "exposure", "frontend", "theme"},
		Remediation: "Do not ship source maps to production (disable devtool source maps in the build, or block requests ending in .js.map at the reverse proxy). Keycloak 26.5.x was affected by PR #48301; upgrade or add an equivalent filter.",
		References: []string{
			"https://github.com/keycloak/keycloak/issues/47545",
			"https://github.com/keycloak/keycloak/pull/48301",
		},
		Source: "native",
	}
}

var (
	sourceMapScriptRe  = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	sourceMapCommentRe = regexp.MustCompile(`(?is)sourceMappingURL=([^\s*]+)`)
)

func (m *sourceMapAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realm := tc.Realm()
	pageURLs := []string{
		tc.Target.URL("/welcome"),
		tc.Target.URL("/"),
	}
	if login, err := loginPage(ctx, tc, realm); err == nil && login != nil && login.URL != "" {
		pageURLs = append(pageURLs, login.URL)
	}
	pageURLs = append(pageURLs,
		tc.Target.URL("/admin/"+url.PathEscape(realm)+"/console/"),
		tc.Target.AccountURL(realm),
	)
	seenPages := map[string]bool{}
	seenMaps := map[string]bool{}
	var findings []*model.Finding
	for _, pageURL := range pageURLs {
		if pageURL == "" || seenPages[pageURL] {
			continue
		}
		seenPages[pageURL] = true
		resp, err := tc.HTTP.Get(ctx, pageURL,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(true))
		if err != nil || resp == nil || resp.Status != 200 {
			continue
		}
		candidates := make([]string, 0, 8)
		for _, match := range sourceMapScriptRe.FindAllStringSubmatch(resp.Text(), -1) {
			if len(match) == 2 {
				candidates = append(candidates, match[1])
			}
		}
		for _, match := range sourceMapCommentRe.FindAllStringSubmatch(resp.Text(), -1) {
			if len(match) == 2 {
				candidates = append(candidates, match[1])
			}
		}
		base, _ := url.Parse(pageURL)
		for _, candidate := range candidates {
			candidate = strings.TrimSpace(candidate)
			if candidate == "" || strings.HasPrefix(candidate, "data:") {
				continue
			}
			ref, err := url.Parse(candidate)
			if err != nil {
				continue
			}
			resolved := base.ResolveReference(ref).String()
			var mapURL string
			switch {
			case strings.HasSuffix(strings.ToLower(resolved), ".js.map"):
				mapURL = resolved
			case strings.Contains(strings.ToLower(resolved), ".js"):
				mapURL = resolved + ".map"
			default:
				continue
			}
			if seenMaps[mapURL] {
				continue
			}
			seenMaps[mapURL] = true
			if len(seenMaps) > 20 {
				break
			}
			mapResp, err := tc.HTTP.Get(ctx, mapURL,
				httpclient.WithNoCache(),
				httpclient.WithFollowRedirects(true),
				httpclient.WithHeader("Accept", "application/json"))
			if err != nil || mapResp == nil || mapResp.Status != 200 {
				continue
			}
			var sourceMap map[string]any
			if json.Unmarshal(mapResp.Body, &sourceMap) != nil {
				continue
			}
			sources, _ := sourceMap["sources"].([]any)
			mappings, _ := sourceMap["mappings"].(string)
			if len(sources) == 0 && mappings == "" {
				continue
			}
			f := tc.NewFinding(m.Info())
			f.ID = "core-source-map-exposure-" + mapURLHash(mapURL)
			f.Realm = realm
			f.Endpoint = mapURL
			f.Confidence = model.Certain
			f.Evidence = fmt.Sprintf("source map fetched without authentication (HTTP 200, %d source(s), mappings=%t)", len(sources), mappings != "")
			f.Request, f.Response = mapResp.Evidence()
			findings = append(findings, f)
			if len(findings) >= 10 {
				return findings, nil
			}
		}
	}
	return findings, nil
}

func mapURLHash(value string) string {
	var h uint32 = 2166136261
	for i := 0; i < len(value); i++ {
		h ^= uint32(value[i])
		h *= 16777619
	}
	return fmt.Sprintf("%08x", h)
}
