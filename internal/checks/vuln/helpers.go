package vuln

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// maxFlowRequests caps a single active multi-step check chain. The
// CVE-2026-18963 calibration chain needs at most eight requests.
const maxFlowRequests = 10

var errFlowBudget = errors.New("request budget for check chain exhausted")

// ---------------------------------------------------------------------------
// random values
// ---------------------------------------------------------------------------

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("0", n*2)
	}
	return hex.EncodeToString(b)
}

// canaryIdentifier is a non-resolving identifier used by the reset-credentials
// flow check. It must never be a real account: on affected builds a resolving
// identifier has its emailVerified flag set as a side effect.
func canaryIdentifier() string { return "keyclohack-" + randHex(6) + "@invalid.example" }

func randState() string { return randHex(8) }

// pkceS256 returns an RFC 7636 code verifier and its S256 challenge.
func pkceS256() (verifier, challenge string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		b = []byte(randHex(32))
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

// ---------------------------------------------------------------------------
// tiny HTML form parser
//
// Keycloak renders plain server-side HTML forms for the login and
// reset-credentials flows, so a small parser is enough and keeps the module
// free of third-party HTML dependencies.
// ---------------------------------------------------------------------------

var (
	formTagRe   = regexp.MustCompile("(?is)<form[^>]*>")
	inputTagRe  = regexp.MustCompile("(?is)<input[^>]*>")
	anchorTagRe = regexp.MustCompile("(?is)<a[^>]*>")
)

func isSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '\f':
		return true
	}
	return false
}

// tagAttr extracts an attribute value from a single HTML start tag.
func tagAttr(tag, name string) (string, bool) {
	lowerTag := strings.ToLower(tag)
	lowerName := strings.ToLower(name)
	if lowerName == "" {
		return "", false
	}
	for i := 0; i+len(lowerName) <= len(lowerTag); i++ {
		if i > 0 && !isSpace(lowerTag[i-1]) {
			continue
		}
		if lowerTag[i:i+len(lowerName)] != lowerName {
			continue
		}
		j := i + len(lowerName)
		for j < len(lowerTag) && isSpace(lowerTag[j]) {
			j++
		}
		if j >= len(lowerTag) || lowerTag[j] != '=' {
			continue
		}
		j++
		for j < len(lowerTag) && isSpace(lowerTag[j]) {
			j++
		}
		if j >= len(lowerTag) {
			return "", false
		}
		quote := tag[j]
		if quote != '"' && quote != 0x27 {
			start := j
			for j < len(tag) && !isSpace(tag[j]) && tag[j] != '>' {
				j++
			}
			return html.UnescapeString(tag[start:j]), true
		}
		start := j + 1
		k := strings.IndexByte(tag[start:], quote)
		if k < 0 {
			return "", false
		}
		return html.UnescapeString(tag[start : start+k]), true
	}
	return "", false
}

func jsonDecode(data []byte, v any) error { return json.Unmarshal(data, v) }

func mustAttr(tag, name string) string {
	v, _ := tagAttr(tag, name)
	return v
}

// htmlForm is the first form found on a page.
type htmlForm struct {
	Action   string
	Method   string
	Fields   map[string]string // text and hidden inputs, values html-decoded
	Hidden   map[string]string // only hidden inputs
	Password bool              // form contains a password input
}

// firstForm parses the first form of an HTML page. It returns nil when the page
// has no form (for example the "email sent" page of a patched reset flow).
func firstForm(body string) *htmlForm {
	loc := formTagRe.FindStringIndex(body)
	if loc == nil {
		return nil
	}
	tag := body[loc[0]:loc[1]]
	f := &htmlForm{Fields: map[string]string{}, Hidden: map[string]string{}, Method: "post"}
	if v, ok := tagAttr(tag, "action"); ok {
		f.Action = v
	}
	if v, ok := tagAttr(tag, "method"); ok && v != "" {
		f.Method = strings.ToLower(v)
	}
	segment := body[loc[1]:]
	if end := strings.Index(strings.ToLower(segment), "</form>"); end >= 0 {
		segment = segment[:end]
	}
	for _, input := range inputTagRe.FindAllString(segment, -1) {
		name, ok := tagAttr(input, "name")
		if !ok || name == "" {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(mustAttr(input, "type")))
		switch typ {
		case "submit", "button", "image", "reset", "file":
			continue
		case "password":
			f.Password = true
			continue
		}
		val, _ := tagAttr(input, "value")
		f.Fields[name] = val
		if typ == "hidden" {
			f.Hidden[name] = val
		}
	}
	return f
}

// hasPasswordInput reports whether the page contains a password input.
func hasPasswordInput(body string) bool {
	for _, input := range inputTagRe.FindAllString(body, -1) {
		if strings.EqualFold(strings.TrimSpace(mustAttr(input, "type")), "password") {
			return true
		}
	}
	return false
}

// jsStringValue finds the first value of a JavaScript/JSON string property.
// Keycloak themes embed URLs in a kcContext object this way.
func jsStringValue(body, key string) string {
	lowerBody := strings.ToLower(body)
	lowerKey := strings.ToLower(key)
	for start := 0; start < len(lowerBody); {
		i := strings.Index(lowerBody[start:], lowerKey)
		if i < 0 {
			return ""
		}
		pos := start + i + len(lowerKey)
		j := pos
		for j < len(body) && isSpace(body[j]) {
			j++
		}
		if j >= len(body) || body[j] != ':' {
			start = pos
			continue
		}
		j++
		for j < len(body) && isSpace(body[j]) {
			j++
		}
		if j >= len(body) {
			return ""
		}
		quote := body[j]
		if quote != '"' && quote != 0x27 {
			start = pos
			continue
		}
		var b strings.Builder
		for k := j + 1; k < len(body); k++ {
			ch := body[k]
			if ch == '\\' && k+1 < len(body) {
				k++
				b.WriteByte(body[k])
				continue
			}
			if ch == quote {
				return html.UnescapeString(b.String())
			}
			b.WriteByte(ch)
		}
		return ""
	}
	return ""
}

// findResetLink extracts the reset-credentials URL from a login page, either
// from the "Forgot Password?" anchor or from the theme kcContext object.
func findResetLink(body, pageURL string) string {
	for _, anchor := range anchorTagRe.FindAllString(body, -1) {
		href, ok := tagAttr(anchor, "href")
		if !ok || href == "" {
			continue
		}
		if strings.Contains(href, "login-actions/reset-credentials") {
			return resolveURL(pageURL, href)
		}
	}
	unescaped := html.UnescapeString(body)
	if v := jsStringValue(unescaped, "loginResetCredentialsUrl"); v != "" {
		return resolveURL(pageURL, v)
	}
	return ""
}

// findLoginAction extracts the kcContext loginAction value, used by SPA themes
// that render no server-side form.
func findLoginAction(body, pageURL string) string {
	unescaped := html.UnescapeString(body)
	if v := jsStringValue(unescaped, "loginAction"); v != "" {
		return resolveURL(pageURL, v)
	}
	return ""
}

// resolveURL resolves a possibly relative reference against a base URL.
func resolveURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return base
	}
	uref, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	if uref.IsAbs() {
		return uref.String()
	}
	ubase, err := url.Parse(base)
	if err != nil {
		return ref
	}
	return ubase.ResolveReference(uref).String()
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// offsiteRedirect reports whether location is an absolute redirect to wantHost.
func offsiteRedirect(location, wantHost string) bool {
	location = strings.TrimSpace(location)
	if location == "" {
		return false
	}
	u, err := url.Parse(location)
	if err != nil || !u.IsAbs() {
		return false
	}
	return strings.EqualFold(u.Hostname(), wantHost)
}

// ---------------------------------------------------------------------------
// cookie carrying flow
//
// net/http/cookiejar deliberately drops Secure cookies when a request goes over
// plain HTTP. Keycloak 26.x marks AUTH_SESSION_ID and friends Secure even on
// loopback HTTP deployments, so a stock cookie jar cannot follow the
// reset-credentials flow against the local test instance or any TLS-terminated
// lab deployment. The flow mirrors the cookie names it sees on the wire and
// replays them explicitly. On HTTPS targets the shared jar also carries the
// same values, which is harmless.
// ---------------------------------------------------------------------------

type checkFlow struct {
	c        *httpclient.Client
	ctx      context.Context
	cookies  map[string]string
	requests int
	limit    int
}

func newFlow(ctx context.Context, c *httpclient.Client) *checkFlow {
	return &checkFlow{c: c, ctx: ctx, cookies: map[string]string{}, limit: maxFlowRequests}
}

func (f *checkFlow) remaining() int {
	if f == nil {
		return 0
	}
	return f.limit - f.requests
}

func (f *checkFlow) do(method, rawURL string, form url.Values, follow bool) (*httpclient.Response, error) {
	if f == nil || f.c == nil {
		return nil, errors.New("no http client for check flow")
	}
	if f.limit > 0 && f.requests >= f.limit {
		return nil, errFlowBudget
	}
	opts := []httpclient.Option{
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(follow),
	}
	if form != nil {
		opts = append(opts, httpclient.WithForm(form))
	}
	if cookie := f.cookieHeader(); cookie != "" {
		opts = append(opts, httpclient.WithHeader("Cookie", cookie))
	}
	resp, err := f.c.Do(f.ctx, method, rawURL, opts...)
	f.requests++
	if err != nil {
		return nil, err
	}
	f.captureCookies(resp)
	return resp, nil
}

func (f *checkFlow) get(rawURL string, follow bool) (*httpclient.Response, error) {
	return f.do("GET", rawURL, nil, follow)
}

func (f *checkFlow) postForm(rawURL string, form url.Values, follow bool) (*httpclient.Response, error) {
	return f.do("POST", rawURL, form, follow)
}

func (f *checkFlow) captureCookies(resp *httpclient.Response) {
	if resp == nil || resp.Header == nil {
		return
	}
	for _, header := range resp.Header.Values("Set-Cookie") {
		pair := strings.TrimSpace(strings.SplitN(header, ";", 2)[0])
		name, value, ok := strings.Cut(pair, "=")
		if !ok || name == "" {
			continue
		}
		name = strings.TrimSpace(name)
		if value == "" || value == "deleted" {
			delete(f.cookies, name)
			continue
		}
		f.cookies[name] = pair
	}
}

func (f *checkFlow) cookieHeader() string {
	if f == nil || len(f.cookies) == 0 {
		return ""
	}
	names := make([]string, 0, len(f.cookies))
	for name := range f.cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, f.cookies[name])
	}
	return strings.Join(parts, "; ")
}

// ---------------------------------------------------------------------------
// findings helpers
// ---------------------------------------------------------------------------

func attachEvidence(f *model.Finding, resp *httpclient.Response) {
	if f == nil || resp == nil {
		return
	}
	f.Request, f.Response = resp.Evidence()
	f.Endpoint = resp.URL
}

func brief(resp *httpclient.Response) string {
	if resp == nil {
		return "no response"
	}
	return fmt.Sprintf("HTTP %d %s", resp.Status, resp.URL)
}

// clientCandidates returns deduplicated client ids, preferred first followed by
// the clients discovered during target enumeration.
func clientCandidates(tc *module.Context, preferred ...string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, id := range preferred {
		add(id)
	}
	if tc != nil && tc.Target != nil {
		for _, id := range tc.Target.Clients {
			add(id)
		}
	}
	return out
}
