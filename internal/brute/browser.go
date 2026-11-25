package brute

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/progress"
)

// ModeBrowser performs the standard Keycloak browser login form flow
// (authorization endpoint -> kc-form-login POST -> 302) instead of the ROPC
// token grant. It is opt-in and rate-limited exactly like the ROPC modes.
const ModeBrowser = "browser"

var (
	formTagRe = regexp.MustCompile(`(?is)<form[^>]*>`)
	formActRe = regexp.MustCompile(`(?is)action=["']([^"']+)["']`)
	pendingRe = regexp.MustCompile(`(?i)id=["']kc-(passwd-update|totp-settings|update-account|select-credential|login-update-profile)-form["']`)
)

var errNoLoginForm = errors.New("no kc-form-login page found for any candidate client/redirect URI")

// browserClients prefers interactive clients that actually run the standard
// browser login flow. admin-cli/broker/master-realm are ROPC/confidential
// helpers and can produce HTTP 400 on the form POST.
func browserClients(tc *module.Context, opts config.BruteOptions) []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		key := strings.ToLower(id)
		if id == "" || seen[key] || len(out) >= 5 {
			return
		}
		seen[key] = true
		out = append(out, id)
	}
	for _, id := range []string{"account", "account-console", "security-admin-console"} {
		add(id)
	}
	if tc != nil && tc.Target != nil {
		for _, id := range tc.Target.Clients {
			switch strings.ToLower(id) {
			case "admin-cli", "broker", "realm-management", "master-realm":
				continue
			}
			add(id)
		}
	}
	for _, id := range opts.ClientIDs {
		add(id)
	}
	return out
}

type browserLogin struct {
	clientID    string
	redirectURI string
}

type browserProber struct {
	ctx  context.Context
	tc   *module.Context
	opts config.BruteOptions
	res  *Result
	log  *slog.Logger

	realm   string
	clients []string
	limiter *bruteLimiter

	maxAttempts       int
	attempts          int
	consecutiveErrors int
	progress          *progress.Tracker
	notesSeen         map[string]struct{}
	cookies           map[string]string

	login *browserLogin
}

// runBrowser executes the form-login brute force flow and returns the result.
func runBrowser(ctx context.Context, tc *module.Context, opts config.BruteOptions, res *Result, realm string, users, passwords, _ []string, log *slog.Logger) (*Result, error) {
	clients := browserClients(tc, opts)
	p := &browserProber{
		ctx:         ctx,
		tc:          tc,
		opts:        opts,
		res:         res,
		log:         log,
		realm:       realm,
		clients:     clients,
		limiter:     newBruteLimiter(opts.RatePerSecond, opts.DelayMS),
		maxAttempts: normalizeMaxAttempts(opts.MaxAttempts),
		progress:    tc.Target.Progress(),
		notesSeen:   map[string]struct{}{},
		cookies:     map[string]string{},
	}
	if p.progress != nil {
		possible := len(users) * len(passwords)
		total := p.maxAttempts
		if total <= 0 || (possible > 0 && possible < total) {
			total = possible
		}
		p.progress.StartPhase("Browser login brute force", total)
		p.progress.SetDetail("realm=%s users=%d passwords=%d possible=%d budget=%d", realm, len(users), len(passwords), possible, p.maxAttempts)
	}
	defer p.endProgress()

	login, err := p.pickLogin()
	if err != nil {
		p.note(err.Error())
		return res, nil
	}
	p.login = login
	p.log.Debug("browser brute: login form found", "client", login.clientID, "redirect_uri", login.redirectURI)

	for _, user := range users {
		for _, password := range passwords {
			if p.stopRequested() {
				break
			}
			p.attempts++
			if p.progress != nil {
				if p.maxAttempts > 0 {
					p.progress.SetDetail("client=%s user=%s attempt=%d/%d remaining=%d", login.clientID, user, p.attempts, p.maxAttempts, p.maxAttempts-p.attempts)
				} else {
					p.progress.SetDetail("client=%s user=%s attempt=%d (no cap)", login.clientID, user, p.attempts)
				}
				p.progress.Advance(1)
			}
			out, err := p.tryLogin(user, password)
			if err != nil {
				if ctxErr := p.ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				p.consecutiveErrors++
				p.note("request error: " + err.Error())
				if p.consecutiveErrors >= maxConsecutiveErrors {
					return nil, fmt.Errorf("%w: %v", errConsecutiveFailures, err)
				}
				continue
			}
			p.consecutiveErrors = 0
			switch out.kind {
			case browserLocked:
				p.res.Locked = true
				p.note("browser login lockout detected: " + out.detail)
				return res, nil
			case browserRateLimited:
				p.res.RateLimited = true
				p.note("browser login rate limited: " + out.detail)
				return res, nil
			case browserPending:
				p.res.Success = true
				p.res.PendingAction = out.detail
				p.res.Username = user
				p.res.Password = password
				p.res.ClientID = login.clientID
				p.res.Realm = realm
				p.res.Finding = newPendingActionFinding(realm, login.clientID, user, password, p.authURL(), out.detail, out.response)
				p.note(fmt.Sprintf("valid credentials (pending required action) found via browser login: realm=%q client=%q username=%q", realm, login.clientID, user))
				if !p.opts.ContinueOnSuccess {
					return res, nil
				}
			case browserSuccess:
				p.res.Success = true
				p.res.Username = user
				p.res.Password = password
				p.res.ClientID = login.clientID
				p.res.Realm = realm
				p.res.Finding = newBrowserCredentialFinding(realm, login.clientID, user, password, p.authURL(), out.detail, out.response)
				p.note(fmt.Sprintf("valid credentials found via browser login: realm=%q client=%q username=%q", realm, login.clientID, user))
				if !p.opts.ContinueOnSuccess {
					return res, nil
				}
			case browserInvalid:
				// Expected for wrong passwords; do not add per-attempt notes.
			}
		}
	}
	return res, nil
}

type browserOutcomeKind int

const (
	browserInvalid browserOutcomeKind = iota
	browserSuccess
	browserPending
	browserLocked
	browserRateLimited
)

type browserOutcome struct {
	kind     browserOutcomeKind
	detail   string
	response *httpclient.Response
}

func (p *browserProber) stopRequested() bool {
	return p.maxAttempts > 0 && p.attempts >= p.maxAttempts
}

func (p *browserProber) pickLogin() (*browserLogin, error) {
	for _, clientID := range p.clients {
		for _, redirectURI := range redirectURIs(p.tc, p.realm, clientID) {
			page, response, err := p.fetchLoginPage(clientID, redirectURI)
			if err != nil || response == nil || response.Status != 200 {
				continue
			}
			if extractLoginAction(page) == "" {
				continue
			}
			return &browserLogin{clientID: clientID, redirectURI: redirectURI}, nil
		}
	}
	return nil, errNoLoginForm
}

func (p *browserProber) fetchLoginPage(clientID, redirectURI string) (string, *httpclient.Response, error) {
	if err := p.limiter.wait(p.ctx); err != nil {
		return "", nil, err
	}
	resp, err := p.tc.HTTP.Get(p.ctx, p.authURLFor(clientID, redirectURI),
		httpclient.WithFollowRedirects(true),
		httpclient.WithNoCache(),
		httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
	if err != nil {
		return "", nil, err
	}
	p.captureSecureCookies(resp)
	return resp.Text(), resp, nil
}

// captureSecureCookies stores cookies from an HTTP (not HTTPS) login page.
// Keycloak marks its login cookies Secure even on plaintext dev/test
// deployments; Go's cookie jar correctly refuses to send them over http, so
// the browser-flow brute force forwards them explicitly.
func (p *browserProber) captureSecureCookies(resp *httpclient.Response) {
	if resp == nil || resp.Request == nil {
		return
	}
	if strings.HasPrefix(strings.ToLower(resp.Request.URL), "https://") {
		return
	}
	for _, header := range resp.Header.Values("Set-Cookie") {
		parts := strings.SplitN(header, ";", 2)
		nameValue := strings.SplitN(parts[0], "=", 2)
		if len(nameValue) != 2 {
			continue
		}
		name := strings.TrimSpace(nameValue[0])
		value := strings.TrimSpace(nameValue[1])
		if name == "" {
			continue
		}
		p.cookies[name] = value
	}
}

func (p *browserProber) cookieHeader() string {
	if len(p.cookies) == 0 {
		return ""
	}
	names := make([]string, 0, len(p.cookies))
	for name := range p.cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+p.cookies[name])
	}
	return strings.Join(parts, "; ")
}

func (p *browserProber) tryLogin(username, password string) (*browserOutcome, error) {
	page, loginPage, err := p.fetchLoginPage(p.login.clientID, p.login.redirectURI)
	if err != nil {
		return nil, err
	}
	if text := lockoutMessageHTML(page); text != "" {
		return &browserOutcome{kind: browserLocked, detail: text, response: loginPage}, nil
	}
	action := extractLoginAction(page)
	if action == "" {
		return nil, errNoLoginForm
	}
	if err := p.limiter.wait(p.ctx); err != nil {
		return nil, err
	}
	form := url.Values{
		"username": {username},
		"password": {password},
	}
	opts := []httpclient.Option{
		httpclient.WithFollowRedirects(false),
		httpclient.WithNoCache(),
		httpclient.WithHeader("Origin", originOf(p.tc.Target.BaseURL)),
		httpclient.WithHeader("Referer", p.authURL()),
	}
	if cookie := p.cookieHeader(); cookie != "" {
		opts = append(opts, httpclient.WithHeader("Cookie", cookie))
	}
	resp, err := p.tc.HTTP.PostForm(p.ctx, action, form, opts...)
	if err != nil {
		return nil, err
	}
	body := resp.Text()
	if resp.Status == 429 {
		return &browserOutcome{kind: browserRateLimited, detail: "HTTP 429 from login form", response: resp}, nil
	}
	if text := lockoutMessageHTML(body); text != "" {
		return &browserOutcome{kind: browserLocked, detail: text, response: resp}, nil
	}
	if resp.Status == 302 || resp.Status == 303 {
		location := resp.Location()
		lower := strings.ToLower(location)
		if location != "" && !strings.Contains(lower, "error=") && !strings.Contains(lower, "login-actions/authenticate") {
			return &browserOutcome{kind: browserSuccess, detail: location, response: resp}, nil
		}
		return &browserOutcome{kind: browserInvalid, detail: location, response: resp}, nil
	}
	if resp.Status == 200 {
		if match := pendingRe.FindStringSubmatch(body); len(match) == 2 {
			return &browserOutcome{kind: browserPending, detail: strings.ToUpper(match[1]), response: resp}, nil
		}
		return &browserOutcome{kind: browserInvalid, detail: "login page re-rendered", response: resp}, nil
	}
	p.log.Debug("browser login unexpected response", "status", resp.Status, "location", resp.Location())
	return nil, fmt.Errorf("unexpected HTTP %d from login form", resp.Status)
}

func (p *browserProber) note(message string) {
	if message == "" {
		return
	}
	if p.notesSeen == nil {
		p.notesSeen = map[string]struct{}{}
	}
	if _, seen := p.notesSeen[message]; seen {
		return
	}
	if len(p.res.Notes) >= maxNotes {
		return
	}
	p.notesSeen[message] = struct{}{}
	p.res.Notes = append(p.res.Notes, message)
	p.log.Debug("browser brute note", "note", message)
}

func (p *browserProber) authURL() string {
	if p.login == nil {
		return ""
	}
	return p.authURLFor(p.login.clientID, p.login.redirectURI)
}

func (p *browserProber) authURLFor(clientID, redirectURI string) string {
	authEP := p.tc.Target.Endpoint(p.realm, "authorization")
	q := url.Values{
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {randomToken()},
		"nonce":         {randomToken()},
	}
	return authEP + "?" + q.Encode()
}

func (p *browserProber) endProgress() {
	p.res.Attempts = p.attempts
	if p.progress == nil {
		return
	}
	if p.res.Success {
		p.progress.Logf("Browser login brute force: valid credentials for %q (client %s, realm %s)", p.res.Username, p.res.ClientID, p.res.Realm)
	} else {
		p.progress.Logf("Browser login brute force: %d attempt(s), no valid credentials", p.res.Attempts)
	}
	p.progress.SetDetail("attempted=%d | success=%v | locked=%v | rate_limited=%v", p.res.Attempts, p.res.Success, p.res.Locked, p.res.RateLimited)
	p.progress.EndPhase()
}

func redirectURIs(tc *module.Context, realm, clientID string) []string {
	base := strings.TrimRight(tc.Target.BaseURL, "/")
	issuer := tc.Target.Endpoint(realm, "issuer")
	if issuer == "" {
		issuer = base + "/realms/" + realm
	}
	origin := originOf(base)
	var out []string
	add := func(u string) {
		if u == "" || strings.Contains(u, "//realms/") {
			return
		}
		for _, existing := range out {
			if existing == u {
				return
			}
		}
		out = append(out, u)
	}
	switch strings.ToLower(clientID) {
	case "security-admin-console":
		add(base + "/admin/" + realm + "/console/")
		add(origin + "/admin/" + realm + "/console/")
	case "account-console":
		add(issuer + "/account/")
		add(origin + "/realms/" + realm + "/account/")
	default:
		add(issuer + "/account/")
		add(origin + "/")
	}
	return out
}

func extractLoginAction(page string) string {
	for _, tag := range formTagRe.FindAllString(page, -1) {
		if !strings.Contains(strings.ToLower(tag), "kc-form-login") {
			continue
		}
		if match := formActRe.FindStringSubmatch(tag); len(match) == 2 {
			return html.UnescapeString(strings.TrimSpace(match[1]))
		}
	}
	return ""
}

func lockoutMessageHTML(body string) string {
	lower := strings.ToLower(body)
	for _, keyword := range []string{
		"temporarily disabled",
		"temporarily locked",
		"too many failed",
		"too many login",
		"brute force",
		"account is disabled",
	} {
		if strings.Contains(lower, keyword) {
			return keyword
		}
	}
	return ""
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	return u.Scheme + "://" + u.Host
}

// redactRedirect strips one-time authorization codes and session identifiers
// from redirect URLs before they reach reports.
func redactRedirect(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "?") + "?[redacted]"
}

func randomToken() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "keyclohack"
	}
	return hex.EncodeToString(buf)
}

// newBrowserCredentialFinding reports credentials confirmed through the
// browser login form (no tokens are obtained or exchanged).
func newBrowserCredentialFinding(realm, client, username, password, authURL, redirect string, resp *httpclient.Response) *model.Finding {
	redirect = redactRedirect(redirect)
	info := module.Info{
		ID:          moduleID + "-browser",
		Name:        "Valid credentials found (browser login flow)",
		Severity:    model.Critical,
		Category:    "auth",
		Tags:        []string{"auth", "brute-force", "credentials", "browser-flow"},
		Description: fmt.Sprintf("The Keycloak browser login form for realm %q and client %q accepted username %q with password %q and redirected the session to %q. Direct grants may be disabled, but interactive logins remain guessable.", realm, client, username, password, redirect),
		Impact:      "An attacker can sign in as the user through the admin or account console and access whatever the account is authorized for.",
		Remediation: "Rotate the guessed password, enforce a strong password policy and MFA, enable brute-force detection, and alert on repeated interactive login failures.",
		References: []string{
			"https://www.keycloak.org/docs/latest/server_admin/#brute-force-protection",
			"https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
		},
	}
	f := module.NewFinding(info)
	f.Confidence = model.Certain
	f.Realm = realm
	f.Endpoint = authURL
	if resp != nil {
		f.Request, f.Response = resp.Evidence()
		f.Response = redactTokenEvidence(f.Response)
		if f.Response != nil && f.Response.Headers != nil {
			for key, value := range f.Response.Headers {
				if strings.EqualFold(key, "Location") {
					f.Response.Headers[key] = redactRedirect(value)
				}
			}
		}
	}
	f.Evidence = fmt.Sprintf("realm=%q client_id=%q username=%q password=%q flow=browser-login redirect=%q", realm, client, username, password, redirect)
	f.Extracted = map[string]string{
		"realm":     realm,
		"client_id": client,
		"username":  username,
		"password":  password,
		"flow":      "browser-login",
	}
	return f
}
