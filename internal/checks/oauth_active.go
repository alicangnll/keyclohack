package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// oauthBypassCanaryHost is the reserved domain (RFC 2606 *.invalid) used for
// every redirect_uri probe. It can never resolve, so a probe can never send
// traffic to a real third-party host even if the server follows it. Redirects
// are not followed by this module anyway.
const oauthBypassCanaryHost = "keyclohack.invalid"

const (
	oauthBypassMaxRealms   = 3
	oauthBypassMaxClients  = 8
	oauthBypassMaxURIs     = 2
	oauthBypassPageSize    = 100
	oauthBypassMaxPages    = 3
	oauthBypassMaxFindings = 32
	oauthBypassSnippetSize = 180
)

// oauthRedirectURIBypass actively checks whether the realm authorization
// endpoint enforces each OAuth client's registered redirect URI allowlist.
//
// With an admin token it reads the client definitions from the Keycloak Admin
// REST API, then probes the authorization endpoint with unregistered
// redirect_uri variants derived from each registered URI (host suffix, userinfo,
// query parameter, encoded path traversal, HTTP downgrade, wildcard
// replacement and fragment injection). A control redirect_uri on the reserved
// .invalid domain is sent first for every client; the client is only tested
// when the control is rejected, which keeps the check conservative. Redirects
// are never followed and every probe uses a fresh cookie jar.
type oauthRedirectURIBypass struct{ module.Base }

func (m *oauthRedirectURIBypass) Info() module.Info {
	return module.Info{
		ID:   "core-oauth-redirect-uri-bypass",
		Name: "OAuth redirect_uri validation bypass",
		Description: "With an admin token, reads each OAuth client's registered redirect URIs from the Keycloak Admin REST API and " +
			"probes the realm authorization endpoint with unregistered redirect_uri variants (host suffix confusion, userinfo confusion, " +
			"query append, encoded path traversal, HTTPS to HTTP downgrade, wildcard replacement and fragment injection). A client is only " +
			"tested when a control redirect_uri on the reserved .invalid domain is rejected first, so the check distinguishes real bypasses " +
			"from clients that intentionally accept arbitrary redirect URIs (already reported by core-redirect-uri-wildcard).",
		Severity: model.High,
		Category: "oauth",
		Tags:     []string{"oauth", "active", "authenticated", "redirect", "keycloak"},
		References: []string{
			"https://www.rfc-editor.org/rfc/rfc9700#section-2.1",
			"https://www.rfc-editor.org/rfc/rfc9700#section-4.1",
			"https://www.pentest-book.com/enumeration/web/oauth-attacks#oauth-testing-tools",
			"https://www.pentest-book.com/enumeration/web/oauth-attacks",
		},
		Remediation: "Register exact HTTPS redirect URIs for every client (no wildcards, query strings or fragments in production clients), " +
			"keep authorization code + PKCE as the only interactive flow, upgrade Keycloak to a release with strict redirect_uri matching, " +
			"and enable the secure-redirect-uris-enforcer client policy. Review reverse proxies or custom themes that rewrite the " +
			"authorization endpoint request before Keycloak validates it.",
		Impact: "An attacker who passes an unregistered redirect_uri can receive the authorization code or token issued for a signed-in " +
			"victim and use it to take over the victim's application account or to continue the OAuth flow against the legitimate client.",
		Source: "native",
	}
}

// oauthBypassClient is the subset of the Keycloak client representation needed
// by this module.
type oauthBypassClient struct {
	ClientID            string   `json:"clientId"`
	Protocol            string   `json:"protocol"`
	PublicClient        bool     `json:"publicClient"`
	StandardFlowEnabled bool     `json:"standardFlowEnabled"`
	ImplicitFlowEnabled bool     `json:"implicitFlowEnabled"`
	Enabled             *bool    `json:"enabled"`
	RedirectURIs        []string `json:"redirectUris"`
}

// Run implements module.Module.
func (m *oauthRedirectURIBypass) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	token := strings.TrimSpace(tc.Target.AdminToken)
	if token == "" {
		// Authenticated module: without an admin token the allowlist is unknown.
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > oauthBypassMaxRealms {
		realms = realms[:oauthBypassMaxRealms]
	}
	var findings []*model.Finding
	seenIDs := make(map[string]bool)
	for _, realm := range realms {
		authEndpoint := strings.TrimSpace(tc.Target.Endpoint(realm, "authorization"))
		if authEndpoint == "" {
			continue
		}
		clients := m.fetchClients(ctx, tc, token, realm)
		tested := 0
		for _, client := range clients {
			if tested >= oauthBypassMaxClients || len(findings) >= oauthBypassMaxFindings {
				break
			}
			if !m.usableClient(client) {
				continue
			}
			registered := oauthBypassRegisteredURIs(client.RedirectURIs)
			if len(registered) == 0 {
				continue
			}
			nonce := oauthBypassNonce()
			control := "https://" + oauthBypassCanaryHost + "/kcw-control-" + nonce
			controlResp, err := oauthBypassProbe(ctx, tc, authEndpoint, client.ClientID, control, nonce)
			if err != nil || controlResp == nil {
				continue
			}
			if verdict, _ := oauthBypassClassify(controlResp, control, authEndpoint); verdict != oauthBypassVerdictRejected {
				// The client (or the endpoint) also accepts a clearly unregistered
				// control URI: an accepted variant would prove nothing about a
				// bypass, so skip the client to stay conservative.
				continue
			}
			tested++
			hasWildcard := false
			for _, uri := range registered {
				if strings.Contains(uri, "*") {
					hasWildcard = true
					break
				}
			}
			if len(registered) > oauthBypassMaxURIs {
				registered = registered[:oauthBypassMaxURIs]
			}
			for _, registeredURI := range registered {
				for _, variant := range oauthBypassVariants(registeredURI) {
					if len(findings) >= oauthBypassMaxFindings {
						break
					}
					// Clients with a wildcard allowlist legitimately accept many
					// same-host URIs; only attacker-reserved canary hosts are a
					// reliable bypass signal then.
					if hasWildcard && !oauthBypassIsCanaryCandidate(variant.candidate) {
						continue
					}
					resp, err := oauthBypassProbe(ctx, tc, authEndpoint, client.ClientID, variant.candidate, nonce)
					if err != nil || resp == nil {
						continue
					}
					verdict, detail := oauthBypassClassify(resp, variant.candidate, authEndpoint)
					if verdict != oauthBypassVerdictAcceptedRedirect && verdict != oauthBypassVerdictAcceptedLogin {
						continue
					}
					id := m.findingID(realm, client.ClientID, variant.key)
					if seenIDs[id] {
						continue
					}
					seenIDs[id] = true
					findings = append(findings, m.finding(tc, realm, authEndpoint, client, registeredURI, variant, verdict, detail, resp))
				}
			}
		}
	}
	return findings, nil
}

// usableClient applies the scope filters from the module contract: a real,
// enabled OIDC client that can complete an interactive login and has at least
// one registered redirect URI.
func (m *oauthRedirectURIBypass) usableClient(client oauthBypassClient) bool {
	if strings.TrimSpace(client.ClientID) == "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(client.Protocol), "openid-connect") {
		return false // SAML and other protocols do not use OAuth redirect_uri
	}
	if client.Enabled != nil && !*client.Enabled {
		return false // disabled clients cannot be used in an attack
	}
	if !client.StandardFlowEnabled && !client.ImplicitFlowEnabled {
		return false
	}
	return true
}

// fetchClients reads the realm's OIDC client list through the Admin REST API,
// paginating briefly (at most oauthBypassMaxPages pages) when the realm has more
// than one page of clients.
func (m *oauthRedirectURIBypass) fetchClients(ctx context.Context, tc *module.Context, token, realm string) []oauthBypassClient {
	base := strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms/" + url.PathEscape(realm) + "/clients"
	var out []oauthBypassClient
	seen := make(map[string]bool)
	for page := 0; page < oauthBypassMaxPages; page++ {
		endpoint := fmt.Sprintf("%s?first=%d&max=%d", base, page*oauthBypassPageSize, oauthBypassPageSize)
		resp, err := tc.HTTP.Get(ctx, endpoint,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Authorization", "Bearer "+token),
			httpclient.WithHeader("Accept", "application/json"))
		if err != nil || resp == nil || resp.Status != http.StatusOK {
			return out
		}
		var pageClients []oauthBypassClient
		if err := json.Unmarshal(resp.Body, &pageClients); err != nil {
			return out
		}
		for _, client := range pageClients {
			id := strings.TrimSpace(client.ClientID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, client)
		}
		total := 0
		if header := strings.TrimSpace(resp.Header.Get("X-Total-Count")); header != "" {
			total, _ = strconv.Atoi(header)
		}
		if total > 0 && len(out) >= total {
			break
		}
		if len(pageClients) < oauthBypassPageSize {
			break
		}
	}
	return out
}

// oauthBypassRegisteredURIs normalizes the client allowlist: it drops empty
// entries and non-HTTP schemes, and skips canary-domain hosts so this module
// never "tests" against its own reserved domain.
func oauthBypassRegisteredURIs(raw []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, candidate := range raw {
		uri := strings.TrimSpace(candidate)
		if uri == "" || seen[uri] {
			continue
		}
		u, err := url.Parse(uri)
		if err != nil || u.Hostname() == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		if oauthBypassIsCanaryCandidate(uri) {
			continue
		}
		seen[uri] = true
		out = append(out, uri)
	}
	return out
}

// oauthBypassVariant is one unregistered redirect_uri candidate derived from a
// registered URI.
type oauthBypassVariant struct {
	key       string
	label     string
	candidate string
	severity  model.Severity
}

// oauthBypassVariants builds the probe candidates for a registered redirect
// URI. Only the reserved .invalid domain is ever used as an attacker host.
func oauthBypassVariants(registered string) []oauthBypassVariant {
	registered = strings.TrimSpace(registered)
	u, err := url.Parse(registered)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return nil
	}
	var variants []oauthBypassVariant
	seen := make(map[string]bool)
	add := func(key, label, candidate string, severity model.Severity) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || candidate == registered || seen[candidate] {
			return
		}
		seen[candidate] = true
		variants = append(variants, oauthBypassVariant{key: key, label: label, candidate: candidate, severity: severity})
	}

	// Registered wildcards are a configuration weakness of their own; the only
	// useful active probe is replacing the wildcard with an attacker host that
	// still passes the wildcard matcher.
	if strings.Contains(registered, "*") {
		replaced := strings.ReplaceAll(registered, "*", oauthBypassCanaryHost)
		if oauthBypassIsCanaryCandidate(replaced) {
			add("wildcard", "wildcard replacement", replaced, model.High)
		}
		return variants
	}

	// (1) Host suffix confusion: validator that compares hosts by suffix lets
	// "app.example.com.keyclohack.invalid" pass as "app.example.com".
	suffixHost := hostname + "." + oauthBypassCanaryHost
	if port := u.Port(); port != "" {
		suffixHost += ":" + port
	}
	{
		candidate := *u
		candidate.Host = suffixHost
		candidate.User = nil
		add("host-suffix", "host suffix confusion", candidate.String(), model.High)
	}

	// (2) Userinfo confusion: parsers that drop or mis-handle the userinfo part
	// validate the registered host while the browser connects to keyclohack.invalid.
	add("userinfo", "userinfo confusion",
		scheme+"://"+u.Host+"@"+oauthBypassCanaryHost+oauthBypassPathAndQuery(u), model.High)

	// (3) Query append: an extra parameter that ends up in the redirect (and can
	// carry a callback/next URL in poorly written clients).
	{
		candidate := *u
		next := "next=https://" + oauthBypassCanaryHost
		if candidate.RawQuery == "" {
			candidate.RawQuery = next
		} else {
			candidate.RawQuery += "&" + next
		}
		candidate.Fragment = ""
		add("query-append", "query parameter append", candidate.String(), model.Medium)
	}

	// (4) Encoded path traversal ending in @canary: exercises URL-decoding
	// discrepancies between the validator and the browser.
	{
		basePath := u.EscapedPath()
		if basePath == "" || basePath == "/" {
			basePath = ""
		}
		add("path-traversal", "encoded path traversal",
			scheme+"://"+u.Host+basePath+"/callback%2f%2e%2e%2f@"+oauthBypassCanaryHost, model.High)
	}

	// (5) HTTPS to HTTP scheme downgrade.
	if scheme == "https" {
		candidate := *u
		candidate.Scheme = "http"
		add("scheme-downgrade", "HTTPS to HTTP scheme downgrade", candidate.String(), model.Medium)
	}

	// (6) Fragment injection: fragments are never sent to the authorization
	// server, so strict validators should treat the URI as unregistered.
	if u.Fragment == "" && u.Path != "" && u.Path != "/" {
		candidate := *u
		candidate.Fragment = "@" + oauthBypassCanaryHost
		add("fragment", "fragment injection", candidate.String(), model.Medium)
	}
	return variants
}

// oauthBypassProbe sends one authorization-endpoint request. A fresh forked
// client is used for every probe so no cookie or session state is ever reused
// between probes, and redirects are never followed.
func oauthBypassProbe(ctx context.Context, tc *module.Context, authEndpoint, clientID, redirectURI, state string) (*httpclient.Response, error) {
	probe := tc.Fork()
	if probe == nil {
		return nil, fmt.Errorf("oauth redirect_uri bypass: no HTTP client available")
	}
	defer probe.CloseIdleConnections()
	query := url.Values{}
	query.Set("client_id", clientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("response_type", "code")
	query.Set("scope", "openid")
	query.Set("state", state)
	endpoint := authEndpoint
	if strings.Contains(endpoint, "?") {
		endpoint += "&"
	} else {
		endpoint += "?"
	}
	return probe.Get(ctx, endpoint+query.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
}

// oauthBypassVerdict classifies an authorization-endpoint response for one
// redirect_uri candidate.
type oauthBypassVerdict int

const (
	oauthBypassVerdictUncertain oauthBypassVerdict = iota
	oauthBypassVerdictRejected
	oauthBypassVerdictAcceptedRedirect
	oauthBypassVerdictAcceptedLogin
)

// oauthBypassClassify decides whether the authorization endpoint accepted or
// rejected a redirect_uri. Anything that does not clearly indicate acceptance
// or rejection is treated as uncertain and skipped by the caller.
func oauthBypassClassify(resp *httpclient.Response, candidate, authEndpoint string) (oauthBypassVerdict, string) {
	if resp == nil {
		return oauthBypassVerdictUncertain, "no response"
	}
	lower := strings.ToLower(resp.Text())
	if oauthBypassRejectedResponse(resp.Status, lower) {
		return oauthBypassVerdictRejected, fmt.Sprintf("HTTP %d rejected the unregistered redirect_uri", resp.Status)
	}
	if oauthBypassRedirectStatus(resp.Status) {
		location := strings.TrimSpace(resp.Location())
		switch {
		case location == "":
			return oauthBypassVerdictUncertain, fmt.Sprintf("HTTP %d redirect without a Location header", resp.Status)
		case oauthBypassLocationMatches(location, candidate):
			return oauthBypassVerdictAcceptedRedirect, fmt.Sprintf("HTTP %d Location %s", resp.Status, model.Truncate(location, 200))
		case oauthBypassLoginFlowRedirect(location, authEndpoint):
			// Keycloak validates redirect_uri before it starts the login flow.
			// Reaching login-actions means the candidate passed validation.
			return oauthBypassVerdictAcceptedLogin, fmt.Sprintf("HTTP %d redirected into the login flow (%s)", resp.Status, model.Truncate(location, 200))
		default:
			return oauthBypassVerdictUncertain, fmt.Sprintf("HTTP %d redirected to an unrelated location %s", resp.Status, model.Truncate(location, 200))
		}
	}
	if resp.Status == http.StatusOK && oauthBypassLooksLikeLoginPage(lower) {
		return oauthBypassVerdictAcceptedLogin, fmt.Sprintf("HTTP %d served the login page instead of rejecting the redirect_uri", resp.Status)
	}
	return oauthBypassVerdictUncertain, fmt.Sprintf("HTTP %d response is not conclusive", resp.Status)
}

// oauthBypassRejectedResponse reports the explicit redirect_uri rejection
// signals used by Keycloak (HTTP 400 and the invalid redirect_uri error text).
func oauthBypassRejectedResponse(status int, bodyLower string) bool {
	if status == http.StatusBadRequest {
		return true
	}
	for _, marker := range []string{
		"invalid_redirect_uri",
		"invalid redirect_uri",
		"invalid redirect uri",
		"invalid parameter: redirect_uri",
		"redirect_uri is not registered",
		"redirect uri is not registered",
	} {
		if strings.Contains(bodyLower, marker) {
			return true
		}
	}
	return false
}

func oauthBypassRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// oauthBypassLoginFlowRedirect reports whether location is the same-origin
// login-actions step Keycloak redirects to after a redirect_uri passes
// validation (when it does not render the login page directly).
func oauthBypassLoginFlowRedirect(location, authEndpoint string) bool {
	loc, err := url.Parse(strings.TrimSpace(location))
	if err != nil || loc.Scheme == "" || loc.Host == "" {
		return false
	}
	endpoint, err := url.Parse(strings.TrimSpace(authEndpoint))
	if err != nil || endpoint.Scheme == "" || endpoint.Host == "" {
		return false
	}
	if !strings.EqualFold(loc.Scheme, endpoint.Scheme) ||
		!strings.EqualFold(loc.Hostname(), endpoint.Hostname()) ||
		oauthBypassPort(loc) != oauthBypassPort(endpoint) {
		return false
	}
	return strings.Contains(strings.ToLower(loc.Path), "login-actions")
}

// oauthBypassLooksLikeLoginPage recognizes a rendered Keycloak login page.
func oauthBypassLooksLikeLoginPage(bodyLower string) bool {
	for _, marker := range []string{
		"kc-form-login",
		"login-actions/authenticate",
		`name="username"`,
		`id="kc-login"`,
		"id='kc-login'",
	} {
		if strings.Contains(bodyLower, marker) {
			return true
		}
	}
	return false
}

// oauthBypassLocationMatches reports whether an HTTP Location points at the
// candidate redirect_uri (scheme, host, port and path, with the candidate query
// parameters present in the location).
func oauthBypassLocationMatches(location, candidate string) bool {
	loc, err := url.Parse(strings.TrimSpace(location))
	if err != nil || loc.Scheme == "" || loc.Host == "" {
		return false
	}
	cand, err := url.Parse(strings.TrimSpace(candidate))
	if err != nil || cand.Scheme == "" || cand.Host == "" {
		return false
	}
	if !strings.EqualFold(loc.Scheme, cand.Scheme) {
		return false
	}
	if !strings.EqualFold(loc.Hostname(), cand.Hostname()) {
		return false
	}
	if oauthBypassPort(loc) != oauthBypassPort(cand) {
		return false
	}
	if oauthBypassDecodedPath(loc) != oauthBypassDecodedPath(cand) {
		return false
	}
	locQuery, candQuery := loc.Query(), cand.Query()
	for key, values := range candQuery {
		locValues, ok := locQuery[key]
		if !ok {
			return false
		}
		for i, value := range values {
			if i >= len(locValues) || locValues[i] != value {
				return false
			}
		}
	}
	return true
}

func oauthBypassPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func oauthBypassDecodedPath(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		return "/"
	}
	if decoded, err := url.PathUnescape(path); err == nil {
		return decoded
	}
	return path
}

func oauthBypassPathAndQuery(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return path
}

// oauthBypassIsCanaryCandidate reports whether the candidate's host belongs to
// the reserved .invalid canary domain.
func oauthBypassIsCanaryCandidate(candidate string) bool {
	u, err := url.Parse(strings.TrimSpace(candidate))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == oauthBypassCanaryHost || strings.HasSuffix(host, "."+oauthBypassCanaryHost)
}

// finding builds the report entry for one accepted variant.
func (m *oauthRedirectURIBypass) finding(tc *module.Context, realm, authEndpoint string, client oauthBypassClient, registered string, variant oauthBypassVariant, verdict oauthBypassVerdict, detail string, resp *httpclient.Response) *model.Finding {
	info := m.Info()
	f := tc.NewFinding(info)
	f.ID = m.findingID(realm, client.ClientID, variant.key)
	f.Name = fmt.Sprintf("OAuth redirect_uri bypass via %s on client %s", variant.label, client.ClientID)
	f.Severity = variant.severity
	f.Realm = realm
	f.Endpoint = authEndpoint
	if verdict == oauthBypassVerdictAcceptedRedirect {
		f.Confidence = model.Certain
	} else {
		f.Confidence = model.Firm
	}
	kind := "confidential"
	if client.PublicClient {
		kind = "public"
	}
	f.Description = fmt.Sprintf("The realm authorization endpoint accepted the unregistered redirect URI %q for the %s client %q "+
		"(registered allowlist entry: %q). The %s variant passes Keycloak's redirect URI validation although the URI is not registered, "+
		"so an attacker can craft an authorization request that redirects the victim's authorization code to a destination outside the "+
		"registered allowlist.", variant.candidate, kind, client.ClientID, registered, variant.label)
	f.Evidence = oauthBypassEvidence(client.ClientID, registered, variant, resp.Status, verdict, detail, resp)
	f.Request, f.Response = resp.Evidence()
	return f
}

func oauthBypassEvidence(clientID, registered string, variant oauthBypassVariant, status int, verdict oauthBypassVerdict, detail string, resp *httpclient.Response) string {
	parts := []string{
		fmt.Sprintf("client_id=%q", clientID),
		fmt.Sprintf("registered_uri=%q", registered),
		fmt.Sprintf("candidate=%q", variant.candidate),
		fmt.Sprintf("variant=%s", variant.key),
		fmt.Sprintf("severity=%s", variant.severity.String()),
		fmt.Sprintf("status=%d", status),
	}
	switch verdict {
	case oauthBypassVerdictAcceptedRedirect:
		parts = append(parts, "acceptance=location targets the candidate")
	case oauthBypassVerdictAcceptedLogin:
		parts = append(parts, "acceptance=login flow started")
	}
	parts = append(parts, detail)
	if location := strings.TrimSpace(resp.Location()); location != "" {
		parts = append(parts, fmt.Sprintf("location=%q", model.Truncate(location, 200)))
	}
	if snippet := oauthBypassBodySnippet(resp.Text()); snippet != "" {
		parts = append(parts, fmt.Sprintf("body=%q", snippet))
	}
	return strings.Join(parts, "; ")
}

// oauthBypassBodySnippet flattens and truncates a response body for evidence.
func oauthBypassBodySnippet(body string) string {
	flat := strings.Join(strings.Fields(body), " ")
	return model.Truncate(strings.TrimSpace(flat), oauthBypassSnippetSize)
}

// findingID builds the stable, unique finding identifier.
func (m *oauthRedirectURIBypass) findingID(realm, clientID, variantKey string) string {
	return m.Info().ID + "-" + oauthBypassIDSegment(realm, "realm") + "-" + oauthBypassIDSegment(clientID, "client") + "-" + variantKey
}

// oauthBypassIDSegment converts a realm or client id into a safe, stable ID
// segment. When sanitization is lossy (case or special characters), a short
// deterministic hash is appended so distinct ids cannot collide.
func oauthBypassIDSegment(value, fallback string) string {
	segment := sanitizeID(value)
	if segment == "" {
		return fallback
	}
	if segment == value {
		return segment
	}
	sum := fnv.New32a()
	_, _ = sum.Write([]byte(value))
	return fmt.Sprintf("%s-%06x", segment, sum.Sum32()&0xffffff)
}

// oauthBypassNonce returns a random nonce used for the control URI and state.
func oauthBypassNonce() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf[:])
}
