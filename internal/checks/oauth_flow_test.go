package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

// oauthFlowTestServer is a minimal read-only authorization server for the
// oauth-flow-hardening check tests.
type oauthFlowTestServer struct {
	*httptest.Server
	mu          sync.Mutex
	methods     []string
	paths       []string
	authQueries []string
	// strictAcceptsMissing accepts a code request without redirect_uri.
	strictAcceptsMissing bool
	// strictAcceptsOriginPath accepts an unregistered path on the target origin.
	strictAcceptsOriginPath bool
	// looseClients accept any redirect_uri.
	looseClients map[string]bool
	// authStatus overrides the authorization endpoint response when non-zero.
	authStatus int
	// discoveryMode selects which metadata documents exist.
	discoveryMode string
}

func newOAuthFlowTestServer(t *testing.T) *oauthFlowTestServer {
	t.Helper()
	server := &oauthFlowTestServer{
		strictAcceptsMissing:    true,
		strictAcceptsOriginPath: true,
		looseClients:            map[string]bool{"loose": true},
		discoveryMode:           "oidc",
	}
	server.Server = httptest.NewServer(http.HandlerFunc(server.handle))
	t.Cleanup(server.Close)
	return server
}

func (s *oauthFlowTestServer) record(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods = append(s.methods, r.Method)
	s.paths = append(s.paths, r.URL.Path)
}

func (s *oauthFlowTestServer) snapshot() (methods, paths []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.methods...), append([]string(nil), s.paths...)
}

func (s *oauthFlowTestServer) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	doc := map[string]any{
		"issuer":                                s.URL + "/realms/master",
		"authorization_endpoint":                s.URL + "/realms/master/protocol/openid-connect/auth",
		"token_endpoint":                        s.URL + "/realms/master/protocol/openid-connect/token",
		"pushed_authorization_request_endpoint": s.URL + "/par",
		"require_pushed_authorization_requests": false,
		"request_uri_parameter_supported":       true,
		"device_authorization_endpoint":         s.URL + "/device",
		"backchannel_authentication_endpoint":   s.URL + "/ciba",
		"grant_types_supported":                 []string{"authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"},
		"code_challenge_methods_supported":      []string{"plain", "S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "none"},
		"dpop_signing_alg_values_supported":     []string{"ES256"},
		"client_secret":                         "discovery-canary-secret",
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func (s *oauthFlowTestServer) handle(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	switch {
	case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
		if s.discoveryMode == "none" {
			http.NotFound(w, r)
			return
		}
		s.discovery(w, r)
	case strings.HasSuffix(r.URL.Path, "/.well-known/oauth-authorization-server"):
		if s.discoveryMode != "oauth-only" {
			http.NotFound(w, r)
			return
		}
		s.discovery(w, r)
	case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth"):
		s.handleAuth(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *oauthFlowTestServer) handleAuth(w http.ResponseWriter, r *http.Request) {
	if s.authStatus != 0 {
		w.WriteHeader(s.authStatus)
		return
	}
	query := r.URL.Query()
	clientID := query.Get("client_id")
	redirectURI := query.Get("redirect_uri")
	s.mu.Lock()
	s.authQueries = append(s.authQueries, r.URL.RawQuery)
	s.mu.Unlock()
	if s.looseClients[clientID] {
		s.loginPage(w)
		return
	}
	if clientID != "strict" {
		http.Error(w, "Client not found", http.StatusBadRequest)
		return
	}
	switch {
	case redirectURI == "":
		if s.strictAcceptsMissing {
			s.loginPage(w)
			return
		}
	case strings.HasPrefix(redirectURI, s.URL+"/kcw-flow-unregistered-"):
		if s.strictAcceptsOriginPath {
			s.loginPage(w)
			return
		}
	case strings.Contains(redirectURI, "#"):
	case strings.Contains(redirectURI, "@"):
	case strings.Contains(redirectURI, "keyclohack.invalid"):
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`<!doctype html><html><body><h1>We are sorry...</h1><p>Invalid parameter: redirect_uri</p></body></html>`))
}

func (s *oauthFlowTestServer) loginPage(w http.ResponseWriter) {
	// A session cookie is attached deliberately: findings must never carry it.
	w.Header().Set("Set-Cookie", "KEYCLOAK_SESSION=session-canary-value; HttpOnly")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html><body>
<div id="kc-form-login"><form action="` + s.URL + `/realms/master/login-actions/authenticate" method="post">
<input name="username"><input name="password"><button id="kc-login">Sign in</button></form></div></body></html>`))
}

func oauthFlowTestContext(t *testing.T, serverURL string, clients ...string) *module.Context {
	t.Helper()
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	t.Cleanup(client.CloseIdleConnections)
	tgt, err := target.New(serverURL, client, slog.Default())
	if err != nil {
		t.Fatalf("target.New: %v", err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{
		Issuer:                serverURL + "/realms/master",
		AuthorizationEndpoint: serverURL + "/realms/master/protocol/openid-connect/auth",
		TokenEndpoint:         serverURL + "/realms/master/protocol/openid-connect/token",
	})
	for _, clientID := range clients {
		tgt.AddClient(clientID)
	}
	opts := config.Default()
	return &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
}

func TestOAuthFlowHardeningCapabilityDrift(t *testing.T) {
	server := newOAuthFlowTestServer(t)
	tc := oauthFlowTestContext(t, server.URL)
	findings, err := (&oauthFlowHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	names := map[string]*model.Finding{}
	for _, finding := range findings {
		names[finding.Name] = finding
		if finding.Severity > model.Medium {
			t.Fatalf("finding %q has severity %s; this module must never report High/Critical", finding.Name, finding.Severity)
		}
		if err := finding.Validate(); err != nil {
			t.Fatalf("invalid finding %q: %v", finding.Name, err)
		}
	}
	for _, want := range []string{
		"Pushed authorization requests are advertised but not required",
		"Device authorization grant is enabled",
		"CIBA backchannel authentication is enabled",
		"The CIBA endpoint is advertised without the CIBA grant type",
		"CIBA is advertised without backchannel token delivery modes",
		"Token exchange grant is enabled",
		"Token exchange is advertised while public clients are allowed at the token endpoint",
		"PKCE plain code-challenge method is advertised",
		"DPoP sender-constrained tokens are advertised",
	} {
		if _, ok := names[want]; !ok {
			t.Fatalf("missing capability finding %q", want)
		}
	}
	if got := names["Pushed authorization requests are advertised but not required"].Severity; got != model.Info {
		t.Fatalf("PAR-not-required severity = %s, want info", got)
	}
	if got := names["The CIBA endpoint is advertised without the CIBA grant type"].Severity; got != model.Low {
		t.Fatalf("CIBA drift severity = %s, want low", got)
	}
	if got := names["Token exchange is advertised while public clients are allowed at the token endpoint"].Severity; got != model.Low {
		t.Fatalf("token exchange drift severity = %s, want low", got)
	}
	// No probe findings should be produced when no clients were enumerated.
	if methods, paths := server.snapshot(); containsOAuthFlowPath(paths, "/protocol/openid-connect/auth") {
		t.Fatalf("authorization endpoint probed without enumerated clients: methods=%v paths=%v", methods, paths)
	}
}

func TestOAuthFlowHardeningRedirectProbes(t *testing.T) {
	server := newOAuthFlowTestServer(t)
	tc := oauthFlowTestContext(t, server.URL, "strict", "loose", "unknown-client")
	findings, err := (&oauthFlowHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	byID := map[string]*model.Finding{}
	for _, finding := range findings {
		byID[finding.ID] = finding
		if finding.Severity > model.Medium {
			t.Fatalf("finding %q has severity %s; this module must never report High/Critical", finding.Name, finding.Severity)
		}
	}
	var controlFinding, missingFinding, originFinding *model.Finding
	for _, finding := range findings {
		switch {
		case strings.Contains(finding.ID, "loose-unregistered-redirect-uri"):
			controlFinding = finding
		case strings.Contains(finding.ID, "strict-missing-redirect-uri"):
			missingFinding = finding
		case strings.Contains(finding.ID, "strict-origin-path-redirect-uri"):
			originFinding = finding
		}
	}
	if controlFinding == nil {
		t.Fatalf("missing control finding for the loose client; ids=%v", oauthFlowFindingIDs(findings))
	}
	if controlFinding.Severity != model.Medium || controlFinding.Confidence != model.Firm {
		t.Fatalf("control finding = %s/%s, want medium/firm", controlFinding.Severity, controlFinding.Confidence)
	}
	if !strings.Contains(controlFinding.Evidence, "client_id=\"loose\"") {
		t.Fatalf("control evidence lacks the client id: %s", controlFinding.Evidence)
	}
	if !strings.Contains(controlFinding.Evidence, "keyclohack.invalid") {
		t.Fatalf("control evidence lacks the canary redirect URI: %s", controlFinding.Evidence)
	}
	if missingFinding == nil {
		t.Fatalf("missing missing-redirect-uri finding; ids=%v", oauthFlowFindingIDs(findings))
	}
	if missingFinding.Severity != model.Low {
		t.Fatalf("missing-redirect-uri severity = %s, want low", missingFinding.Severity)
	}
	if !strings.Contains(missingFinding.Evidence, "redirect_uri omitted") {
		t.Fatalf("missing-redirect-uri evidence = %s", missingFinding.Evidence)
	}
	if originFinding == nil {
		t.Fatalf("missing origin-path finding; ids=%v", oauthFlowFindingIDs(findings))
	}
	if originFinding.Severity != model.Low || originFinding.Confidence != model.Tentative {
		t.Fatalf("origin-path finding = %s/%s, want low/tentative", originFinding.Severity, originFinding.Confidence)
	}
	if _, ok := byID[""]; ok {
		t.Fatal("finding with empty id")
	}

	// The check is strictly read-only: GET only and only discovery/auth paths.
	methods, paths := server.snapshot()
	for i, method := range methods {
		if method != http.MethodGet {
			t.Fatalf("request %d used method %s; the check must be read-only GET", i, method)
		}
	}
	for _, path := range paths {
		if path != "/realms/master/.well-known/openid-configuration" &&
			path != "/realms/master/.well-known/oauth-authorization-server" &&
			path != "/realms/master/protocol/openid-connect/auth" {
			t.Fatalf("unexpected request path %q; the check must not call token/device/PAR/CIBA endpoints", path)
		}
	}
	// Cross-origin or redirect-following traffic would show up as extra hosts in
	// the test server; the canary host can never resolve, so the server saw every
	// probe directly.

	// Discovery and probe responses may carry session cookies and metadata
	// canaries; no finding may serialize either.
	encoded, err := json.Marshal(findings)
	if err != nil {
		t.Fatalf("marshal findings: %v", err)
	}
	for _, secret := range []string{"session-canary-value", "discovery-canary-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("findings leaked %q: %s", secret, encoded)
		}
	}
	for _, finding := range findings {
		if finding.Response != nil {
			for header := range finding.Response.Headers {
				if strings.EqualFold(header, "Set-Cookie") {
					t.Fatalf("finding %q carries a Set-Cookie header", finding.ID)
				}
			}
			if finding.Response.Body != "" {
				t.Fatalf("finding %q carries a response body", finding.ID)
			}
		}
	}
}

func TestOAuthFlowHardeningSkipsWithoutDiscovery(t *testing.T) {
	server := newOAuthFlowTestServer(t)
	server.discoveryMode = "none"
	tc := oauthFlowTestContext(t, server.URL, "strict")
	findings, err := (&oauthFlowHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings without discovery metadata, got %v", oauthFlowFindingIDs(findings))
	}
	if _, paths := server.snapshot(); containsOAuthFlowPath(paths, "/protocol/openid-connect/auth") {
		t.Fatalf("authorization endpoint must not be probed when discovery is absent: %v", paths)
	}
}

func TestOAuthFlowHardeningSkipsWithoutAuthorizationEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{"issuer":%q,"grant_types_supported":["authorization_code"]}`, "http://"+r.Host)))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := oauthFlowTestContext(t, server.URL, "strict")
	findings, err := (&oauthFlowHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected authorization-code-without-endpoint drift finding")
	}
	for _, finding := range findings {
		if strings.Contains(finding.ID, "missing-redirect-uri") || strings.Contains(finding.ID, "unregistered-redirect-uri") {
			t.Fatalf("unexpected probe finding without an authorization endpoint: %s", finding.ID)
		}
	}
}

func TestOAuthFlowHardeningFallsBackToRFC8414Metadata(t *testing.T) {
	server := newOAuthFlowTestServer(t)
	server.discoveryMode = "oauth-only"
	tc := oauthFlowTestContext(t, server.URL)
	findings, err := (&oauthFlowHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected capability findings from RFC 8414 metadata")
	}
}

func TestOAuthFlowHardeningInconclusiveAuthorizationEndpoint(t *testing.T) {
	server := newOAuthFlowTestServer(t)
	server.authStatus = http.StatusInternalServerError
	tc := oauthFlowTestContext(t, server.URL, "strict", "loose")
	findings, err := (&oauthFlowHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, finding := range findings {
		if strings.Contains(finding.ID, "redirect-uri") {
			t.Fatalf("inconclusive endpoint must not produce probe findings: %s", finding.ID)
		}
	}
}

func TestOAuthFlowHardeningInfo(t *testing.T) {
	info := (&oauthFlowHardening{}).Info()
	if info.ID != "core-oauth-flow-hardening" {
		t.Fatalf("id = %q", info.ID)
	}
	if info.Severity != model.Medium {
		t.Fatalf("severity = %s, want medium (no High/Critical claims)", info.Severity)
	}
	if info.Category != "oauth" {
		t.Fatalf("category = %q", info.Category)
	}
	if info.Unsafe {
		t.Fatal("module must not be marked unsafe")
	}
	if !info.HasTag("keycloak") || !info.HasTag("oauth") {
		t.Fatalf("tags = %v", info.Tags)
	}
	if strings.TrimSpace(info.Impact) == "" || strings.TrimSpace(info.Remediation) == "" {
		t.Fatal("module metadata must include impact and remediation")
	}
}

func containsOAuthFlowPath(paths []string, suffix string) bool {
	for _, path := range paths {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func oauthFlowFindingIDs(findings []*model.Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		ids = append(ids, finding.ID)
	}
	return ids
}
