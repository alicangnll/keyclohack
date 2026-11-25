package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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

const oauthBypassTestToken = "test-admin-token"

func oauthBypassTestContext(t *testing.T, serverURL string) *module.Context {
	t.Helper()
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	tgt, err := target.New(serverURL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{
		Issuer:                serverURL + "/realms/master",
		AuthorizationEndpoint: serverURL + "/realms/master/protocol/openid-connect/auth",
	})
	tgt.AdminToken = oauthBypassTestToken
	opts := config.Default()
	return &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
}

func oauthBypassTestAdminClients(t *testing.T, clients []oauthBypassClient) []byte {
	t.Helper()
	data, err := json.Marshal(clients)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func oauthBypassWriteRejected(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte("<html><body><h1>We are sorry...</h1><p>Invalid parameter: redirect_uri</p></body></html>"))
}

func oauthBypassWriteLoginPage(w http.ResponseWriter) {
	w.Header().Set("Set-Cookie", "AUTH_SESSION_ID=kcw-test; Path=/")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte("<html><body><form id=\"kc-form-login\" action=\"/realms/master/login-actions/authenticate?session_code=kcw\">" +
		"<input name=\"username\" type=\"text\"><input name=\"password\" type=\"password\"></form></body></html>"))
}

func oauthBypassWriteRedirect(w http.ResponseWriter, location string) {
	w.Header().Set("Set-Cookie", "AUTH_SESSION_ID=kcw-test; Path=/")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// TestOAuthRedirectURIBypassDetectsAcceptedVariants drives the module against a
// mock admin API and authorization endpoint: the host-suffix and userinfo
// variants are accepted with a 302 to the candidate, the HTTP downgrade is
// accepted by rendering a login page, the login-flow redirect variant is
// accepted by a 302 into login-actions, and every other redirect_uri is
// rejected. Only accepted variants must become findings.
func TestOAuthRedirectURIBypassDetectsAcceptedVariants(t *testing.T) {
	clients := []oauthBypassClient{
		{ClientID: "host-bypass", Protocol: "openid-connect", PublicClient: true, StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}},
		{ClientID: "downgrade-client", Protocol: "openid-connect", StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}},
		{ClientID: "loginflow-bypass", Protocol: "openid-connect", PublicClient: true, StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}},
		{ClientID: "strict-client", Protocol: "openid-connect", StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}},
		{ClientID: "saml-app", Protocol: "saml", StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/saml"}},
		{ClientID: "no-flow", Protocol: "openid-connect", RedirectURIs: []string{"https://app.example.com/cb"}},
		{ClientID: "empty-uris", Protocol: "openid-connect", StandardFlowEnabled: true, RedirectURIs: []string{}},
		{ClientID: "disabled-client", Protocol: "openid-connect", StandardFlowEnabled: true, Enabled: oauthBypassTestBool(false), RedirectURIs: []string{"https://app.example.com/cb"}},
	}
	fixture := oauthBypassTestAdminClients(t, clients)

	var mu sync.Mutex
	authRequests := make(map[string]int)
	cookieRequests := 0
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/realms/master/clients":
			if r.Header.Get("Authorization") != "Bearer "+oauthBypassTestToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if first := r.URL.Query().Get("first"); first != "0" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fixture)
		case "/realms/master/protocol/openid-connect/auth":
			query := r.URL.Query()
			clientID := query.Get("client_id")
			redirectURI := query.Get("redirect_uri")
			mu.Lock()
			authRequests[clientID]++
			if r.Header.Get("Cookie") != "" {
				cookieRequests++
			}
			mu.Unlock()
			parsed, _ := url.Parse(redirectURI)
			switch clientID {
			case "host-bypass":
				if parsed != nil && (parsed.Hostname() == "app.example.com.keyclohack.invalid" ||
					(parsed.Hostname() == "keyclohack.invalid" && parsed.User != nil)) {
					oauthBypassWriteRedirect(w, redirectURI)
					return
				}
				oauthBypassWriteRejected(w)
			case "downgrade-client":
				if redirectURI == "http://app.example.com/cb" {
					oauthBypassWriteLoginPage(w)
					return
				}
				oauthBypassWriteRejected(w)
			case "loginflow-bypass":
				if parsed != nil && parsed.Hostname() == "app.example.com.keyclohack.invalid" {
					oauthBypassWriteRedirect(w, serverURL+"/realms/master/login-actions/authenticate?session_code=kcw")
					return
				}
				oauthBypassWriteRejected(w)
			default:
				oauthBypassWriteRejected(w)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	tc := oauthBypassTestContext(t, server.URL)
	findings, err := (&oauthRedirectURIBypass{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	type want struct {
		id         string
		severity   model.Severity
		confidence model.Confidence
		clientID   string
		variant    string
	}
	wants := []want{
		{"core-oauth-redirect-uri-bypass-master-host-bypass-host-suffix", model.High, model.Certain, "host-bypass", "host-suffix"},
		{"core-oauth-redirect-uri-bypass-master-host-bypass-userinfo", model.High, model.Certain, "host-bypass", "userinfo"},
		{"core-oauth-redirect-uri-bypass-master-downgrade-client-scheme-downgrade", model.Medium, model.Firm, "downgrade-client", "scheme-downgrade"},
		{"core-oauth-redirect-uri-bypass-master-loginflow-bypass-host-suffix", model.High, model.Firm, "loginflow-bypass", "host-suffix"},
	}
	moduleInfo := (&oauthRedirectURIBypass{}).Info()
	if len(findings) != len(wants) {
		t.Fatalf("expected %d findings, got %d: %+v", len(wants), len(findings), findings)
	}
	byID := make(map[string]*model.Finding, len(findings))
	for _, finding := range findings {
		byID[finding.ID] = finding
	}
	for _, want := range wants {
		finding, ok := byID[want.id]
		if !ok {
			t.Fatalf("missing finding %q (got %v)", want.id, findingIDs(findings))
		}
		if finding.Severity != want.severity {
			t.Errorf("%s: severity = %s, want %s", want.id, finding.Severity, want.severity)
		}
		if finding.Confidence != want.confidence {
			t.Errorf("%s: confidence = %s, want %s", want.id, finding.Confidence, want.confidence)
		}
		if finding.Realm != "master" {
			t.Errorf("%s: realm = %q, want master", want.id, finding.Realm)
		}
		if finding.Module != moduleInfo.ID || finding.Category != "oauth" {
			t.Errorf("%s: module/category = %q/%q", want.id, finding.Module, finding.Category)
		}
		if !hasTag(finding.Tags, "oauth") {
			t.Errorf("%s: tags %v missing oauth", want.id, finding.Tags)
		}
		for _, expected := range []string{
			fmt.Sprintf("client_id=%q", want.clientID),
			"registered_uri=\"https://app.example.com/cb\"",
			"variant=" + want.variant,
			"status=",
		} {
			if !strings.Contains(finding.Evidence, expected) {
				t.Errorf("%s: evidence %q missing %q", want.id, finding.Evidence, expected)
			}
		}
		if finding.Request == nil || finding.Response == nil {
			t.Errorf("%s: missing HTTP request/response evidence", want.id)
		}
		if strings.Contains(finding.Evidence, oauthBypassTestToken) || strings.Contains(finding.Evidence, "Bearer") {
			t.Errorf("%s: evidence leaks the admin token", want.id)
		}
	}

	// Clients that are not reversible login candidates must never be probed.
	mu.Lock()
	defer mu.Unlock()
	for _, skipped := range []string{"saml-app", "no-flow", "empty-uris", "disabled-client"} {
		if authRequests[skipped] != 0 {
			t.Errorf("client %q should not be probed, got %d auth requests", skipped, authRequests[skipped])
		}
	}
	for _, tested := range []string{"host-bypass", "downgrade-client", "loginflow-bypass", "strict-client"} {
		if authRequests[tested] != 7 { // 1 control + 6 variants
			t.Errorf("client %q: got %d auth requests, want 7", tested, authRequests[tested])
		}
	}
	if cookieRequests != 0 {
		t.Errorf("authorization probes must not send cookies, got %d requests with a Cookie header", cookieRequests)
	}
	if len(authRequests) != 4 {
		t.Errorf("expected probes for 4 clients, got %v", authRequests)
	}
}

// TestOAuthRedirectURIBypassAllVariantsRejected is the baseline: the control and
// every variant are rejected, so no finding may be emitted.
func TestOAuthRedirectURIBypassAllVariantsRejected(t *testing.T) {
	fixture := oauthBypassTestAdminClients(t, []oauthBypassClient{
		{ClientID: "strict-client", Protocol: "openid-connect", StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}},
	})
	var mu sync.Mutex
	authCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/realms/master/clients":
			if r.Header.Get("Authorization") != "Bearer "+oauthBypassTestToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fixture)
		case "/realms/master/protocol/openid-connect/auth":
			mu.Lock()
			authCalls++
			mu.Unlock()
			oauthBypassWriteRejected(w)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := oauthBypassTestContext(t, server.URL)
	findings, err := (&oauthRedirectURIBypass{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings when every redirect_uri is rejected, got %+v", findings)
	}
	mu.Lock()
	defer mu.Unlock()
	if authCalls != 7 { // 1 control + 6 variants
		t.Fatalf("expected 7 authorization probes, got %d", authCalls)
	}
}

// TestOAuthRedirectURIBypassPagination verifies that the admin client list is
// paginated past the first 100 entries.
func TestOAuthRedirectURIBypassPagination(t *testing.T) {
	var mu sync.Mutex
	var firstPages []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/realms/master/clients":
			if r.Header.Get("Authorization") != "Bearer "+oauthBypassTestToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			firstPages = append(firstPages, r.URL.Query().Get("first"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Total-Count", "101")
			if r.URL.Query().Get("first") == "0" {
				fillers := make([]oauthBypassClient, 0, oauthBypassMaxPages*oauthBypassPageSize)
				for i := 0; i < 100; i++ {
					fillers = append(fillers, oauthBypassClient{
						ClientID:            fmt.Sprintf("filler-%03d", i),
						Protocol:            "openid-connect",
						StandardFlowEnabled: true,
					})
				}
				_ = json.NewEncoder(w).Encode(fillers)
				return
			}
			_ = json.NewEncoder(w).Encode([]oauthBypassClient{{
				ClientID:            "paged-vuln",
				Protocol:            "openid-connect",
				PublicClient:        true,
				StandardFlowEnabled: true,
				RedirectURIs:        []string{"https://app.example.com/cb"},
			}})
		case "/realms/master/protocol/openid-connect/auth":
			query := r.URL.Query()
			parsed, _ := url.Parse(query.Get("redirect_uri"))
			if query.Get("client_id") == "paged-vuln" && parsed != nil && parsed.Hostname() == "app.example.com.keyclohack.invalid" {
				oauthBypassWriteRedirect(w, query.Get("redirect_uri"))
				return
			}
			oauthBypassWriteRejected(w)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := oauthBypassTestContext(t, server.URL)
	findings, err := (&oauthRedirectURIBypass{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for the paged client, got %+v", findings)
	}
	if want := "core-oauth-redirect-uri-bypass-master-paged-vuln-host-suffix"; findings[0].ID != want {
		t.Fatalf("finding ID = %q, want %q", findings[0].ID, want)
	}
	if findings[0].Severity != model.High || findings[0].Confidence != model.Certain {
		t.Fatalf("unexpected severity/confidence: %+v", findings[0])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(firstPages) != 2 || firstPages[0] != "0" || firstPages[1] != "100" {
		t.Fatalf("expected pages [0 100], got %v", firstPages)
	}
}

// TestOAuthRedirectURIBypassSkipsClientWithAcceptedControl verifies the
// conservative control gate: when the control redirect_uri is not rejected the
// client is skipped entirely.
func TestOAuthRedirectURIBypassSkipsClientWithAcceptedControl(t *testing.T) {
	fixture := oauthBypassTestAdminClients(t, []oauthBypassClient{
		{ClientID: "wildcard-client", Protocol: "openid-connect", StandardFlowEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}},
	})
	var mu sync.Mutex
	authCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/realms/master/clients":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fixture)
		case "/realms/master/protocol/openid-connect/auth":
			mu.Lock()
			authCalls++
			mu.Unlock()
			oauthBypassWriteLoginPage(w) // accepts even the control redirect_uri
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := oauthBypassTestContext(t, server.URL)
	findings, err := (&oauthRedirectURIBypass{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the control is accepted, got %+v", findings)
	}
	mu.Lock()
	defer mu.Unlock()
	if authCalls != 1 {
		t.Fatalf("expected exactly the control probe, got %d requests", authCalls)
	}
}

// TestOAuthRedirectURIBypassRequiresAdminToken verifies the module makes no
// request at all without an admin token.
func TestOAuthRedirectURIBypassRequiresAdminToken(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	tc := oauthBypassTestContext(t, server.URL)
	tc.Target.AdminToken = ""
	findings, err := (&oauthRedirectURIBypass{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings without an admin token, got %+v", findings)
	}
	if requests != 0 {
		t.Fatalf("expected no HTTP requests without an admin token, got %d", requests)
	}
}

// TestOAuthRedirectURIBypassVariants checks candidate generation directly,
// including the wildcard, downgrade and fragment rules.
func TestOAuthRedirectURIBypassVariants(t *testing.T) {
	t.Run("https registered uri", func(t *testing.T) {
		variants := oauthBypassVariants("https://app.example.com/cb")
		wantCandidates := map[string]struct {
			candidate string
			severity  model.Severity
		}{
			"host-suffix":      {"https://app.example.com.keyclohack.invalid/cb", model.High},
			"userinfo":         {"https://app.example.com@keyclohack.invalid/cb", model.High},
			"query-append":     {"https://app.example.com/cb?next=https://keyclohack.invalid", model.Medium},
			"path-traversal":   {"https://app.example.com/cb/callback%2f%2e%2e%2f@keyclohack.invalid", model.High},
			"scheme-downgrade": {"http://app.example.com/cb", model.Medium},
			"fragment":         {"https://app.example.com/cb#@keyclohack.invalid", model.Medium},
		}
		if len(variants) != len(wantCandidates) {
			t.Fatalf("expected %d variants, got %d: %+v", len(wantCandidates), len(variants), variants)
		}
		for _, variant := range variants {
			expected, ok := wantCandidates[variant.key]
			if !ok {
				t.Fatalf("unexpected variant %q", variant.key)
			}
			if variant.candidate != expected.candidate || variant.severity != expected.severity {
				t.Fatalf("variant %q = %q/%s, want %q/%s", variant.key, variant.candidate, variant.severity, expected.candidate, expected.severity)
			}
			if !strings.Contains(variant.candidate, oauthBypassCanaryHost) && !strings.HasPrefix(variant.candidate, "http://") {
				t.Fatalf("variant %q does not use the reserved canary domain: %q", variant.key, variant.candidate)
			}
		}
	})

	t.Run("http registered uri has no downgrade", func(t *testing.T) {
		for _, variant := range oauthBypassVariants("http://app.example.com/cb") {
			if variant.key == "scheme-downgrade" {
				t.Fatal("http registered URI must not produce a downgrade variant")
			}
		}
	})

	t.Run("wildcard host replacement", func(t *testing.T) {
		variants := oauthBypassVariants("https://*/cb")
		if len(variants) != 1 {
			t.Fatalf("expected one wildcard variant, got %+v", variants)
		}
		if variants[0].key != "wildcard" || variants[0].candidate != "https://keyclohack.invalid/cb" || variants[0].severity != model.High {
			t.Fatalf("unexpected wildcard variant: %+v", variants[0])
		}
	})

	t.Run("wildcard subdomain not attacker controlled", func(t *testing.T) {
		if variants := oauthBypassVariants("https://*.example.com/*"); len(variants) != 0 {
			t.Fatalf("expected no attacker-controlled wildcard variant, got %+v", variants)
		}
	})

	t.Run("existing fragment skips fragment variant", func(t *testing.T) {
		for _, variant := range oauthBypassVariants("https://app.example.com/cb#already") {
			if variant.key == "fragment" {
				t.Fatal("registered URI already carries a fragment; fragment variant must be skipped")
			}
		}
	})

	t.Run("custom scheme skipped", func(t *testing.T) {
		if variants := oauthBypassVariants("com.example.app:/callback"); len(variants) != 0 {
			t.Fatalf("expected no variants for a custom scheme, got %+v", variants)
		}
	})

	t.Run("duplicate candidates skipped", func(t *testing.T) {
		seen := make(map[string]bool)
		for _, variant := range oauthBypassVariants("https://app.example.com/cb") {
			if seen[variant.candidate] {
				t.Fatalf("duplicate candidate %q", variant.candidate)
			}
			seen[variant.candidate] = true
		}
	})
}

func oauthBypassTestBool(v bool) *bool { return &v }

func hasTag(tags []string, want string) bool {
	for _, tag := range tags {
		if strings.EqualFold(tag, want) {
			return true
		}
	}
	return false
}

func findingIDs(findings []*model.Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		ids = append(ids, finding.ID)
	}
	return ids
}
