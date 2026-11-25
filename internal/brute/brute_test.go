package brute

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

// fixture is a local Keycloak-like token endpoint emulator. No real network is
// used by any test.
type fixture struct {
	t      *testing.T
	mu     sync.Mutex
	forms  []url.Values
	paths  []string
	server *httptest.Server
}

func newFixture(t *testing.T, handler func(http.ResponseWriter, url.Values)) *fixture {
	t.Helper()
	f := &fixture{t: t}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		f.mu.Lock()
		f.forms = append(f.forms, r.PostForm)
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		handler(w, r.PostForm)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fixture) context() *module.Context {
	f.t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httpclient.New(httpclient.Options{
		Timeout:         3 * time.Second,
		Retries:         0,
		FollowRedirects: false,
		MaxRedirects:    5,
		UserAgent:       "keyclohack-test",
		Log:             logger,
	})
	if err != nil {
		f.t.Fatalf("http client: %v", err)
	}
	tgt, err := target.New(f.server.URL, hc, logger)
	if err != nil {
		f.t.Fatalf("target: %v", err)
	}
	return &module.Context{Target: tgt, HTTP: hc, Options: &config.Options{}, Log: logger}
}

func (f *fixture) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forms)
}

func (f *fixture) request(i int) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forms[i]
}

func (f *fixture) requests() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]url.Values, len(f.forms))
	copy(out, f.forms)
	return out
}

func (f *fixture) requestPath(i int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paths[i]
}

func writeToken(w http.ResponseWriter, accessToken, refreshToken string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    300,
	})
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":             code,
		"error_description": description,
	})
}

func formSequence(forms []url.Values) string {
	parts := make([]string, 0, len(forms))
	for _, form := range forms {
		parts = append(parts, form.Get("username")+":"+form.Get("password"))
	}
	return strings.Join(parts, ",")
}

func notesContain(notes []string, sub string) bool {
	for _, note := range notes {
		if strings.Contains(note, sub) {
			return true
		}
	}
	return false
}

func baseOpts() config.BruteOptions {
	return config.BruteOptions{
		Mode:          ModeCombo,
		ClientIDs:     []string{"admin-cli"},
		Realm:         "master",
		MaxAttempts:   10,
		RatePerSecond: 1000,
		StopOnLockout: true,
	}
}

func TestRunComboSuccess(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if got := form.Get("grant_type"); got != "password" {
			t.Errorf("grant_type = %q, want password", got)
		}
		if got := form.Get("scope"); got != "openid" {
			t.Errorf("scope = %q, want openid", got)
		}
		if form.Get("client_id") == "admin-cli" && form.Get("username") == "admin" && form.Get("password") == "admin" {
			writeToken(w, "access-token-1", "refresh-token-1")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})

	opts := baseOpts()
	opts.Users = []string{"admin", "nobody"}
	opts.Passwords = []string{"wrong", "admin"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected success, got %+v", res)
	}
	if res.Username != "admin" || res.Password != "admin" || res.ClientID != "admin-cli" || res.Realm != "master" {
		t.Errorf("unexpected credential result: %+v", res)
	}
	if res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", res.Attempts)
	}
	if res.AccessToken != "access-token-1" || res.RefreshToken != "refresh-token-1" {
		t.Errorf("tokens not captured: access=%q refresh=%q", res.AccessToken, res.RefreshToken)
	}
	if res.Locked || res.RateLimited {
		t.Errorf("unexpected flags: locked=%v rateLimited=%v", res.Locked, res.RateLimited)
	}
	if got := fx.requestCount(); got != 2 {
		t.Errorf("server saw %d requests, want 2", got)
	}
	if got := fx.requestPath(0); got != "/realms/master/protocol/openid-connect/token" {
		t.Errorf("token path = %q", got)
	}

	f := res.Finding
	if f == nil {
		t.Fatal("expected finding")
	}
	if f.ID != moduleID || f.Module != moduleID {
		t.Errorf("finding id/module = %q/%q, want %q", f.ID, f.Module, moduleID)
	}
	if f.Name != "Valid credentials found" {
		t.Errorf("finding name = %q", f.Name)
	}
	if f.Severity != model.Critical {
		t.Errorf("severity = %v, want critical", f.Severity)
	}
	if f.Category != "auth" {
		t.Errorf("category = %q, want auth", f.Category)
	}
	if f.Confidence != model.Certain {
		t.Errorf("confidence = %q, want certain", f.Confidence)
	}
	if !strings.Contains(f.Description, "admin") {
		t.Errorf("finding description does not contain the credential: %q", f.Description)
	}
	if f.Request == nil || f.Response == nil {
		t.Error("expected request and response evidence")
	}
	if f.Response != nil && f.Response.Status != http.StatusOK {
		t.Errorf("evidence status = %d", f.Response.Status)
	}
	if f.Extracted["password"] != "admin" || f.Extracted["username"] != "admin" {
		t.Errorf("extracted fields = %v", f.Extracted)
	}
	if f.Remediation == "" || f.Impact == "" {
		t.Error("expected remediation and impact")
	}
}

func TestComboAttemptOrder(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Users = []string{"u1", "u2"}
	opts.Passwords = []string{"p1", "p2"}
	opts.MaxAttempts = 4

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatal("unexpected success")
	}
	if res.Finding != nil {
		t.Fatal("unexpected finding")
	}
	if res.Attempts != 4 {
		t.Errorf("attempts = %d, want 4", res.Attempts)
	}
	if got, want := formSequence(fx.requests()), "u1:p1,u1:p2,u2:p1,u2:p2"; got != want {
		t.Errorf("combo order = %q, want %q", got, want)
	}
}

func TestSprayAttemptOrder(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Mode = ModeSpray
	opts.Users = []string{"u1", "u2"}
	opts.Passwords = []string{"p1", "p2"}
	opts.MaxAttempts = 4

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success || res.Finding != nil {
		t.Fatalf("unexpected success/finding: %+v", res)
	}
	if res.Attempts != 4 {
		t.Errorf("attempts = %d, want 4", res.Attempts)
	}
	if got, want := formSequence(fx.requests()), "u1:p1,u2:p1,u1:p2,u2:p2"; got != want {
		t.Errorf("spray order = %q, want %q", got, want)
	}
}

func TestInvalidClientIsSkipped(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if form.Get("client_id") == "bad-client" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client", "Invalid client or Invalid client credentials")
			return
		}
		if form.Get("username") == "admin" && form.Get("password") == "admin" {
			writeToken(w, "tok", "refresh")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})

	opts := baseOpts()
	opts.ClientIDs = []string{"bad-client", "admin-cli"}
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.ClientID != "admin-cli" {
		t.Fatalf("expected success via admin-cli, got %+v", res)
	}
	if res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2 (one per client)", res.Attempts)
	}
	if !notesContain(res.Notes, "invalid_client") {
		t.Errorf("expected invalid_client note, notes=%v", res.Notes)
	}
}

func TestUnsupportedGrantTypeSkipsClient(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant type: password")
	})
	opts := baseOpts()
	opts.ClientIDs = []string{"account", "security-admin-console"}
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success || res.Finding != nil {
		t.Fatalf("unexpected success: %+v", res)
	}
	if res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2 (one per skipped client)", res.Attempts)
	}
	if !notesContain(res.Notes, "unsupported_grant_type") {
		t.Errorf("expected unsupported_grant_type note, notes=%v", res.Notes)
	}
	if !notesContain(res.Notes, "direct grant") {
		t.Errorf("expected direct grant note, notes=%v", res.Notes)
	}
}

func TestUnauthorizedClientDirectGrantDisabled(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "Client not allowed for direct access grants")
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success || res.Attempts != 1 {
		t.Fatalf("expected one attempt then client skip, got %+v", res)
	}
	if !notesContain(res.Notes, "does not allow the direct grant") {
		t.Errorf("expected direct-grant note, notes=%v", res.Notes)
	}
}

func TestLockoutStopsByDefault(t *testing.T) {
	var count int32
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if atomic.AddInt32(&count, 1) == 1 {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Account temporarily disabled due to too many failed login attempts")
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"one", "two", "three"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatal("unexpected success")
	}
	if !res.Locked {
		t.Error("expected Locked=true")
	}
	if res.Attempts != 2 || fx.requestCount() != 2 {
		t.Errorf("attempts=%d requests=%d, want 2/2 (stop on lockout)", res.Attempts, fx.requestCount())
	}
	if !notesContain(res.Notes, "lockout") && !notesContain(res.Notes, "disabled") {
		t.Errorf("expected lockout note, notes=%v", res.Notes)
	}
}

func TestLockoutContinueWhenConfigured(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Account disabled")
	})
	opts := baseOpts()
	opts.StopOnLockout = false
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"a", "b", "c"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success || !res.Locked {
		t.Fatalf("expected locked without success, got %+v", res)
	}
	if res.Attempts != 3 || fx.requestCount() != 3 {
		t.Errorf("attempts=%d requests=%d, want 3/3", res.Attempts, fx.requestCount())
	}
}

func TestPersistentRateLimitStops(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"a", "b", "c"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatal("unexpected success")
	}
	if !res.RateLimited {
		t.Error("expected RateLimited=true after persistent 429")
	}
	if res.Attempts != 3 {
		t.Errorf("attempts = %d, want 3 (initial + 2 rate-limit retries)", res.Attempts)
	}
	if fx.requestCount() != 3 {
		t.Errorf("server requests = %d, want 3", fx.requestCount())
	}
	if !notesContain(res.Notes, "429") {
		t.Errorf("expected 429 note, notes=%v", res.Notes)
	}
}

func TestRetryAfterIsHonored(t *testing.T) {
	var count int32
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if atomic.AddInt32(&count, 1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		writeToken(w, "tok", "refresh")
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	start := time.Now()
	res, err := Run(context.Background(), fx.context(), opts)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected success after Retry-After, got %+v", res)
	}
	if res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", res.Attempts)
	}
	if res.RateLimited {
		t.Error("one 429 followed by success must not set RateLimited")
	}
	if elapsed < 900*time.Millisecond {
		t.Errorf("Retry-After not honored: elapsed %s, want >= 900ms", elapsed)
	}
}

func TestServerErrorsAreRetried(t *testing.T) {
	var count int32
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if atomic.AddInt32(&count, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeToken(w, "tok", "refresh")
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected success after 5xx retries, got %+v", res)
	}
	if res.Attempts != 3 {
		t.Errorf("attempts = %d, want 3", res.Attempts)
	}
}

func TestNetworkErrorsAbort(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := server.URL
	server.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httpclient.New(httpclient.Options{Timeout: time.Second, Retries: 0, UserAgent: "test", Log: logger})
	if err != nil {
		t.Fatalf("http client: %v", err)
	}
	tgt, err := target.New(closedURL, hc, logger)
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	tc := &module.Context{Target: tgt, HTTP: hc, Options: &config.Options{}, Log: logger}

	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), tc, opts)
	if err == nil {
		t.Fatal("expected error when endpoint is unreachable")
	}
	if !errors.Is(err, errConsecutiveFailures) {
		t.Errorf("error = %v, want errConsecutiveFailures", err)
	}
	if res.Success || res.Finding != nil {
		t.Errorf("unexpected success: %+v", res)
	}
	if res.Attempts != 3 {
		t.Errorf("attempts = %d, want 3", res.Attempts)
	}
	if !notesContain(res.Notes, "request error") {
		t.Errorf("expected request error note, notes=%v", res.Notes)
	}
}

func TestMaxAttemptsIsHardCap(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Users = []string{"u1", "u2", "u3", "u4", "u5"}
	opts.Passwords = []string{"p1", "p2", "p3", "p4", "p5"}
	opts.MaxAttempts = 3

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success || res.Finding != nil {
		t.Fatalf("unexpected success: %+v", res)
	}
	if res.Attempts != 3 || fx.requestCount() != 3 {
		t.Errorf("attempts=%d requests=%d, want 3/3", res.Attempts, fx.requestCount())
	}
	if !notesContain(res.Notes, "max_attempts") {
		t.Errorf("expected budget note, notes=%v", res.Notes)
	}
}

func TestUserEnumConclusive(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if form.Get("password") != enumCanaryPassword {
			t.Errorf("enumeration probe used password %q, want the canary", form.Get("password"))
		}
		if form.Get("username") == "disabled-user" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Account disabled")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Mode = ModeUserEnum
	opts.Users = []string{"alice", "bob", "disabled-user"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatal("user-enum mode must not report success")
	}
	if res.Attempts != 3 {
		t.Errorf("attempts = %d, want 3", res.Attempts)
	}
	f := res.Finding
	if f == nil {
		t.Fatalf("expected an enumeration finding, notes=%v", res.Notes)
	}
	if f.ID != "brute-user-enumeration" || f.Module != moduleID {
		t.Errorf("finding id/module = %q/%q", f.ID, f.Module)
	}
	if f.Severity != model.Low {
		t.Errorf("severity = %v, want low", f.Severity)
	}
	if f.Confidence != model.Tentative {
		t.Errorf("confidence = %q, want tentative", f.Confidence)
	}
	candidates := f.Extracted["candidate_usernames"]
	if !strings.Contains(candidates, "disabled-user") {
		t.Errorf("candidate list = %q, want disabled-user", candidates)
	}
	if strings.Contains(candidates, "alice") || strings.Contains(candidates, "bob") {
		t.Errorf("candidate list = %q, must not include majority users", candidates)
	}
	if f.Request == nil || f.Response == nil {
		t.Error("expected evidence on enumeration finding")
	}
}

func TestUserEnumUniformIsInconclusive(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Mode = ModeUserEnum
	opts.Users = []string{"alice", "bob", "carol"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Finding != nil {
		t.Fatalf("uniform responses must not produce a finding: %+v", res.Finding)
	}
	if res.Success || res.Attempts != 3 {
		t.Errorf("unexpected result: success=%v attempts=%d", res.Success, res.Attempts)
	}
	if !notesContain(res.Notes, "uniform") {
		t.Errorf("expected uniform/inconclusive note, notes=%v", res.Notes)
	}
}

func TestUserEnumInvalidClient(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "Invalid client or Invalid client credentials")
	})
	opts := baseOpts()
	opts.Mode = ModeUserEnum
	opts.Users = []string{"alice", "bob", "carol"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Finding != nil || res.Success {
		t.Fatalf("unexpected finding/success: %+v", res)
	}
	if res.Attempts != 1 {
		t.Errorf("attempts = %d, want 1 (client skipped)", res.Attempts)
	}
	if !notesContain(res.Notes, "invalid_client") {
		t.Errorf("expected invalid_client note, notes=%v", res.Notes)
	}
}

func TestRealmOverride(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeToken(w, "tok", "refresh")
	})
	opts := baseOpts()
	opts.Realm = "custom-realm"
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.Realm != "custom-realm" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if got := fx.requestPath(0); got != "/realms/custom-realm/protocol/openid-connect/token" {
		t.Errorf("path = %q", got)
	}
}

func TestTargetRealmFallback(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeToken(w, "tok", "refresh")
	})
	tc := fx.context()
	tc.Target.Realm = "detected-realm"
	opts := baseOpts()
	opts.Realm = ""
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}

	res, err := Run(context.Background(), tc, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.Realm != "detected-realm" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if got := fx.requestPath(0); got != "/realms/detected-realm/protocol/openid-connect/token" {
		t.Errorf("path = %q", got)
	}
}

func TestWordlistOverride(t *testing.T) {
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.txt")
	passwordsPath := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(usersPath, []byte("custom-admin\n# a comment\n\nAdmin\n"), 0o600); err != nil {
		t.Fatalf("write users: %v", err)
	}
	if err := os.WriteFile(passwordsPath, []byte("s3cret\ns3cret2\n"), 0o600); err != nil {
		t.Fatalf("write passwords: %v", err)
	}

	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		if form.Get("username") == "custom-admin" && form.Get("password") == "s3cret" {
			writeToken(w, "tok", "refresh")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Users = nil
	opts.Passwords = nil
	opts.UserWordlist = usersPath
	opts.PasswordWordlist = passwordsPath

	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.Username != "custom-admin" || res.Password != "s3cret" {
		t.Fatalf("wordlist override not used: %+v", res)
	}
	if res.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", res.Attempts)
	}
}

func TestWordlistMissingFile(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {})
	opts := baseOpts()
	opts.UserWordlist = filepath.Join(t.TempDir(), "does-not-exist.txt")
	opts.Users = nil

	res, err := Run(context.Background(), fx.context(), opts)
	if err == nil {
		t.Fatal("expected error for missing wordlist")
	}
	if res.Attempts != 0 || fx.requestCount() != 0 {
		t.Errorf("no request should be sent, attempts=%d requests=%d", res.Attempts, fx.requestCount())
	}
}

func TestEmbeddedWordlists(t *testing.T) {
	users, passwords, err := loadWordlists(config.BruteOptions{})
	if err != nil {
		t.Fatalf("loadWordlists: %v", err)
	}
	if len(users) < 20 || len(users) > 40 {
		t.Errorf("embedded users = %d entries, want a small list of ~25", len(users))
	}
	if len(passwords) < 25 || len(passwords) > 45 {
		t.Errorf("embedded passwords = %d entries, want a small list of ~30", len(passwords))
	}
	has := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	if !has(users, "admin") || !has(users, "svc-keycloak") {
		t.Errorf("users missing expected entries: %v", users)
	}
	if !has(passwords, "admin") || !has(passwords, "Password1") {
		t.Errorf("passwords missing expected entries: %v", passwords)
	}
	seen := map[string]struct{}{}
	for _, user := range users {
		key := strings.ToLower(user)
		if _, dup := seen[key]; dup {
			t.Errorf("duplicate user %q", user)
		}
		seen[key] = struct{}{}
	}
}

func TestRepoWordlistsInSync(t *testing.T) {
	for _, name := range []string{"users.txt", "passwords.txt"} {
		repoPath := filepath.Join("..", "..", "wordlists", name)
		repoData, err := os.ReadFile(repoPath)
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("repository wordlist %s not present", repoPath)
		}
		if err != nil {
			t.Fatalf("read %s: %v", repoPath, err)
		}
		embedded, err := wordlistFS.ReadFile("wordlists/" + name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		if string(repoData) != string(embedded) {
			t.Errorf("%s differs from the embedded copy; keep wordlists/ and internal/brute/wordlists/ in sync", repoPath)
		}
	}
}

func TestResolveClients(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	tgt, err := target.New("https://keycloak.example.com", nil, logger)
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	tgt.AddClient("my-webapp")
	tgt.AddClient("admin-cli")
	got := resolveClients(config.BruteOptions{}, tgt)
	if len(got) != 1 || got[0] != "admin-cli" {
		t.Errorf("filtered clients = %v, want [admin-cli]", got)
	}

	tgt2, err := target.New("https://keycloak.example.com", nil, logger)
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	tgt2.AddClient("my-webapp")
	got = resolveClients(config.BruteOptions{}, tgt2)
	if len(got) != len(defaultAllowedClients) {
		t.Errorf("fallback clients = %v, want defaults", got)
	}

	explicit := resolveClients(config.BruteOptions{ClientIDs: []string{"account", "account", " custom "}}, tgt)
	if len(explicit) != 2 || explicit[0] != "account" || explicit[1] != "custom" {
		t.Errorf("explicit clients = %v, want [account custom]", explicit)
	}
}

func TestEnumSignatureMasksUsername(t *testing.T) {
	outA := &probeOutcome{Status: http.StatusBadRequest, Token: tokenResponse{Error: "invalid_grant", ErrorDescription: "User Alice not found"}}
	outB := &probeOutcome{Status: http.StatusBadRequest, Token: tokenResponse{Error: "invalid_grant", ErrorDescription: "User Bob not found"}}
	if enumSignature(outA, "Alice") != enumSignature(outB, "Bob") {
		t.Errorf("username echo should be masked: %q vs %q", enumSignature(outA, "Alice"), enumSignature(outB, "Bob"))
	}
	outC := &probeOutcome{Status: http.StatusBadRequest, Token: tokenResponse{Error: "invalid_grant", ErrorDescription: "Invalid user credentials"}}
	if enumSignature(outA, "Alice") == enumSignature(outC, "Carol") {
		t.Error("different descriptions should produce different signatures")
	}
}

func TestInvalidMode(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {})
	opts := baseOpts()
	opts.Mode = "bogus"

	res, err := Run(context.Background(), fx.context(), opts)
	if err == nil {
		t.Fatal("expected error for unknown mode")
	}
	if res.Attempts != 0 || fx.requestCount() != 0 {
		t.Errorf("no probe expected, attempts=%d requests=%d", res.Attempts, fx.requestCount())
	}
}

func TestContextCanceled(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res, err := Run(ctx, fx.context(), baseOpts())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if res.Attempts != 0 || fx.requestCount() != 0 {
		t.Errorf("no probe expected, attempts=%d requests=%d", res.Attempts, fx.requestCount())
	}
}

func TestContextCanceledMidRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		cancel() // cancel while the first probe is in flight
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Users = []string{"u1", "u2"}
	opts.Passwords = []string{"p1", "p2"}

	res, err := Run(ctx, fx.context(), opts)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if res.Success {
		t.Fatal("unexpected success")
	}
	if got := fx.requestCount(); got != 1 {
		t.Errorf("server requests = %d, want 1 (no probe after cancellation)", got)
	}
	if res.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", res.Attempts)
	}
}

func TestDelayIsRespected(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"a", "b", "c"}
	opts.RatePerSecond = 0
	opts.DelayMS = 60

	start := time.Now()
	res, err := Run(context.Background(), fx.context(), opts)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Attempts != 3 {
		t.Fatalf("attempts = %d, want 3", res.Attempts)
	}
	if elapsed < 100*time.Millisecond {
		t.Errorf("delay_ms not respected: elapsed %s, want >= 100ms for 3 probes at 60ms", elapsed)
	}
}
