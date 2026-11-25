package brute

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

func newBrowserFixture(t *testing.T) *module.Context {
	t.Helper()
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/master/protocol/openid-connect/auth", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Set-Cookie", "AUTH_SESSION_ID=test-session; Path=/realms/master/; Secure; HttpOnly")
		_, _ = w.Write([]byte("<html><form id='kc-form-login' action='" + serverURL + "/realms/master/login-actions/authenticate?session_code=s1&amp;execution=e1'><input name='username'/><input name='password'/></form></html>"))
	})
	mux.HandleFunc("/realms/master/login-actions/authenticate", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "AUTH_SESSION_ID=test-session") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("<html>Restart login cookie not found</html>"))
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		user, password := r.PostForm.Get("username"), r.PostForm.Get("password")
		switch {
		case user == "admin" && password == "admin":
			w.Header().Set("Location", serverURL+"/realms/master/account/?code=code-1&session_state=s1")
			w.WriteHeader(http.StatusFound)
		case user == "pending" && password == "admin":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><form id='kc-passwd-update-form' action='/update'><input name='password-new'/></form></html>"))
		case user == "locked":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><p>Account is temporarily disabled, too many failed login attempts</p></html>"))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><form id='kc-form-login' action='/x'><p>Invalid username or password.</p></form></html>"))
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	serverURL = server.URL

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Retries: 0, Log: logger})
	if err != nil {
		t.Fatalf("http client: %v", err)
	}
	tgt, err := target.New(server.URL, hc, logger)
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{
		Issuer:                server.URL + "/realms/master",
		AuthorizationEndpoint: server.URL + "/realms/master/protocol/openid-connect/auth",
		TokenEndpoint:         server.URL + "/realms/master/protocol/openid-connect/token",
	})
	opts := config.Default()
	return &module.Context{Target: tgt, HTTP: hc, Options: &opts, Log: logger}
}

func browserRun(t *testing.T, users, passwords []string) (*Result, error) {
	t.Helper()
	tc := newBrowserFixture(t)
	opts := baseOpts()
	opts.Mode = ModeBrowser
	opts.ClientIDs = []string{"account"}
	opts.Users = users
	opts.Passwords = passwords
	opts.MaxAttempts = 10
	return Run(context.Background(), tc, opts)
}

func TestBrowserFlowSuccess(t *testing.T) {
	res, err := browserRun(t, []string{"nobody", "admin"}, []string{"wrong", "admin"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.Username != "admin" || res.Password != "admin" || res.ClientID != "account" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Finding == nil || !strings.Contains(res.Finding.Name, "browser login") {
		t.Fatalf("finding = %+v", res.Finding)
	}
	if res.Finding != nil && strings.Contains(res.Finding.Evidence, "code-1") {
		t.Fatal("authorization code must not be used as evidence")
	}
}

func TestBrowserFlowPendingAction(t *testing.T) {
	res, err := browserRun(t, []string{"pending"}, []string{"admin"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.PendingAction == "" {
		t.Fatalf("expected pending-action success: %+v", res)
	}
	if res.Finding == nil || res.Finding.ID != moduleID+"-pending-action" {
		t.Fatalf("pending finding = %+v", res.Finding)
	}
}

func TestBrowserFlowLockout(t *testing.T) {
	res, err := browserRun(t, []string{"locked"}, []string{"admin"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success || !res.Locked {
		t.Fatalf("expected lockout without success: %+v", res)
	}
}
