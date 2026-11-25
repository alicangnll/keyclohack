package brute

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

func TestDiscoverRealmUsernames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/realms/master/users" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer admin-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"username":"alice","enabled":true},
			{"username":"bob","enabled":true},
			{"username":"disabled","enabled":false},
			{"username":"service-account-app","enabled":true,"serviceAccountClientId":"app"}
		]`))
	}))
	defer server.Close()
	logger := slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelError}))
	hc, err := httpclient.New(httpclient.Options{Timeout: 3 * time.Second, Retries: 0, Log: logger})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hc.CloseIdleConnections)
	tgt, err := target.New(server.URL, hc, logger)
	if err != nil {
		t.Fatal(err)
	}
	tgt.AdminToken = "admin-token"
	tc := &module.Context{Target: tgt, HTTP: hc, Options: &config.Options{}, Log: logger}
	users := discoverRealmUsernames(context.Background(), tc, "master")
	if len(users) != 2 || users[0] != "alice" || users[1] != "bob" {
		t.Fatalf("discovered users = %v, want [alice bob]", users)
	}
	if merged := mergeUsers([]string{"admin", "Alice"}, users); len(merged) != 3 {
		t.Fatalf("mergeUsers = %v, want 3 unique entries", merged)
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}
