package target

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/testutil"
)

func TestDiscoverWithDiscoveryURL(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	client := newTestClient(t)
	// The base URL is deliberately unusable: --discovery-url must bootstrap discovery.
	tgt, err := New("https://127.0.0.1:1", client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	opts.DiscoveryURL = mock.URL + "/realms/master/.well-known/openid-configuration"
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover with discovery URL: %v", err)
	}
	if tgt.BaseURL != mock.URL {
		t.Fatalf("base URL = %q, want %q", tgt.BaseURL, mock.URL)
	}
	if tgt.Realm != "master" {
		t.Fatalf("realm = %q", tgt.Realm)
	}
	if tgt.Discovery("master") == nil {
		t.Fatal("expected master discovery document")
	}
}

func TestDiscoverLandingRedirectFallback(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	landing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, mock.URL+"/realms/master/protocol/openid-connect/auth?client_id=account", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer landing.Close()

	client := newTestClient(t)
	tgt, err := New(landing.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover via landing redirect: %v", err)
	}
	if tgt.BaseURL != mock.URL {
		t.Fatalf("base URL = %q, want Keycloak host %q", tgt.BaseURL, mock.URL)
	}
	if tgt.Realm != "master" {
		t.Fatalf("realm = %q", tgt.Realm)
	}
}

func TestDiscoverErrorHint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()
	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	err = Discover(context.Background(), tgt, &opts)
	if err == nil {
		t.Fatal("expected discovery error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "keycloak discovery failed") {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(msg, "--discovery-url") {
		t.Fatalf("error should hint at --discovery-url: %v", err)
	}
	if !strings.Contains(msg, "HTTP 404") {
		t.Fatalf("error should list attempted discovery URLs: %v", err)
	}
}
