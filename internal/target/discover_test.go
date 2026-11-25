package target

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/testutil"
)

func newTestClient(t *testing.T) *httpclient.Client {
	t.Helper()
	c, err := httpclient.New(httpclient.Options{Timeout: 5e9, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestDiscoverMock(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	client := newTestClient(t)
	tgt, err := New(mock.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if tgt.BaseURL != mock.URL {
		t.Fatalf("base URL = %q, want %q", tgt.BaseURL, mock.URL)
	}
	if tgt.Realm != "master" {
		t.Fatalf("primary realm = %q", tgt.Realm)
	}
	joinedRealms := strings.Join(tgt.Realms, ",")
	if !strings.Contains(joinedRealms, "master") || !strings.Contains(joinedRealms, "demo") {
		t.Fatalf("realms = %v", tgt.Realms)
	}
	joinedClients := strings.Join(tgt.Clients, ",")
	if !strings.Contains(joinedClients, "admin-cli") || !strings.Contains(joinedClients, "account") {
		t.Fatalf("clients = %v", tgt.Clients)
	}
	if tgt.VersionString() != "" {
		t.Fatalf("expected unknown version without credentials, got %q", tgt.VersionString())
	}
	if !strings.Contains(tgt.VersionHint, ">=19") {
		t.Fatalf("expected admin console hint, got %q", tgt.VersionHint)
	}
}

func TestDiscoverWithAdminCredentials(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	client := newTestClient(t)
	tgt, err := New(mock.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.AdminUser = "admin"
	opts.AdminPassword = "admin"
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if tgt.VersionString() != mock.Version {
		t.Fatalf("version = %q, want %q", tgt.VersionString(), mock.Version)
	}
	if !tgt.Authenticated {
		t.Fatal("expected authenticated target")
	}
}

func TestDiscoverNotKeycloak(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	url := mock.URL
	mock.Close()
	client := newTestClient(t)
	tgt, err := New(url, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err == nil {
		t.Fatal("expected discovery error for unreachable target")
	}
}
