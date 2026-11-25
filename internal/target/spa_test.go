package target

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
)

func TestDiscoverSPAAdapterConfig(t *testing.T) {
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/assets/main.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("window.KC={url:\"" + serverURL + "/keycloak/auth\",realm:\"dataplatrealm\",clientId:\"dataplatclient\"};"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><html><script type=\"module\" src=\"/assets/main.js\"></script></html>"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") &&
			strings.Contains(r.URL.Path, "/keycloak/auth/realms/dataplatrealm/") {
			issuer := serverURL + "/keycloak/auth/realms/dataplatrealm"
			doc := map[string]any{
				"issuer":                   issuer,
				"authorization_endpoint":   issuer + "/protocol/openid-connect/auth",
				"token_endpoint":           issuer + "/protocol/openid-connect/token",
				"end_session_endpoint":     issuer + "/protocol/openid-connect/logout",
				"scopes_supported":         []string{"openid"},
				"response_types_supported": []string{"code"},
				"grant_types_supported":    []string{"authorization_code"},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
			return
		}
		http.NotFound(w, r)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	serverURL = server.URL

	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover via SPA adapter config: %v", err)
	}
	if want := server.URL + "/keycloak/auth"; tgt.BaseURL != want {
		t.Fatalf("base URL = %q, want %q", tgt.BaseURL, want)
	}
	if tgt.Realm != "dataplatrealm" {
		t.Fatalf("realm = %q, want dataplatrealm", tgt.Realm)
	}
	if got := tgt.Metadata("spa_realm"); got != "dataplatrealm" {
		t.Fatalf("spa_realm = %q", got)
	}
	if got := tgt.Metadata("spa_client"); got != "dataplatclient" {
		t.Fatalf("spa_client = %q", got)
	}
	if got := tgt.Metadata("spa_endpoint"); !strings.Contains(got, "/keycloak/auth") {
		t.Fatalf("spa_endpoint = %q", got)
	}
	if clients := tgt.Metadata("suggested_clients"); !strings.Contains(clients, "dataplatclient") {
		t.Fatalf("suggested clients = %q", clients)
	}
}
