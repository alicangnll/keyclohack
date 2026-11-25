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

// prefixedKeycloakMock simulates Keycloak mounted at /keycloak/auth behind an
// application front-end, with different redirect behaviours.
func prefixedKeycloakMock(t *testing.T, redirectMode string) (*httptest.Server, string) {
	t.Helper()
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			authURL := serverURL + "/keycloak/auth/realms/maistro/protocol/openid-connect/auth?client_id=maistro_ui&response_type=code&scope=openid"
			switch redirectMode {
			case "302":
				http.Redirect(w, r, authURL, http.StatusFound)
			case "html":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><body><script>window.location='" + authURL + "';</script></body></html>"))
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><body>spa shell without hints</body></html>"))
			}
		case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
			if !strings.HasPrefix(r.URL.Path, "/keycloak/auth/realms/") {
				http.NotFound(w, r)
				return
			}
			rest := strings.TrimPrefix(r.URL.Path, "/keycloak/auth/realms/")
			realm := strings.SplitN(rest, "/", 2)[0]
			if realm != "master" && realm != "maistro" {
				http.NotFound(w, r)
				return
			}
			issuer := serverURL + "/keycloak/auth/realms/" + realm
			doc := map[string]any{
				"issuer":                   issuer,
				"authorization_endpoint":   issuer + "/protocol/openid-connect/auth",
				"token_endpoint":           issuer + "/protocol/openid-connect/token",
				"end_session_endpoint":     issuer + "/protocol/openid-connect/logout",
				"scopes_supported":         []string{"openid", "profile"},
				"response_types_supported": []string{"code"},
				"grant_types_supported":    []string{"authorization_code"},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
		case strings.Contains(r.URL.Path, "/protocol/openid-connect/auth"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body><form>/keycloak/auth/realms/maistro/login-actions/authenticate</form></body></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	serverURL = server.URL
	t.Cleanup(server.Close)
	return server, serverURL
}

func discoverPrefixed(t *testing.T, mode string) *Target {
	t.Helper()
	server, _ := prefixedKeycloakMock(t, mode)
	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover (%s): %v", mode, err)
	}
	return tgt
}

func TestDiscoverPrefixedKeycloakBehindRedirect(t *testing.T) {
	server, serverURL := prefixedKeycloakMock(t, "302")
	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover through prefixed redirect: %v", err)
	}
	if want := serverURL + "/keycloak/auth"; tgt.BaseURL != want {
		t.Fatalf("base URL = %q, want %q", tgt.BaseURL, want)
	}
	if tgt.Realm != "maistro" {
		t.Fatalf("realm = %q, want maistro", tgt.Realm)
	}
	if clients := tgt.Metadata("suggested_clients"); !strings.Contains(clients, "maistro_ui") {
		t.Fatalf("suggested clients = %q, want maistro_ui", clients)
	}
}

func TestDiscoverPrefixedKeycloakBehindJSHint(t *testing.T) {
	server, serverURL := prefixedKeycloakMock(t, "html")
	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover via script hint: %v", err)
	}
	if want := serverURL + "/keycloak/auth"; tgt.BaseURL != want {
		t.Fatalf("base URL = %q, want %q", tgt.BaseURL, want)
	}
	if tgt.Realm != "maistro" {
		t.Fatalf("realm = %q, want maistro", tgt.Realm)
	}
}

func TestDiscoverSPAWithCommonPrefix(t *testing.T) {
	tgt := discoverPrefixed(t, "spa")
	if !strings.HasSuffix(tgt.BaseURL, "/keycloak/auth") {
		t.Fatalf("base URL = %q, want /keycloak/auth suffix", tgt.BaseURL)
	}
	if tgt.Discovery("master") == nil {
		t.Fatal("expected master discovery via common path prefix")
	}
}

func TestHostRealmCandidates(t *testing.T) {
	client := newTestClient(t)
	tgt, err := New("https://maistro-platform.softtech.com.tr", client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(hostRealmCandidates(tgt), ",")
	for _, want := range []string{"maistro", "maistro-platform"} {
		if !strings.Contains(got, want) {
			t.Fatalf("host realm candidates %q missing %q", got, want)
		}
	}
}
