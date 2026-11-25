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

func TestEnumerateClients(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	client := newTestClient(t)
	tgt, err := New(mock.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	infos := EnumerateClients(context.Background(), tgt, "master", &opts)
	if len(infos) == 0 {
		t.Fatal("expected discovered clients")
	}
	byID := map[string]ClientInfo{}
	for _, info := range infos {
		byID[info.ID] = info
	}
	admin, ok := byID["admin-cli"]
	if !ok {
		t.Fatalf("admin-cli not discovered: %v", infos)
	}
	if !admin.DirectGrant {
		t.Fatal("admin-cli should allow the direct grant in the mock")
	}
	account, ok := byID["account"]
	if !ok {
		t.Fatalf("account not discovered: %v", infos)
	}
	if account.DirectGrant {
		t.Fatal("account should not allow the direct grant in the mock")
	}
	for _, info := range infos {
		if info.ID == "unknown-client" || strings.Contains(info.ID, "does-not-exist") {
			t.Fatalf("non-existing client reported: %+v", info)
		}
	}
}

func TestDetectEdgeWAF(t *testing.T) {
	authURL := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-Azure-Application-Gateway/v2")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><body>403 Forbidden</body></html>"))
	}))
	defer server.Close()
	authURL = server.URL + "/realms/master/protocol/openid-connect/auth"

	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.Realm = "master"
	tgt.SetDiscovery("master", &OIDCConfig{
		Issuer:                server.URL + "/realms/master",
		AuthorizationEndpoint: authURL,
	})
	edge, err := tgt.DetectEdgeWAF(context.Background())
	if err != nil {
		t.Fatalf("DetectEdgeWAF: %v", err)
	}
	if !edge.WAF {
		t.Fatalf("expected WAF detection, got %+v", edge)
	}
}
