package checks

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

func TestAdminConfigAudit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/admin/realms/master":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"realm\":\"master\",\"bruteForceProtected\":false,\"sslRequired\":\"none\",\"passwordPolicy\":\"\"}"))
		case r.URL.Path == "/admin/realms/master/clients":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(
				"[{\"clientId\":\"app-ui\",\"publicClient\":true,\"standardFlowEnabled\":true,\"implicitFlowEnabled\":true,\"redirectUris\":[\"https://*\"],\"webOrigins\":[\"*\"],\"attributes\":{}}," +
					"{\"clientId\":\"path-wild\",\"standardFlowEnabled\":true,\"redirectUris\":[\"https://app.example.com/*\"],\"attributes\":{}}," +
					"{\"clientId\":\"http-redir\",\"standardFlowEnabled\":true,\"redirectUris\":[\"http://app.example.com/cb\"],\"attributes\":{}}," +
					"{\"clientId\":\"loopback\",\"standardFlowEnabled\":true,\"redirectUris\":[\"http://localhost:3000/cb\"],\"attributes\":{}}]"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := httpclient.New(httpclient.Options{Timeout: 5e9, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{Issuer: server.URL + "/realms/master", AuthorizationEndpoint: server.URL + "/realms/master/protocol/openid-connect/auth", TokenEndpoint: server.URL + "/realms/master/protocol/openid-connect/token"})
	tgt.AdminToken = "test-token"
	opts := config.Default()
	tc := &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
	m := &adminConfigAudit{}
	findings, err := m.Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) < 8 {
		t.Fatalf("expected at least 8 findings, got %d: %+v", len(findings), findings)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Name] = true
	}
	for _, want := range []string{
		"Brute-force protection is disabled",
		"Realm does not require HTTPS",
		"Redirect URI allows an arbitrary host on client app-ui",
		"Implicit flow is enabled on client app-ui",
		"Path wildcard redirect URI on client path-wild",
		"Plaintext HTTP redirect URI on client http-redir",
		"Loopback redirect URI on client loopback",
	} {
		if !names[want] {
			t.Fatalf("missing finding %q in %v", want, names)
		}
	}
	if strings.Contains(findings[0].Evidence, "Bearer") {
		t.Fatal("token must not leak into evidence")
	}
}

func TestAdminConfigAuditInconclusive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	client, err := httpclient.New(httpclient.Options{Timeout: 5e9, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{Issuer: server.URL + "/realms/master"})
	tgt.AdminToken = "limited-token"
	opts := config.Default()
	tc := &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
	findings, err := (&adminConfigAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Info {
		t.Fatalf("expected one inconclusive info finding, got %+v", findings)
	}
}
