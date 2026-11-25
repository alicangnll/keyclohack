package checks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
	"github.com/hakanyavuz/keyclohack/internal/version"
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

func TestAdminJWTKeyAndIdPChecks(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
	adminURL := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/admin/realms/master":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"realm":"master","bruteForceProtected":true,"sslRequired":"external","passwordPolicy":"length(12)","defaultSignatureAlgorithm":"HS256","accessTokenLifespan":7200,"ssoSessionMaxLifespan":50000,"revokeRefreshToken":false,"refreshTokenMaxReuse":2,"offlineSessionMaxLifespanEnabled":true,"offlineSessionMaxLifespan":4000000}`))
		case r.URL.Path == "/admin/realms/master/clients":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == "/admin/realms/master/keys":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[{"providerId":"rsa-generated","algorithm":"RS256","size":1024,"active":true,"kid":"weak"}]}`))
		case r.URL.Path == "/admin/realms/master/identity-provider/instances":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"alias":"idp1","providerId":"oidc","config":{"useJwksUrl":"false","publicKeySignatureVerifier":"MIIB","jwtAuthorizationGrantAssertionSignatureAlg":""}}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	adminURL = server.URL
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(adminURL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{Issuer: adminURL + "/realms/master"})
	tgt.AdminToken = "admin-token"
	tgt.SetVersion(version.MustParse("26.6.3"), "test")
	opts := config.Default()
	tc := &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
	findings, err := (&adminConfigAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Name] = true
	}
	for _, want := range []string{
		"Realm default JWT signing algorithm is symmetric or none",
		"Access tokens live longer than one hour",
		"SSO sessions live longer than ten hours",
		"Refresh token rotation is not enforced",
		"Refresh tokens may be reused more than once",
		"Active realm signing key is below 2048 bits",
		"JWT authorization-grant assertion algorithm is not pinned on IdP idp1",
	} {
		if !names[want] {
			t.Fatalf("missing %q in %v", want, names)
		}
	}
	_ = n
	_ = e
}
