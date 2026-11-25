package checks

import (
	"context"
	"fmt"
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

func testChecksContext(t *testing.T, serverURL string) *module.Context {
	t.Helper()
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	tgt, err := target.New(serverURL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{
		Issuer:                serverURL + "/realms/master",
		AuthorizationEndpoint: serverURL + "/realms/master/protocol/openid-connect/auth",
		TokenEndpoint:         serverURL + "/realms/master/protocol/openid-connect/token",
	})
	opts := config.Default()
	return &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
}

func TestOIDCDiscoveryOAuthCapabilities(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			doc := fmt.Sprintf(`{
				"issuer": %q,
				"authorization_endpoint": %q,
				"token_endpoint": %q,
				"jwks_uri": %q,
				"registration_endpoint": %q,
				"device_authorization_endpoint": %q,
				"backchannel_authentication_endpoint": %q,
				"pushed_authorization_request_endpoint": %q,
				"grant_types_supported": ["authorization_code", "implicit", "password"],
				"code_challenge_methods_supported": ["plain", "S256"],
				"response_types_supported": ["code"],
				"id_token_signing_alg_values_supported": ["RS256"]
			}`, server.URL+"/realms/master", server.URL+"/auth", server.URL+"/token", server.URL+"/certs",
				server.URL+"/register", server.URL+"/device", server.URL+"/ciba", server.URL+"/par")
			_, _ = w.Write([]byte(doc))
			return
		}
		if r.URL.Path == "/token" && r.Method == http.MethodPost {
			w.Header().Set("Access-Control-Allow-Origin", "https://keyclohack.invalid")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	tc.Target.SetDiscovery("master", &target.OIDCConfig{Issuer: server.URL + "/realms/master"})
	findings, err := (&oidcDiscoveryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Name] = true
	}
	for _, want := range []string{
		"Dynamic client registration endpoint is advertised",
		"Device authorization grant endpoint is enabled",
		"CIBA backchannel authentication endpoint is enabled",
		"Pushed authorization request endpoint is enabled",
		"Legacy OAuth grant types are advertised",
		"PKCE plain code-challenge method is advertised",
		"Token endpoint allows cross-origin reads",
	} {
		if !names[want] {
			t.Fatalf("missing %q in %v", want, names)
		}
	}
}

func TestOIDCDiscoveryAudit(t *testing.T) {
	issuer := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"issuer": "http://internal-host/realms/master",
				"authorization_endpoint": "http://internal-host/realms/master/protocol/openid-connect/auth",
				"token_endpoint": "http://internal-host/realms/master/protocol/openid-connect/token",
				"jwks_uri": "http://internal-host/realms/master/protocol/openid-connect/certs",
				"response_types_supported": ["code","token","id_token token"],
				"code_challenge_methods_supported": ["plain"],
				"id_token_signing_alg_values_supported": ["HS256"],
				"request_object_signing_alg_values_supported": ["none"],
				"request_uri_parameter_supported": true,
				"require_request_uri_registration": false
			}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	issuer = server.URL
	tc := testChecksContext(t, server.URL)
	findings, err := (&oidcDiscoveryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Name] = true
	}
	for _, want := range []string{
		"PKCE does not advertise S256",
		"Implicit response type is advertised",
		"OIDC discovery advertises only HMAC ID token algorithms",
		"OIDC discovery advertises the 'none' algorithm for request_object_signing_alg_values_supported",
		"request_uri is accepted without requiring pre-registration",
	} {
		if !names[want] {
			t.Fatalf("missing %q in %v", want, names)
		}
	}
	_ = issuer
}
