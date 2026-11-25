package checks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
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

func TestJWTSelfTestDetectsNoneAndConfusion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var serverURL string
	original := makeJWTPart()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/certs"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "test",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/userinfo"):
			authToken := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if authToken == original {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"sub":"admin"}`))
				return
			}
			parts := strings.Split(authToken, ".")
			if len(parts) != 3 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			header, _ := base64.RawURLEncoding.DecodeString(parts[0])
			var h map[string]any
			_ = json.Unmarshal(header, &h)
			if h["alg"] == "none" || h["alg"] == "HS256" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"sub":"admin"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	serverURL = server.URL
	claims := map[string]any{"iss": serverURL + "/realms/master", "sub": "admin", "exp": time.Now().Add(time.Hour).Unix()}
	payload, _ := json.Marshal(claims)
	original = makeJWT(base64.RawURLEncoding.EncodeToString([]byte("{\"alg\":\"RS256\",\"typ\":\"JWT\"}")), base64.RawURLEncoding.EncodeToString(payload), "signature")

	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(serverURL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{Issuer: serverURL + "/realms/master", JWKSURI: serverURL + "/realms/master/protocol/openid-connect/certs"})
	tgt.AdminToken = original
	opts := config.Default()
	tc := &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
	findings, err := (&jwtSelfTest{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.ID] = true
	}
	if !names["core-jwt-signature-selftest-alg-none"] {
		t.Fatalf("missing alg-none finding: %v", names)
	}
	if !names["core-jwt-signature-selftest-hs256-public-key-confusion"] {
		t.Fatalf("missing HS256 confusion finding: %v", names)
	}
	for _, f := range findings {
		if strings.Contains(f.Evidence, original) {
			t.Fatal("token leaked into evidence")
		}
	}
}

func makeJWTPart() string { return "" }

func makeJWT(header, payload, signature string) string {
	return header + "." + payload + "." + signature
}
