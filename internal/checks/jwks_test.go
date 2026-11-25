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

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

func TestJWKSAuditWeakAndExposedKeys(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(weakKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakKey.E)).Bytes())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/certs") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
				{"kty": "RSA", "kid": "", "n": n, "e": e, "use": "sig"},
				{"kty": "oct", "kid": "sym", "k": base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))},
				{"kty": "RSA", "kid": "priv", "n": n, "e": e, "d": "AQAB"},
			}})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{Issuer: server.URL + "/realms/master", JWKSURI: server.URL + "/realms/master/protocol/openid-connect/certs"})
	tc := &module.Context{Target: tgt, HTTP: client, Log: slog.Default()}
	findings, err := (&jwksAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Name] = true
	}
	for _, want := range []string{
		"JWKS exposes a symmetric (oct) key",
		"JWKS exposes private key material",
		"JWKS contains an RSA key below 2048 bits",
		"JWKS key has no kid",
	} {
		if !names[want] {
			t.Fatalf("missing %q in %v", want, names)
		}
	}
}
