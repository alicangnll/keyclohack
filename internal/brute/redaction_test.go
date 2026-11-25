package brute

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

func TestCredentialFindingRedactsReturnedTokens(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"access_token\":\"super-secret-access-token\",\"refresh_token\":\"super-secret-refresh-token\",\"token_type\":\"Bearer\"}"))
	}))
	defer server.Close()

	client, err := httpclient.New(httpclient.Options{Timeout: 5e9, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.PostForm(context.Background(), server.URL, url.Values{
		"grant_type": {"password"},
		"client_id":  {"admin-cli"},
		"username":   {"admin"},
		"password":   {"admin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newCredentialFinding("master", "admin-cli", "admin", "admin", server.URL, resp)
	if f.Response == nil {
		t.Fatal("expected response evidence")
	}
	if strings.Contains(f.Response.Body, "super-secret-access-token") || strings.Contains(f.Response.Body, "super-secret-refresh-token") {
		t.Fatalf("token leaked into finding evidence: %s", f.Response.Body)
	}
	if !strings.Contains(f.Response.Body, "[redacted]") {
		t.Fatalf("expected redaction marker, got: %s", f.Response.Body)
	}
	if f.Extracted["password"] != "admin" {
		t.Fatal("guessed password should stay in the finding")
	}
}
