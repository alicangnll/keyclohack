package target

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectThemeVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><link href="/resources/26.8.1/login/keycloak.v2/css/style.css"></html>`))
	}))
	defer server.Close()
	client := newTestClient(t)
	tgt, err := New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.BaseURL = server.URL
	tgt.AddRealm("master")
	tgt.SetDiscovery("master", &OIDCConfig{
		Issuer:                server.URL + "/realms/master",
		AuthorizationEndpoint: server.URL + "/realms/master/protocol/openid-connect/auth",
	})
	v := detectThemeVersion(context.Background(), tgt)
	if v == nil || v.String() != "26.8.1" {
		t.Fatalf("theme version = %v, want 26.8.1", v)
	}
}
