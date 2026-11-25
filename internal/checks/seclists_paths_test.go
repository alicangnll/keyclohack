package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecListsKeycloakPaths(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/realms/master/users" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/realms/master/") {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("login"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	tc.Target.Realm = "master"
	findings, err := (&seclistsPaths{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	var info, high bool
	for _, finding := range findings {
		if finding.ID == "core-seclists-keycloak-paths-master" {
			info = true
			if !strings.Contains(finding.Evidence, "/admin/realms/master/users") {
				t.Fatalf("surface evidence missing path: %q", finding.Evidence)
			}
		}
		if finding.ID == "core-seclists-keycloak-paths-unauth-admin-master" {
			high = true
		}
	}
	if !info || !high {
		t.Fatalf("expected surface Info + unauthenticated admin High findings, got %+v", findings)
	}
}
