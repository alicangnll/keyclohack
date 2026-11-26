package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUserAuthorizationAuditDetectsAdminRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer user-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/admin/realms", "/admin/realms/master":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	tc := testChecksContext(t, srv.URL)
	tc.Target.UserToken = "user-token"
	findings, err := (&userAuthorizationAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected two admin-read findings, got %d", len(findings))
	}
	for _, f := range findings {
		if f.Extracted["actor"] != "user" {
			t.Fatalf("actor evidence missing: %+v", f.Extracted)
		}
	}
}

func TestUserAuthorizationAuditNoToken(t *testing.T) {
	tc := testChecksContext(t, "https://sso.example.test")
	findings, err := (&userAuthorizationAudit{}).Run(context.Background(), tc)
	if err != nil || len(findings) != 0 {
		t.Fatalf("no token should be a no-op: %v %d", err, len(findings))
	}
}
