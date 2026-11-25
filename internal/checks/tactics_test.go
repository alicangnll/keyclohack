package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHostHeaderResetPoisoning(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/login-actions/reset-credentials") {
			http.NotFound(w, r)
			return
		}
		action := "/realms/master/login-actions/reset-credentials?session_code=s1&execution=e1"
		if r.Header.Get("X-Forwarded-Host") != "" {
			action = "https://keyclohack-reset.invalid/realms/master/login-actions/reset-credentials?session_code=s1"
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><form action=\"" + action + "\"><input name=\"username\"></form></body></html>"))
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	tc.Target.Realm = "master"
	findings, err := (&hostHeaderResetPoisoning{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Evidence, "X-Forwarded-Host") {
		t.Fatalf("evidence missing header: %q", findings[0].Evidence)
	}
}

func TestCVE202411736Config(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/admin/realms/master/clients") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"clientId":"app","adminUrl":"https://admin.example/%24%7Benv.SECRET%7D","backchannelLogoutUrl":"https://logout.example/%24%7Benv.TOKEN%7D"}]`))
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	tc.Target.Realm = "master"
	tc.Target.AdminToken = "admin-token"
	findings, err := (&cve11736Config{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(findings), findings)
	}
}
