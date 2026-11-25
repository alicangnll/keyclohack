package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCVE20248883OpenRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth") {
			w.Header().Set("Location", "http://localhost:80@example.com/callback?code=leaked")
			w.WriteHeader(http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	findings, err := newCVE20248883().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity.Label() != "MEDIUM" {
		t.Fatalf("severity = %s", findings[0].Severity.Label())
	}
	if !strings.Contains(findings[0].Evidence, "example.com") {
		t.Fatalf("evidence = %q", findings[0].Evidence)
	}
}

func TestCVE202027838RegistrationExposure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/clients-registrations/default/security-admin-console") || strings.Contains(r.URL.Path, "/clients-registrations/default/account") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"clientId\":\"security-admin-console\",\"secret\":\"super-secret\"}"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	findings, err := newCVE202027838().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "non-empty secret") {
		t.Fatalf("evidence = %q", findings[0].Evidence)
	}
}
