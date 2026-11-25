package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJava4ShellAffectedRuntime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/serverinfo" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"systemInfo":{"version":"26.8.2","javaVersion":"21.0.13"}}`))
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.AdminToken = "admin-token"
	findings, err := newJava4Shell().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].CVEs[0] != "CVE-2026-114938" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestJava4ShellFixedRuntime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"systemInfo":{"javaVersion":"21.0.13.1"}}`))
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.AdminToken = "admin-token"
	findings, err := (&java4shell{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("fixed runtime flagged: %+v", findings)
	}
}
