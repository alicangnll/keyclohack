package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCVE201814655ReflectedState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth") {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><input type='hidden' name='state' value='af0ifjsldkj'><script>alert(1)</script><p class=''></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	findings, err := newCVE201814655().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity.Label() != "MEDIUM" {
		t.Fatalf("severity = %s", findings[0].Severity.Label())
	}
}

func TestCVE201814655EscapedNotReported(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth") {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><input value='af0ifjsldkj&gt;&lt;script&gt;alert(1)&lt;/script&gt;'></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	findings, err := newCVE201814655().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("escaped reflection must not be reported: %+v", findings)
	}
}
