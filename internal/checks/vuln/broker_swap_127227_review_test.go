package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// reviewer scenario 1: reset URL serves the ordinary login page (200, kc-form-login,
// authenticate action, username+password) — must NOT count as reset-credentials reachable.
func TestReviewOrdinaryLoginNotReset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(brokerLoginPageHTML))
		case strings.HasSuffix(r.URL.Path, "/login-actions/reset-credentials"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><body>
<form id="kc-form-login" action="/realms/master/login-actions/authenticate" method="post">
<input type="text" name="username"/>
<input type="password" name="password"/>
</form></body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.8.2"), "test")
	findings, _ := newCVE2026127227().Run(context.Background(), tc)
	if len(findings) != 1 || findings[0].Severity == model.Critical {
		t.Fatalf("login-page reset answer must not yield CRITICAL, got %+v", findings)
	}
	if findings[0].Confidence != modelTentativeForTest() {
		t.Fatalf("confidence = %s", findings[0].Confidence)
	}
}

// reviewer scenario 2: upstream backport 26.6.10 carries the fix — no finding.
func TestReviewPatched26610HasNoFinding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(brokerLoginPageHTML))
		case strings.HasSuffix(r.URL.Path, "/login-actions/reset-credentials"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(resetChooseUserHTML))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.6.10"), "test")
	findings, _ := newCVE2026127227().Run(context.Background(), tc)
	if len(findings) != 0 {
		t.Fatalf("patched 26.6.10 produced %d finding(s), severity=%s confidence=%s",
			len(findings), findings[0].Severity, findings[0].Confidence)
	}
}

func modelTentativeForTest() model.Confidence { return model.Tentative }
