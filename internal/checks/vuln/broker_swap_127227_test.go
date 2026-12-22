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

const brokerLoginPageHTML = `<!DOCTYPE html>
<html><body>
<form id="kc-form-login" action="/realms/master/login-actions/authenticate" method="post">
<input type="text" name="username"/>
<input type="password" name="password"/>
</form>
<div class="social">
<a id="social-idp" href="/realms/master/broker/idp/login?client_id=account&amp;tab_id=t1">idp</a>
</div>
</body></html>`

const resetChooseUserHTML = `<!DOCTYPE html>
<html><body>
<form id="kc-reset-password-form" action="/realms/master/login-actions/reset-credentials" method="post">
<input type="text" name="username"/>
</form>
</body></html>`

func TestCVE2026127227VulnerableBothPreconditions(t *testing.T) {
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
	tc.Target.SetVersion(version.MustParse("26.8.2"), "test")
	findings, err := newCVE2026127227().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != model.Critical {
		t.Fatalf("severity = %s, want CRITICAL", f.Severity.Label())
	}
	if f.Confidence != model.Tentative {
		t.Fatalf("confidence = %s, want tentative (version-correlated precondition probe)", f.Confidence)
	}
	if !strings.Contains(f.Evidence, "idp") || !strings.Contains(f.Evidence, "reset-credentials HTTP 200") {
		t.Fatalf("evidence = %q", f.Evidence)
	}
}

func TestCVE2026127227PatchedVersionQuiet(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(brokerLoginPageHTML))
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.8.3"), "test")
	findings, _ := newCVE2026127227().Run(context.Background(), tc)
	if len(findings) != 0 {
		t.Fatalf("patched version findings = %+v", findings)
	}
}

func TestCVE2026127227OldVersionStillAffected(t *testing.T) {
	// The vendor fixed the 26.4 and RH-SSO 7.6 lines too, so the affected set
	// has no lower bound: 24.0.0 with both preconditions is a hit, not quiet.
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
	tc.Target.SetVersion(version.MustParse("24.0.0"), "test")
	findings, _ := newCVE2026127227().Run(context.Background(), tc)
	if len(findings) != 1 || findings[0].Severity != model.Critical {
		t.Fatalf("24.0.0 findings = %+v, want one critical", findings)
	}
}

func TestCVE2026127227NoIdpNoResetHighFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><body><form action="/login" method="post"><input type="password" name="password"/></form></body></html>`))
		case strings.HasSuffix(r.URL.Path, "/login-actions/reset-credentials"):
			http.Redirect(w, r, "/realms/master/login-actions/authenticate", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.8.2"), "test")
	findings, err := newCVE2026127227().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 tentative version finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != model.High {
		t.Fatalf("severity = %s, want HIGH", f.Severity.Label())
	}
	if f.Confidence != model.Tentative {
		t.Fatalf("confidence = %s, want tentative", f.Confidence)
	}
	if !strings.Contains(f.Evidence, "affected range") {
		t.Fatalf("evidence = %q", f.Evidence)
	}
}

func TestCVE2026127227UnknownVersionSilentWithoutPreconditions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	findings, _ := newCVE2026127227().Run(context.Background(), tc)
	if len(findings) != 0 {
		t.Fatalf("unknown-version findings = %+v", findings)
	}
}

func TestCVE2026127227UnknownVersionBothPreconditionsTentativeCritical(t *testing.T) {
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
	findings, err := newCVE2026127227().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != model.Critical {
		t.Fatalf("severity = %s, want CRITICAL", f.Severity.Label())
	}
	if f.Confidence != model.Tentative {
		t.Fatalf("confidence = %s, want tentative", f.Confidence)
	}
}

// Reset URL serving the ordinary login page (200, kc-form-login, authenticate
// action, username+password) must NOT count as reset-credentials reachable.
func TestResetURLServingOrdinaryLoginFormIsNotReset(t *testing.T) {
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
	if findings[0].Confidence != model.Tentative {
		t.Fatalf("confidence = %s, want tentative", findings[0].Confidence)
	}
}

// Upstream backport 26.6.10 carries the fix — no finding.
func TestPatchedBackport26610HasNoFinding(t *testing.T) {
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

func TestBrokerAliasesExtractsEnabledIdps(t *testing.T) {
	aliases := brokerAliases(brokerLoginPageHTML)
	if len(aliases) != 1 || aliases[0] != "idp" {
		t.Fatalf("aliases = %v", aliases)
	}
	if got := brokerAliases("<html><body>no links</body></html>"); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	escaped := brokerAliases(`<a href="/realms/r/broker/my%20idp/login?x=1">x</a>`)
	if len(escaped) != 1 || escaped[0] != "my idp" {
		t.Fatalf("escaped aliases = %v", escaped)
	}
}
