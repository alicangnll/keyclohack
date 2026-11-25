package vuln

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testContext(t *testing.T, serverURL string) (*module.Context, *httpclient.Client) {
	t.Helper()
	client, err := httpclient.New(httpclient.Options{Timeout: config.Default().Timeout(), Log: testLogger()})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	tgt, err := target.New(serverURL, client, testLogger())
	if err != nil {
		t.Fatalf("target.New: %v", err)
	}
	base := strings.TrimRight(serverURL, "/")
	tgt.SetDiscovery("master", &target.OIDCConfig{
		Issuer:                base + "/realms/master",
		AuthorizationEndpoint: base + "/realms/master/protocol/openid-connect/auth",
		TokenEndpoint:         base + "/realms/master/protocol/openid-connect/token",
		EndSessionEndpoint:    base + "/realms/master/protocol/openid-connect/logout",
	})
	opts := config.Default()
	return &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: testLogger()}, client
}

const loginPageHTML = `<!DOCTYPE html>
<html><body>
<form id="kc-form-login" action="%s" method="post">
<input type="text" name="username" value=""/>
</form>
<a href="%s/realms/master/login-actions/reset-credentials?client_id=account&amp;tab_id=t1&amp;client_data=abc">Forgot Password?</a>
</body></html>`

const resetFormHTML = `<!DOCTYPE html>
<html><body>
<form id="kc-reset-password-form" action="%s/realms/master/login-actions/reset-credentials?session_code=s1&amp;execution=e1" method="post">
<input type="text" name="username" value=""/>
</form>
</body></html>`

const selectorFormHTML = `<!DOCTYPE html>
<html><body>
<form id="kc-select-credential-form" action="%s/realms/master/login-actions/reset-credentials?session_code=s2&amp;execution=e1" method="post">
<input type="hidden" name="authenticationExecution" value="e1"/>
</form>
</body></html>`

const emailSentHTML = `<!DOCTYPE html>
<html><body><p>You should receive an email shortly with further instructions.</p></body></html>`

const staleSelectorHTML = `<!DOCTYPE html>
<html><body>
<form id="kc-select-credential-form" action="%s/realms/master/login-actions/reset-credentials?session_code=s3&amp;execution=e1" method="post">
<input type="hidden" name="authenticationExecution" value="e1"/>
</form>
</body></html>`

const loginFormHTML = `<!DOCTYPE html>
<html><body><form id="kc-form-login" action="/realms/master/login-actions/authenticate"><input type="text" name="username"/></form></body></html>`

func writeHTML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, body)
}

// TestCVE202618963Vulnerable exercises the full safe check chain against a
// fixture that behaves like an affected build: the re-entry page re-renders the
// authenticator selector and the empty POST returns HTTP 400.
func TestCVE202618963Vulnerable(t *testing.T) {
	var resetGets atomic.Int32
	var requests atomic.Int32
	var passwordSubmitted atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/realms/master/protocol/openid-connect/auth":
			writeHTML(w, fmt.Sprintf(loginPageHTML, base+"/realms/master/login-actions/authenticate?session_code=s0", base))
		case "/realms/master/login-actions/reset-credentials":
			if r.Method == http.MethodGet {
				if resetGets.Add(1) == 1 {
					writeHTML(w, fmt.Sprintf(resetFormHTML, base))
					return
				}
				writeHTML(w, fmt.Sprintf(staleSelectorHTML, base))
				return
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse form: %v", err)
			}
			if r.PostForm.Get("password-new") != "" || r.PostForm.Get("password-confirm") != "" {
				passwordSubmitted.Store(true)
			}
			if r.PostForm.Get("tryAnotherWay") != "" {
				writeHTML(w, fmt.Sprintf(selectorFormHTML, base))
				return
			}
			if r.PostForm.Get("username") != "" {
				if r.PostForm.Get("authenticationExecution") != "" {
					t.Errorf("calibration regression: username POST must not carry authenticationExecution")
				}
				writeHTML(w, emailSentHTML)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			writeHTML(w, `<html><body>Bad Request</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.3.1"), "test")

	findings, err := newCVE202618963().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != model.Critical || f.Confidence != model.Certain {
		t.Fatalf("expected critical/certain, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence, "no password was submitted") {
		t.Errorf("unexpected evidence: %s", f.Evidence)
	}
	if passwordSubmitted.Load() {
		t.Fatal("the check submitted password fields")
	}
	if got := requests.Load(); got > maxFlowRequests {
		t.Fatalf("check made %d requests, budget is %d", got, maxFlowRequests)
	}
}

// TestCVE202618963Patched exercises a fixture that behaves like a fixed build:
// the re-entry page no longer renders a selector form, so the check must not
// report anything even when the detected version is inside the affected range.
func TestCVE202618963Patched(t *testing.T) {
	var resetGets atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/realms/master/protocol/openid-connect/auth":
			writeHTML(w, fmt.Sprintf(loginPageHTML, base+"/realms/master/login-actions/authenticate?session_code=s0", base))
		case "/realms/master/login-actions/reset-credentials":
			if r.Method == http.MethodGet {
				if resetGets.Add(1) == 1 {
					writeHTML(w, fmt.Sprintf(resetFormHTML, base))
					return
				}
				writeHTML(w, emailSentHTML)
				return
			}
			_ = r.ParseForm()
			if r.PostForm.Get("tryAnotherWay") != "" {
				writeHTML(w, fmt.Sprintf(selectorFormHTML, base))
				return
			}
			writeHTML(w, emailSentHTML)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.3.1"), "test")

	findings, err := newCVE202618963().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("patched fixture must not produce a finding, got %d", len(findings))
	}
}

// TestCVE202618963VersionFallback covers the version-correlated fallback: the
// active check is inconclusive (forgot password disabled) but the detected
// version is inside an affected range, so a tentative HIGH finding is reported.
func TestCVE202618963VersionFallback(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/master/protocol/openid-connect/auth" {
			writeHTML(w, loginFormHTML)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.3.1"), "test")

	findings, err := newCVE202618963().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 tentative finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != model.High || f.Confidence != model.Tentative {
		t.Fatalf("expected high/tentative, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence, "inconclusive") {
		t.Errorf("expected inconclusive wording, got %q", f.Evidence)
	}

	// A fixed version must silence the fallback entirely.
	tc2, _ := testContext(t, server.URL)
	tc2.Target.SetVersion(version.MustParse("26.4.15"), "test")
	findings, err = newCVE202618963().Run(context.Background(), tc2)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("fixed version must not produce a finding, got %d", len(findings))
	}
}

const logoutConfirmHTML = `<!DOCTYPE html><html><body>Do you want to log out?</body></html>`

func TestOpenRedirectLogout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/master/protocol/openid-connect/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("redirect_uri") == redirectCanary {
			w.Header().Set("Location", redirectCanary)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	tc, _ := testContext(t, server.URL)

	findings, err := newOpenRedirectLogout().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Medium {
		t.Fatalf("expected one medium finding, got %d", len(findings))
	}

	// A logout confirmation page (HTTP 200) is not an open redirect.
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, logoutConfirmHTML)
	}))
	defer server2.Close()
	tc2, _ := testContext(t, server2.URL)
	findings, err = newOpenRedirectLogout().Run(context.Background(), tc2)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("confirmation page must not produce a finding, got %d", len(findings))
	}
}

const authErrorHTML = `<html><body>Invalid parameter: redirect_uri</body></html>`
const wildcardLoginHTML = `<html><body><form id="kc-form-login" action="/login-actions/authenticate"><input type="text" name="username"/></form></body></html>`

func TestRedirectURIWildcard(t *testing.T) {
	authHandler := func(wildClient string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			clientID := r.URL.Query().Get("client_id")
			redirect := r.URL.Query().Get("redirect_uri")
			if clientID == wildClient && strings.Contains(redirect, redirectCanaryHost) {
				writeHTML(w, wildcardLoginHTML)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			writeHTML(w, authErrorHTML)
		}
	}
	server := httptest.NewServer(authHandler("wild"))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.AddClient("wild")

	findings, err := newRedirectURIWildcard().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "wild") {
		t.Errorf("expected the permissive client in evidence, got %q", findings[0].Evidence)
	}

	server2 := httptest.NewServer(authHandler(""))
	defer server2.Close()
	tc2, _ := testContext(t, server2.URL)
	findings, err = newRedirectURIWildcard().Run(context.Background(), tc2)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("strict redirect validation must not produce a finding, got %d", len(findings))
	}
}

const xssAnchorHTML = `<html><body><a href="javascript:alert(document.domain)">Return to application</a></body></html>`
const xssAnchorPatchedHTML = `<html><body><a href="/realms/master/login">Return to application</a><p>javascript:alert(document.domain)</p></body></html>`

func TestXSS4137Reflection(t *testing.T) {
	vulnerable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, xssAnchorHTML)
	}))
	defer vulnerable.Close()
	tc, _ := testContext(t, vulnerable.URL)
	findings, err := newXSS4137().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Medium {
		t.Fatalf("expected one medium finding, got %d", len(findings))
	}

	patched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, xssAnchorPatchedHTML)
	}))
	defer patched.Close()
	tc2, _ := testContext(t, patched.URL)
	findings, err = newXSS4137().Run(context.Background(), tc2)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("escaped reflection must not produce a finding, got %d", len(findings))
	}
}

const executableFormHTML = `<html><body><form action="javascript:keyclohack()" method="post"><input type="hidden" name="code" value="x"/></form></body></html>`
const benignFormHTML = `<html><body><form action="/realms/master/login-actions/authenticate"><input type="hidden" name="code" value="x"/></form><p>javascript:keyclohack()</p></body></html>`

func TestXSS6134ExecutableFormAction(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, executableFormHTML)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	findings, err := newXSS6134().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Medium {
		t.Fatalf("expected one medium finding, got %d", len(findings))
	}

	// A javascript string in a text node is not XSS.
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, benignFormHTML)
	}))
	defer server2.Close()
	tc2, _ := testContext(t, server2.URL)
	findings, err = newXSS6134().Run(context.Background(), tc2)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("login form must not produce a finding, got %d", len(findings))
	}
}

func TestXSS20323HTMLReflection(t *testing.T) {
	marker := "<img src=x onerror=alert(document.domain)>"
	vulnerableBody := "<html><body>Unrecognized field " + marker + "</body></html>"
	vulnerable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, vulnerableBody)
	}))
	defer vulnerable.Close()
	tc, _ := testContext(t, vulnerable.URL)
	findings, err := newXSS20323().Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Medium {
		t.Fatalf("expected one medium finding, got %d", len(findings))
	}

	patched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"Invalid json representation for ClientRepresentation"}`)
	}))
	defer patched.Close()
	tc2, _ := testContext(t, patched.URL)
	findings, err = newXSS20323().Run(context.Background(), tc2)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("JSON error body must not produce a finding, got %d", len(findings))
	}
}

// TestYAMLModulesLoad validates that every bundled YAML module parses against
// the documented schema and carries the required metadata.
func TestYAMLModulesLoad(t *testing.T) {
	reg := module.NewRegistry()
	count, err := reg.LoadYAMLDir("../../../modules/keycloak")
	if err != nil {
		t.Fatalf("LoadYAMLDir: %v", err)
	}
	if count < 12 {
		t.Fatalf("expected at least 12 bundled YAML modules, got %d", count)
	}
	seen := map[string]bool{}
	for _, m := range reg.Modules() {
		info := m.Info()
		if seen[info.ID] {
			t.Fatalf("duplicate YAML module id %q", info.ID)
		}
		seen[info.ID] = true
		if info.Name == "" || info.Category == "" {
			t.Fatalf("module %q is missing name or category", info.ID)
		}
		if len(info.Tags) == 0 || !info.HasTag("keycloak") {
			t.Fatalf("module %q must carry the keycloak tag", info.ID)
		}
		if info.Unsafe {
			t.Fatalf("bundled module %q must not be marked unsafe", info.ID)
		}
		if len(info.Description) == 0 || len(info.Remediation) == 0 {
			t.Fatalf("module %q must document description and remediation", info.ID)
		}
	}
	for _, id := range []string{
		"keycloak-serverinfo-unauthorized",
		"keycloak-dynamic-client-registration-exposed",
		"keycloak-userinfo-without-token",
		"keycloak-token-endpoint-cors-misconfig",
		"keycloak-device-authorization-enabled",
		"keycloak-oauth-oob-endpoint-present",
		"keycloak-login-theme-version-hint",
		"keycloak-account-console-exposed",
		"keycloak-legacy-auth-prefix-detected",
		"keycloak-legacy-admin-console-theme",
		"keycloak-oidc-request-uri-enabled",
		"keycloak-uma2-configuration-exposed",
		"keycloak-saml-descriptor-exposed",
	} {
		if !seen[id] {
			t.Errorf("expected bundled YAML module %q", id)
		}
	}
}
