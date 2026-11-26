package checks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
)

func TestSelfRegistrationCreatesUserAndAuditsAccess(t *testing.T) {
	var tokenIssued bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/protocol/openid-connect/registrations"):
			w.Header().Set("Set-Cookie", "AUTH_SESSION_ID=session; Secure; HttpOnly; SameSite=None")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><form id="kc-register-form" action="/realms/master/login-actions/registration?session_code=sc&execution=ex&client_id=account&tab_id=tab" method="post">
<input name="username"><input name="password"><input name="password-confirm"><input name="email"><input name="firstName"><input name="lastName">
</form></body></html>`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/login-actions/registration"):
			w.Header().Set("Location", "/realms/master/account/?code=test-code&state=state")
			w.WriteHeader(http.StatusFound)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token"):
			tokenIssued = true
			payload := base64.RawURLEncoding.EncodeToString([]byte(`{"preferred_username":"kcwself-test","scope":"openid profile","realm_access":{"roles":["offline_access"]}}`))
			token := "eyJhbGciOiJSUzI1NiJ9." + payload + ".sig"
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": token})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/userinfo"):
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"kcwself-test"}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/account/"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/admin/realms"):
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	tc.Options.SelfRegister = true
	findings, err := (&selfEnrollment{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if !tokenIssued {
		t.Fatal("registration flow did not exchange the authorization code")
	}
	if len(findings) < 2 {
		t.Fatalf("expected registration and user-access findings, got %d: %+v", len(findings), findings)
	}
	main := findings[0]
	for _, marker := range []string{"trying self registration: username=", "email=", "password=", "result="} {
		if !strings.Contains(main.Evidence, marker) {
			t.Fatalf("credential/result evidence missing %q: %q", marker, main.Evidence)
		}
	}
	if main.Extracted["self_password"] == "" || main.Extracted["self_username"] == "" {
		t.Fatalf("structured self credentials missing: %+v", main.Extracted)
	}
}

func TestSelfRegistrationRequiresOptIn(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	tc.Options.SelfRegister = false
	findings, err := (&selfEnrollment{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 || requests != 0 {
		t.Fatalf("self-registration ran without opt-in: findings=%d requests=%d", len(findings), requests)
	}
}

func TestSelfRegistrationOptionsDefaultOff(t *testing.T) {
	opts := config.Default()
	if opts.SelfRegister {
		t.Fatal("self-registration must be opt-in")
	}
}
