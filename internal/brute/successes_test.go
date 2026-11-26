package brute

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestMultipleSuccessesAreRecorded(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		user, pass := form.Get("username"), form.Get("password")
		if (user == "admin" && pass == "admin") || (user == "user" && pass == "user") {
			payload := base64.RawURLEncoding.EncodeToString([]byte(`{"preferred_username":"` + user + `","realm_access":{"roles":["offline_access"]}}`))
			token := "eyJhbGciOiJSUzI1NiJ9." + payload + ".sig"
			writeToken(w, token, "refresh-"+user)
			return
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "bad")
	})
	opts := baseOpts()
	opts.Users = []string{"admin", "user"}
	opts.Passwords = []string{"admin", "user"}
	opts.ContinueOnSuccess = true
	opts.MaxAttempts = 30
	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Successes) != 2 || len(res.Findings) != 2 {
		t.Fatalf("successes=%d findings=%d, want 2/2", len(res.Successes), len(res.Findings))
	}
	if res.Findings[0].ID == res.Findings[1].ID {
		t.Fatalf("additional success finding IDs are not unique: %q", res.Findings[0].ID)
	}
	for _, success := range res.Successes {
		if success.AccessToken == "" || success.Role == "" {
			t.Fatalf("missing token/role: %+v", success)
		}
		if !strings.Contains(success.Finding.Evidence, "username=") {
			t.Fatalf("finding evidence missing username: %q", success.Finding.Evidence)
		}
	}
}

func TestRolesFromAccessToken(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"realm_access":{"roles":["realm-admin","offline_access"]},"resource_access":{"realm-management":{"roles":["manage-realm"]}}}`))
	token := "eyJhbGciOiJSUzI1NiJ9." + payload + ".sig"
	roles := rolesFromAccessToken(token)
	if roleFromRoles(roles) != "admin" {
		t.Fatalf("role = %q, roles=%v", roleFromRoles(roles), roles)
	}
	if len(roles) < 3 {
		t.Fatalf("expected realm/resource roles, got %v", roles)
	}
}
