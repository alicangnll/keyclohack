package brute

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/target"
)

func TestPriorityCredentialPairs(t *testing.T) {
	want := []string{
		"admin:admin", "admin:123456", "admin:password",
		"user:password", "user:123456",
		"demo:demo", "demo:123456",
		"test:123456", "test:test",
	}
	if len(priorityCredentialPairs) != len(want) {
		t.Fatalf("priority pairs = %d, want %d", len(priorityCredentialPairs), len(want))
	}
	for i, pair := range priorityCredentialPairs {
		if pair.user+":"+pair.password != want[i] {
			t.Fatalf("pair[%d] = %s:%s, want %s", i, pair.user, pair.password, want[i])
		}
	}
}

func TestComboUsesPriorityPairsWithBuiltInWordlists(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	tc := fx.context()
	tc.Target.SetDiscovery("master", &target.OIDCConfig{
		TokenEndpoint: fx.server.URL + "/realms/master/protocol/openid-connect/token",
	})
	opts := baseOpts()
	opts.Users = nil
	opts.Passwords = nil
	opts.MaxAttempts = 9
	opts.ClientIDs = []string{"admin-cli"}
	res, err := Run(context.Background(), tc, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Attempts != 9 {
		t.Fatalf("attempts = %d, want 9", res.Attempts)
	}
	got := formSequence(fx.requests())
	want := "admin:admin,admin:123456,admin:password,user:password,user:123456,demo:demo,demo:123456,test:123456,test:test"
	if got != want {
		t.Fatalf("attempt order = %s, want %s", got, want)
	}
}
