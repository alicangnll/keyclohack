package brute

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

func TestUnlimitedAttemptsWhenMaxIsZero(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	opts := baseOpts()
	opts.MaxAttempts = 0
	opts.Users = []string{"admin", "user", "test"}
	opts.Passwords = []string{"wrong", "also-wrong"}
	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Attempts != 6 {
		t.Fatalf("attempts = %d, want 6 (unlimited budget should exhaust the lists)", res.Attempts)
	}
}
