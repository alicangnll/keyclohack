package brute

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

func TestRunPendingRequiredAction(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Account is not fully set up")
	})
	opts := baseOpts()
	opts.Users = []string{"admin"}
	opts.Passwords = []string{"admin"}
	res, err := Run(context.Background(), fx.context(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.PendingAction == "" {
		t.Fatalf("expected pending-action credential: %+v", res)
	}
	if res.AccessToken != "" {
		t.Fatal("pending action must not yield tokens")
	}
	if res.Finding == nil || res.Finding.ID != moduleID+"-pending-action" {
		t.Fatalf("finding = %+v", res.Finding)
	}
}
