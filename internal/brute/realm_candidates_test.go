package brute

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRealmNamesBecomeBruteCandidates(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid user credentials")
	})
	tc := fx.context()
	tc.Target.AddRealm("master")
	tc.Target.AddRealm("cve")
	opts := baseOpts()
	opts.Users = []string{"user", "admin"}
	opts.Passwords = []string{"123456"}
	opts.MaxAttempts = 40
	res, err := Run(context.Background(), tc, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Attempts == 0 {
		t.Fatal("no attempts were made")
	}
	seen := map[string]bool{}
	for _, form := range fx.requests() {
		seen[form.Get("username")+":"+form.Get("password")] = true
	}
	for _, want := range []string{"user:cve", "admin:cve", "cve:123456"} {
		if !seen[want] {
			t.Fatalf("dynamic realm candidate %q was not attempted; got %v", want, seen)
		}
	}
}

func TestDiscoveredRealmCandidateNames(t *testing.T) {
	fx := newFixture(t, func(w http.ResponseWriter, form url.Values) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "no")
	})
	tc := fx.context()
	tc.Target.AddRealm("master")
	tc.Target.AddRealm("cve")
	tc.Target.AddRealm("Master")
	got := discoveredRealmCandidateNames(tc)
	if strings.Join(got, ",") != "master,cve" {
		t.Fatalf("realm candidates = %v, want [master cve]", got)
	}
	pairs := buildPriorityPairs(false, got)
	found := false
	for _, pair := range pairs {
		if pair.user == "user" && pair.password == "cve" {
			found = true
		}
	}
	if !found {
		t.Fatalf("priority pairs missing user:cve: %+v", pairs)
	}
}
