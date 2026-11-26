package target

import (
	"reflect"
	"testing"
)

func TestVersionCandidateRealms(t *testing.T) {
	tgt := &Target{Realm: "primary", Realms: []string{"primary", "cve", "master", "CVE"}}
	got := versionCandidateRealms(tgt)
	want := []string{"primary", "cve", "master"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("versionCandidateRealms = %v, want %v", got, want)
	}
}

func TestVersionAuthClients(t *testing.T) {
	got := versionAuthClients("custom-cli")
	want := []string{"custom-cli", "admin-cli", "security-admin-console", "account"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("versionAuthClients = %v, want %v", got, want)
	}
}

func TestAppendVersionHint(t *testing.T) {
	got := appendHint("first", "second")
	if got != "first; second" {
		t.Fatalf("appendHint = %q", got)
	}
	if appendHint(got, "second") != got {
		t.Fatal("duplicate hint appended")
	}
}
