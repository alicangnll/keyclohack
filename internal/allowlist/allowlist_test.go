package allowlist

import (
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func TestMatch(t *testing.T) {
	rules := []Rule{{Module: "core-*", Reason: "reviewed"}, {CVE: "CVE-2026-18963"}, {Fingerprint: "abc"}}
	if !Match(rules, &model.Finding{ID: "x", Module: "core-cve-database"}) {
		t.Fatal("module glob should match")
	}
	if !Match(rules, &model.Finding{CVEs: []string{"cve-2026-18963"}}) {
		t.Fatal("CVE should match case-insensitively")
	}
	if Match(rules, &model.Finding{ID: "x", Module: "kcw-x"}) {
		t.Fatal("unrelated module matched")
	}
}
