package cvedb

import (
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/version"
)

func TestCVE2026127227Ranges(t *testing.T) {
	advisories, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var advisory *Advisory
	for _, a := range advisories {
		if a.CVE == "CVE-2026-127227" {
			advisory = a
			break
		}
	}
	if advisory == nil {
		t.Fatal("CVE-2026-127227 not in embedded DB")
	}
	// Note: 26.4.19 / 7.6.15 are Red Hat product versions, not upstream
	// releases; the embedded range tracks upstream Keycloak only.
	cases := map[string]bool{
		"26.7.0": true, "26.8.2": true, "26.8.3": false, "24.0.0": true,
		// maintained-line backports carry the fix (negative cases from review)
		"26.6.10": false, "26.4.19": false,
		// pre-backport releases on the backport lines stay affected
		"26.6.4": true, "26.4.7": true,
	}
	for ver, want := range cases {
		parsed := version.MustParse(ver)
		if got := advisory.Affected(parsed); got != want {
			t.Errorf("Affected(%s) = %v, want %v", ver, got, want)
		}
	}
	// One range expression per release line, each with an explicit lower
	// bound so backport releases at/above their line's fix are not matched
	// by a bare "< 26.8.3" style upper bound.
	if len(advisory.ParsedRanges()) != 3 {
		t.Errorf("ParsedRanges = %v, want 3 line-based ranges", advisory.ParsedRanges())
	}
}
