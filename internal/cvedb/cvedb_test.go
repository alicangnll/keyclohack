package cvedb

import (
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/version"
)

func lookup(t *testing.T, cve string) *Advisory {
	t.Helper()
	advisories, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, a := range advisories {
		if a.CVE == cve {
			return a
		}
	}
	t.Fatalf("advisory %s not found", cve)
	return nil
}

func TestLoad(t *testing.T) {
	advisories, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(advisories) < 160 {
		t.Fatalf("expected at least 160 advisories, got %d", len(advisories))
	}
	cheatSheet := []string{
		"CVE-2026-18963", "CVE-2020-10770", "CVE-2021-20323", "CVE-2022-4137",
		"CVE-2023-6134", "CVE-2023-6927", "CVE-2023-0264", "CVE-2024-3656",
	}
	for _, cve := range cheatSheet {
		lookup(t, cve)
	}
}

func TestAdvisoryMetadata(t *testing.T) {
	a := lookup(t, "CVE-2025-14778")
	if a.Auth != "user" {
		t.Fatalf("auth = %q, want user", a.Auth)
	}
	if a.Exploitability != "version" {
		t.Fatalf("exploitability = %q, want version", a.Exploitability)
	}
	if a.PublicPOC {
		t.Fatal("CVE-2025-14778 should not claim a public PoC")
	}
}

func TestAdvisoryAccessMetadata(t *testing.T) {
	a := lookup(t, "CVE-2023-6717")
	if a.Auth != "admin" {
		t.Fatalf("CVE-2023-6717 auth = %q, want admin", a.Auth)
	}
	if !strings.Contains(a.AuthNote, "administrator") {
		t.Fatalf("CVE-2023-6717 auth note missing admin prerequisite: %q", a.AuthNote)
	}
}

func TestAdvisoryAffected(t *testing.T) {
	cases := []struct {
		cve  string
		ver  string
		want bool
	}{
		// CVE-2026-18963: reset-credentials account takeover, three branches.
		{"CVE-2026-18963", "26.0.0", true},
		{"CVE-2026-18963", "26.3.1", true},
		{"CVE-2026-18963", "26.4.14", true},
		{"CVE-2026-18963", "26.4.15", false},
		{"CVE-2026-18963", "26.5.5", true},
		{"CVE-2026-18963", "26.6.6", false},
		{"CVE-2026-18963", "26.7.1", true},
		{"CVE-2026-18963", "26.7.2", false},
		{"CVE-2026-18963", "26.8.0", false},
		{"CVE-2026-18963", "25.0.0", false},
		// Branch-aware ranges: < 26.2.9 and >= 26.3.0, < 26.3.4.
		{"CVE-2025-9162", "26.2.8", true},
		{"CVE-2025-9162", "26.2.9", false},
		{"CVE-2025-9162", "26.3.0", true},
		{"CVE-2025-9162", "26.3.1", true},
		{"CVE-2025-9162", "26.3.4", false},
		// < 22.0.10 and >= 23.0.0, < 24.0.3.
		{"CVE-2024-1132", "22.0.9", true},
		{"CVE-2024-1132", "22.0.10", false},
		{"CVE-2024-1132", "23.5.0", true},
		{"CVE-2024-1132", "24.0.2", true},
		{"CVE-2024-1132", "24.0.3", false},
		// CVE-2023-6717 advisory explicitly lists all versions before 22.0.10,
		// including 19.0.3, plus the 23.0.0-24.0.2 branch.
		{"CVE-2023-6717", "19.0.3", true},
		{"CVE-2023-6717", "22.0.9", true},
		{"CVE-2023-6717", "22.0.10", false},
		{"CVE-2023-6717", "23.0.0", true},
		{"CVE-2023-6717", "24.0.2", true},
		{"CVE-2023-6717", "24.0.3", false},
		// Branch-aware: the first branch must not swallow pre-26 releases.
		{"CVE-2025-14778", "19.0.3", false},
		{"CVE-2025-14778", "25.0.0", false},
		{"CVE-2025-14778", "26.0.0", true},
		{"CVE-2025-14778", "26.2.12", true},
		{"CVE-2025-14778", "26.2.13", false},
		{"CVE-2025-14778", "26.3.0", true},
		{"CVE-2025-14778", "26.4.9", false},
		// Simple upper bound.
		{"CVE-2024-3656", "24.0.4", true},
		{"CVE-2024-3656", "24.0.5", false},
		// Curated extras without a repository advisory.
		{"CVE-2020-10770", "12.0.0", true},
		{"CVE-2020-10770", "13.0.0", false},
		{"CVE-2024-7260", "23.0.0", true},
		{"CVE-2024-7260", "24.0.7", false},
		{"CVE-2020-1724", "9.0.1", true},
		{"CVE-2020-1724", "9.0.2", false},
	}
	for _, tc := range cases {
		a := lookup(t, tc.cve)
		got := a.Affected(version.MustParse(tc.ver))
		if got != tc.want {
			t.Errorf("%s affected(%s) = %v, want %v (ranges %v)", tc.cve, tc.ver, got, tc.want, a.Ranges)
		}
	}
}

func TestParseRangeIntervals(t *testing.T) {
	cases := []struct {
		expr string
		ver  string
		want bool
	}{
		{"org.keycloak:keycloak-services:>= 26.0.0, < 26.4.15", "26.3.1", true},
		{"org.keycloak:keycloak-services:>= 26.0.0, < 26.4.15", "26.4.15", false},
		{"< 26.2.9", "26.2.8", true},
		{"< 26.2.9", "26.2.9", false},
		{">= 26.3.0, < 26.3.4", "26.3.1", true},
		{">= 26.3.0, < 26.3.4", "26.3.4", false},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "22.0.11", true},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "22.0.12", false},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "23.5.0", false},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "24.0.6", true},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "24.0.7", false},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "25.0.3", true},
		{"< 22.0.12, >= 24.0.0, < 24.0.7, >= 25.0.0, < 25.0.4", "25.0.4", false},
		{"org.keycloak.userprofile:22.0.2", "22.0.2", true},
		{"org.keycloak.userprofile:22.0.2", "22.0.3", false},
	}
	for _, tc := range cases {
		r, err := ParseRange(tc.expr)
		if err != nil {
			t.Fatalf("ParseRange(%q): %v", tc.expr, err)
		}
		if got := r.Contains(version.MustParse(tc.ver)); got != tc.want {
			t.Errorf("ParseRange(%q).Contains(%s) = %v, want %v", tc.expr, tc.ver, got, tc.want)
		}
	}
}

func TestParseRangeInvalid(t *testing.T) {
	if _, err := ParseRange("no version here"); err == nil {
		t.Fatal("expected error for garbage range")
	}
}

func TestCVE2026117691Range(t *testing.T) {
	advisory := lookup(t, "CVE-2026-117691")
	if advisory == nil {
		t.Fatal("advisory not loaded")
	}
	cases := map[string]bool{
		"26.4.0": true,
		"26.6.9": true,
		"26.8.1": true,
		"26.8.2": false,
		"26.9.0": false,
		"26.3.9": false,
		"1.0.0":  false,
	}
	for raw, want := range cases {
		got := advisory.Affected(version.MustParse(raw))
		if got != want {
			t.Fatalf("Affected(%s) = %v, want %v (ranges=%v)", raw, got, want, advisory.ParsedRanges())
		}
	}
}

func TestCVE202611800Range(t *testing.T) {
	advisory := lookup(t, "CVE-2026-11800")
	cases := map[string]bool{"26.6.0": true, "26.6.3": true, "26.6.4": false, "26.7.0": false, "26.5.9": true}
	for raw, want := range cases {
		if got := advisory.Affected(version.MustParse(raw)); got != want {
			t.Fatalf("Affected(%s) = %v, want %v (ranges=%v)", raw, got, want, advisory.ParsedRanges())
		}
	}
}

func TestAllAdvisoryRangesParse(t *testing.T) {
	advisories, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, advisory := range advisories {
		unique := map[string]bool{}
		for _, expr := range advisory.Ranges {
			if strings.TrimSpace(expr) != "" {
				unique[strings.TrimSpace(expr)] = true
			}
		}
		if len(advisory.ParsedRanges()) < len(unique) {
			t.Fatalf("%s has unparseable ranges: raw=%v parsed=%v", advisory.CVE, advisory.Ranges, advisory.ParsedRanges())
		}
	}
}
