package cmd

import "testing"

func TestCVEIDPattern(t *testing.T) {
	for _, value := range []string{"CVE-2023-0105", "CVE-2026-114938", "cve-2024-11736"} {
		if !cveIDPattern.MatchString(value) {
			t.Fatalf("%q should be valid", value)
		}
	}
	for _, value := range []string{"CVE-2023", "2023-0105", "CVE-23-0105", ""} {
		if cveIDPattern.MatchString(value) {
			t.Fatalf("%q should be invalid", value)
		}
	}
}

func TestUniqueStrings(t *testing.T) {
	got := uniqueStrings([]string{"a", "b", "a", "c", "b"})
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("uniqueStrings = %v", got)
	}
}
