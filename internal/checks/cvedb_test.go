package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/version"
)

func cveFinding(t *testing.T, raw string, cve string) *findingResult {
	t.Helper()
	tc := testChecksContext(t, "https://keycloak.example.test")
	v, err := version.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	tc.Target.SetVersion(v, "test")
	findings, err := (&cveDatabase{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		if finding.HasCVE(cve) {
			return &findingResult{evidence: finding.Evidence, impact: finding.Impact, extracted: finding.Extracted}
		}
	}
	return nil
}

type findingResult struct {
	evidence  string
	impact    string
	extracted map[string]string
}

func TestCVE202514778DoesNotMatchLegacyVersion(t *testing.T) {
	if got := cveFinding(t, "19.0.3", "CVE-2025-14778"); got != nil {
		t.Fatalf("CVE-2025-14778 incorrectly matched 19.0.3: %+v", got)
	}
}

func TestVersionBasedFindingCarriesAccessAndExploitability(t *testing.T) {
	got := cveFinding(t, "26.0.0", "CVE-2025-14778")
	if got == nil {
		t.Fatal("CVE-2025-14778 should match 26.0.0")
	}
	if got.extracted["required_access"] != "user" {
		t.Fatalf("required_access = %q", got.extracted["required_access"])
	}
	if got.extracted["exploitability"] != "version" {
		t.Fatalf("exploitability = %q", got.extracted["exploitability"])
	}
	if !strings.Contains(got.evidence, "required_access=user") ||
		!strings.Contains(got.evidence, "exploitability=version") {
		t.Fatalf("evidence missing enrichment: %q", got.evidence)
	}
	if !strings.Contains(strings.ToLower(got.impact), "horizontal") &&
		!strings.Contains(strings.ToLower(got.impact), "low-privileged") {
		t.Fatalf("impact was not enriched from the CVE description: %q", got.impact)
	}
}
