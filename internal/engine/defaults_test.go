package engine

import (
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func TestApplyFindingDefaultsAddsImpactAndCVEs(t *testing.T) {
	finding := &model.Finding{
		ID:       "core-cve-2026-18963-reset",
		Name:     "CVE-2026-18963 reset chain",
		Module:   "core-cve-2026-18963",
		Category: "cve",
		Severity: model.Critical,
	}
	applyFindingDefaults(finding)
	if finding.Impact == "" {
		t.Fatal("impact was not filled")
	}
	if len(finding.CVEs) != 1 || finding.CVEs[0] != "CVE-2026-18963" {
		t.Fatalf("cves = %v, want CVE-2026-18963", finding.CVEs)
	}
	if err := finding.Validate(); err != nil {
		t.Fatalf("filled finding should validate: %v", err)
	}
}

func TestFindingValidationRequiresImpactAndCVEsForCVE(t *testing.T) {
	noImpact := &model.Finding{ID: "x", Name: "x", Module: "m"}
	if err := noImpact.Validate(); err == nil {
		t.Fatal("finding without impact should fail validation")
	}
	noCVE := &model.Finding{
		ID: "x", Name: "x", Module: "m", Category: "cve",
		Impact: "impact",
	}
	if err := noCVE.Validate(); err == nil {
		t.Fatal("CVE-scoped finding without CVE identifier should fail validation")
	}
}

func TestApplyFindingDefaultsCategoryImpact(t *testing.T) {
	finding := &model.Finding{ID: "x", Name: "x", Module: "m", Category: "open-redirect"}
	applyFindingDefaults(finding)
	if finding.Impact == "" {
		t.Fatal("category impact fallback empty")
	}
}
