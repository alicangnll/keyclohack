package components

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// TestRealAdvisoryDatabaseMatches scans the Maven fixture with the embedded
// advisory database and checks the end-to-end correlation.
func TestRealAdvisoryDatabaseMatches(t *testing.T) {
	scanner, err := New(Options{Paths: []string{filepath.Join("testdata", "maven", "dependency-tree.txt")}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected findings for keycloak-services 26.0.0")
	}
	if !findingWithCVE(report.Findings, "CVE-2026-18963") {
		t.Fatalf("expected CVE-2026-18963 (keycloak-services >=26.0.0,<26.4.15); got %v", findingCVEs(report.Findings))
	}
	for _, finding := range report.Findings {
		if finding.Surface != SurfaceDependency {
			t.Fatalf("dependency tree finding %s surface = %q, want dependency", finding.CVE, finding.Surface)
		}
		if finding.Confidence != model.Certain {
			t.Fatalf("dependency tree finding %s confidence = %q, want certain", finding.CVE, finding.Confidence)
		}
		if !strings.HasPrefix(finding.Component.Coordinate(), "org.keycloak:") {
			t.Fatalf("unexpected finding component %q", finding.Component.Coordinate())
		}
	}
	if report.Stats.High+report.Stats.Critical == 0 {
		t.Fatalf("expected at least one high/critical finding, got %+v", report.Stats)
	}
}

// TestRealAdvisoryVersionBoundary checks that a patched version no longer
// matches the advisory it fixes.
func TestRealAdvisoryVersionBoundary(t *testing.T) {
	scanner, err := New(Options{Paths: []string{t.TempDir()}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	vulnerable, warnings := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "26.0.5",
		Ecosystem: "maven",
		Origin:    OriginMavenDependencyTree,
	}})
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if !findingWithCVE(vulnerable, "CVE-2024-10039") {
		t.Fatalf("CVE-2024-10039 expected for keycloak-core 26.0.5; got %v", findingCVEs(vulnerable))
	}
	patched, _ := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "26.0.6",
		Ecosystem: "maven",
		Origin:    OriginMavenDependencyTree,
	}})
	if findingWithCVE(patched, "CVE-2024-10039") {
		t.Fatalf("CVE-2024-10039 must not match keycloak-core 26.0.6; got %v", findingCVEs(patched))
	}
}

// TestRealAdvisoryDatabaseHasComponentAdvisories guards the assumption that the
// embedded database still carries component metadata for Keycloak modules.
func TestRealAdvisoryDatabaseHasComponentAdvisories(t *testing.T) {
	scanner, err := New(Options{Paths: []string{t.TempDir()}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	components := []Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-services",
		Version:   "26.0.0",
		Ecosystem: "maven",
		Origin:    OriginMavenDependencyTree,
	}}
	candidates := scanner.index.candidates(components[0])
	if len(candidates) == 0 {
		t.Fatal("no advisory components indexed for org.keycloak:keycloak-services")
	}
	if len(candidates) < 30 {
		t.Fatalf("only %d advisory candidates for keycloak-services; the embedded database looks incomplete", len(candidates))
	}
}
