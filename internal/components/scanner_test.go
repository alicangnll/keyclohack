package components

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// validSurface reports whether a finding surface is one of the two allowed
// local surfaces.
func validSurface(surface string) bool {
	return surface == SurfaceDependency || surface == SurfaceComponent
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without inputs must fail")
	}
	if _, err := New(Options{Paths: []string{filepath.Join(t.TempDir(), "missing")}}); err == nil {
		t.Fatal("New with a missing path must fail")
	}
	if _, err := New(Options{OperatorManifest: filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("New with a missing operator manifest must fail")
	}
	if _, err := New(Options{OperatorManifest: t.TempDir()}); err == nil {
		t.Fatal("New with a directory as operator manifest must fail")
	}
	if _, err := New(Options{Paths: []string{t.TempDir()}}); err != nil {
		t.Fatalf("New with an existing empty directory failed: %v", err)
	}
}

func TestScanFixtureDirectory(t *testing.T) {
	scanner, err := New(Options{Paths: []string{"testdata"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(report.Components) < 10 {
		t.Fatalf("got %d components, want at least 10", len(report.Components))
	}
	for _, coordinate := range []string{
		"org.keycloak:keycloak-services",
		"org.keycloak:keycloak-core",
		"org.keycloak:keycloak-common",
		"org.keycloak:keycloak-saml-core",
	} {
		if !hasComponent(report.Components, coordinate) {
			t.Fatalf("fixture scan did not discover %s", coordinate)
		}
	}
	if len(report.Findings) == 0 {
		t.Fatal("fixture scan produced no findings against the embedded advisory database")
	}
	for _, finding := range report.Findings {
		if !validSurface(finding.Surface) {
			t.Fatalf("finding %s has invalid surface %q", finding.CVE, finding.Surface)
		}
		if finding.Confidence == "" {
			t.Fatalf("finding %s has no confidence", finding.CVE)
		}
		if strings.TrimSpace(finding.MatchReason) == "" {
			t.Fatalf("finding %s has no match reason", finding.CVE)
		}
		if finding.Severity.String() == "unknown" {
			t.Fatalf("finding %s has an unknown severity", finding.CVE)
		}
	}
	if !findingWithCVE(report.Findings, "CVE-2026-18963") {
		t.Fatalf("expected CVE-2026-18963 for keycloak-services 26.0.0 fixtures; findings: %v", findingCVEs(report.Findings))
	}
	if report.Stats.Findings != len(report.Findings) || report.Stats.Components != len(report.Components) {
		t.Fatalf("stats mismatch: %+v", report.Stats)
	}
	if report.Stats.Critical+report.Stats.High+report.Stats.Medium+report.Stats.Low+report.Stats.Info != len(report.Findings) {
		t.Fatalf("severity stats do not add up: %+v", report.Stats)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected warnings for malformed fixture files")
	}
	if len(report.Inputs) == 0 {
		t.Fatal("expected scanned inputs to be recorded")
	}
	kinds := make(map[string]bool)
	for _, input := range report.Inputs {
		kinds[input.Kind] = true
		if input.Path == "" || input.Status == "" {
			t.Fatalf("incomplete input record: %+v", input)
		}
	}
	for _, want := range []string{OriginMavenPOM, OriginMavenDependencyTree, OriginGradleLockfile, OriginCycloneDX, OriginOperatorManifest} {
		if !kinds[want] {
			t.Fatalf("input kind %q missing; got %v", want, kinds)
		}
	}
	if report.Stats.FilesScanned < 5 {
		t.Fatalf("FilesScanned = %d, want at least 5", report.Stats.FilesScanned)
	}
}

func TestScanOperatorManifestExplicit(t *testing.T) {
	scanner, err := New(Options{OperatorManifest: filepath.Join("testdata", "operator", "keycloak.yaml")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.KeycloakVersion != "26.2.0" {
		t.Fatalf("KeycloakVersion = %q, want 26.2.0", report.KeycloakVersion)
	}
	if len(report.Components) != 2 {
		t.Fatalf("got %d components, want 2: %v", len(report.Components), componentCoordinates(report.Components))
	}
	if len(report.Findings) == 0 {
		t.Fatal("operator manifest version did not match any advisory")
	}
	for _, finding := range report.Findings {
		if finding.Surface != SurfaceComponent {
			t.Fatalf("operator finding surface = %q, want %q", finding.Surface, SurfaceComponent)
		}
		if finding.Confidence != model.Firm {
			t.Fatalf("operator finding confidence = %q, want firm", finding.Confidence)
		}
		if !strings.Contains(finding.MatchReason, "exact Maven coordinate") {
			t.Fatalf("operator finding match reason = %q", finding.MatchReason)
		}
		if !strings.Contains(finding.Component.Note, "Operator") && !strings.Contains(finding.Component.Origin, "operator") {
			t.Fatalf("operator finding does not mention the operator manifest: %+v", finding.Component)
		}
	}
	if !strings.Contains(report.SurfaceNote, "never active server findings") {
		t.Fatalf("surface note = %q", report.SurfaceNote)
	}
}

func TestScanIncludeTestsOption(t *testing.T) {
	path := filepath.Join("testdata", "maven", "dependency-tree.txt")
	withoutTests, err := New(Options{Paths: []string{path}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := withoutTests.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if hasComponent(report.Components, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-scoped dependency must be excluded by default")
	}
	withTests, err := New(Options{Paths: []string{path}, IncludeTests: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err = withTests.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !hasComponent(report.Components, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-scoped dependency must be included with IncludeTests")
	}
}

func TestScanGarbageDirectoryNoPanic(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "garbage.json", "{not json")
	writeTestFile(t, dir, "garbage.lockfile", "!!! not a lockfile !!!")
	writeTestFile(t, dir, "garbage.jar", "not a zip archive")
	writeTestFile(t, dir, "garbage.yaml", "{{{{: [")
	writeTestFile(t, dir, "notes.txt", "random notes")
	writeTestFile(t, dir, "random.bin", "\x00\x01\x02\x03")
	writeTestFile(t, filepath.Join(dir, "nested"), "MANIFEST.MF", "not a manifest")
	scanner, err := New(Options{Paths: []string{dir}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report == nil {
		t.Fatal("nil report")
	}
	if len(report.Components) != 0 {
		t.Fatalf("garbage produced components: %v", componentCoordinates(report.Components))
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected warnings for malformed files")
	}
	if report.Stats.FilesScanned == 0 {
		t.Fatal("expected at least one recognised malformed file to be counted as scanned")
	}
}

func TestScanExplicitUnsupportedFile(t *testing.T) {
	dir := t.TempDir()
	path := writeTestFile(t, dir, "artifact.bin", "\x00\x01\x02\x03")
	scanner, err := New(Options{Paths: []string{path}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(report.Components) != 0 || len(report.Findings) != 0 {
		t.Fatalf("unsupported file produced results: %+v", report.Components)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected a warning for an unsupported input type")
	}
	if len(report.Inputs) != 1 || report.Inputs[0].Status != InputSkipped {
		t.Fatalf("input record = %+v", report.Inputs)
	}
}

func TestScanEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	scanner, err := New(Options{Paths: []string{dir}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(report.Components) != 0 || len(report.Findings) != 0 {
		t.Fatal("empty directory produced results")
	}
	if report.Components == nil || report.Findings == nil || report.Inputs == nil {
		t.Fatal("empty report slices must be non-nil for stable JSON output")
	}
}

func TestScanMaxFileBytes(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "tree.txt", strings.Repeat("org.keycloak:keycloak-core:jar:26.0.0:compile\n", 20))
	scanner, err := New(Options{Paths: []string{dir}, MaxFileBytes: 16})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.Stats.FilesSkipped == 0 {
		t.Fatal("oversized file was not skipped")
	}
	if len(report.Components) != 0 {
		t.Fatalf("oversized file produced components: %v", componentCoordinates(report.Components))
	}
}

func TestScanMavenTreeByName(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "mvn-dependency-tree.txt", strings.Join([]string{
		"[INFO] +- org.keycloak:keycloak-services:jar:26.0.0:compile",
		"[INFO] \\- org.keycloak:keycloak-core:jar:26.0.0:compile",
		"",
	}, "\n"))
	scanner, err := New(Options{Paths: []string{dir}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !hasComponent(report.Components, "org.keycloak:keycloak-services") {
		t.Fatalf("dependency tree text file was not parsed: %v", componentCoordinates(report.Components))
	}
}

func TestScanWritesOperatorInput(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "keycloak-cr.yaml", strings.Join([]string{
		"apiVersion: k8s.keycloak.org/v2alpha1",
		"kind: Keycloak",
		"spec:",
		"  image: quay.io/keycloak/keycloak:26.0.5",
		"",
	}, "\n"))
	scanner, err := New(Options{Paths: []string{dir}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	report, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.KeycloakVersion != "26.0.5" {
		t.Fatalf("KeycloakVersion = %q, want 26.0.5", report.KeycloakVersion)
	}
	if !hasComponent(report.Components, "org.keycloak:keycloak-quarkus-dist") {
		t.Fatalf("operator manifest was not auto-detected: %v", componentCoordinates(report.Components))
	}
}

func TestScanMissingDirectoryFails(t *testing.T) {
	scanner, err := New(Options{Paths: []string{t.TempDir()}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Remove the directory after New validated it to simulate a race.
	dir := t.TempDir()
	scanner, err = New(Options{Paths: []string{dir}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	if _, err := scanner.Scan(); err == nil {
		t.Fatal("Scan on a removed top-level path must fail")
	}
}

// findingWithCVE reports whether findings contain cve.
func findingWithCVE(findings []Finding, cve string) bool {
	for _, finding := range findings {
		if strings.EqualFold(finding.CVE, cve) {
			return true
		}
	}
	return false
}

// findingCVEs lists finding CVEs for failure messages.
func findingCVEs(findings []Finding) []string {
	out := make([]string, 0, len(findings))
	for _, finding := range findings {
		out = append(out, finding.CVE+"@"+finding.Component.Version)
	}
	return out
}
