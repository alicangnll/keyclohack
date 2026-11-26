package components

import (
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/cvedb"
	"github.com/hakanyavuz/keyclohack/internal/model"
)

func newMatchingScanner(t *testing.T, advisories []*cvedb.Advisory) *Scanner {
	t.Helper()
	scanner, err := New(Options{Paths: []string{t.TempDir()}, Advisories: advisories})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return scanner
}

func TestMatchExactCoordinate(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0001",
		GHSA:       "GHSA-test",
		Severity:   "high",
		Score:      7.5,
		Summary:    "Test advisory",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 26.0.6"},
		URL:        "https://example.test/CVE-2099-0001",
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	components := []Component{{
		Group:      "org.keycloak",
		Artifact:   "keycloak-core",
		Version:    "26.0.5",
		Ecosystem:  "maven",
		Origin:     OriginMavenDependencyTree,
		Confidence: model.Certain,
	}}
	findings, warnings := scanner.matchComponents(components)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	finding := findings[0]
	if finding.CVE != "CVE-2099-0001" || finding.GHSA != "GHSA-test" {
		t.Fatalf("finding identity = %+v", finding)
	}
	if finding.Severity != model.High || finding.Score != 7.5 {
		t.Fatalf("severity/score = %v/%v", finding.Severity, finding.Score)
	}
	if finding.Surface != SurfaceDependency {
		t.Fatalf("surface = %q, want %q", finding.Surface, SurfaceDependency)
	}
	if finding.Confidence != model.Certain {
		t.Fatalf("confidence = %q, want certain", finding.Confidence)
	}
	if !strings.Contains(finding.MatchReason, "exact Maven coordinate") {
		t.Fatalf("match reason = %q", finding.MatchReason)
	}
	if finding.MatchedRange != "< 26.0.6" {
		t.Fatalf("matched range = %q", finding.MatchedRange)
	}
	if !strings.Contains(finding.UpgradeHint, ">= 26.0.6") {
		t.Fatalf("upgrade hint = %q", finding.UpgradeHint)
	}
	if len(finding.References) != 1 || finding.References[0] != advisory.URL {
		t.Fatalf("references = %v", finding.References)
	}
	if finding.Component.Coordinate() != "org.keycloak:keycloak-core" {
		t.Fatalf("finding component = %+v", finding.Component)
	}
}

func TestMatchArtifactNameOnly(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0002",
		Severity:   "medium",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 26.0.6"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Artifact:   "keycloak-core",
		Version:    "26.0.5",
		Ecosystem:  "jar",
		Origin:     OriginJarManifest,
		Confidence: model.Firm,
	}})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Confidence != model.Tentative {
		t.Fatalf("name-only match confidence = %q, want tentative", findings[0].Confidence)
	}
	if !strings.Contains(findings[0].MatchReason, "by name only") {
		t.Fatalf("match reason = %q", findings[0].MatchReason)
	}
	if findings[0].Surface != SurfaceComponent {
		t.Fatalf("surface = %q, want %q", findings[0].Surface, SurfaceComponent)
	}
}

func TestMatchDifferingGroupUsesArtifactName(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0003",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 26.0.6"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Group:      "com.example.shaded",
		Artifact:   "keycloak-core",
		Version:    "26.0.5",
		Ecosystem:  "maven",
		Origin:     OriginMavenDependencyTree,
		Confidence: model.Certain,
	}})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Confidence != model.Tentative {
		t.Fatalf("differing-group match confidence = %q, want tentative", findings[0].Confidence)
	}
}

func TestMatchVersionOutsideRange(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0004",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 26.0.6"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "26.0.6",
		Ecosystem: "maven",
		Origin:    OriginMavenDependencyTree,
	}})
	if len(findings) != 0 {
		t.Fatalf("patched version matched: %+v", findings)
	}
}

func TestMatchRequiresAdvisoryComponents(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:    "CVE-2099-0005",
		Ranges: []string{"< 26.0.6"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "26.0.0",
		Ecosystem: "maven",
		Origin:    OriginMavenDependencyTree,
	}})
	if len(findings) != 0 {
		t.Fatalf("advisory without components matched: %+v", findings)
	}
}

func TestMatchUnparseableVersion(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0006",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 26.0.6"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, warnings := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "RELEASE",
		Ecosystem: "maven",
		Origin:    OriginMavenDependencyTree,
	}})
	if len(findings) != 0 {
		t.Fatalf("unparseable version produced findings: %+v", findings)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "unparsable version") {
		t.Fatalf("warnings = %v", warnings)
	}
}

func TestMatchEcosystemGuard(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0007",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 26.0.6"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Artifact:  "keycloak-core",
		Version:   "26.0.5",
		Ecosystem: "npm",
		Origin:    OriginCycloneDX,
	}})
	if len(findings) != 0 {
		t.Fatalf("non-Maven ecosystem matched by artifact name: %+v", findings)
	}
}

func TestMatchMultiRange(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0008",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 22.0.10", ">= 23.0.0, < 24.0.3"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "23.0.1",
		Ecosystem: "maven",
		Origin:    OriginMavenPOM,
	}})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].MatchedRange != ">= 23.0.0, < 24.0.3" {
		t.Fatalf("matched range = %q", findings[0].MatchedRange)
	}
	if findings[0].Surface != SurfaceDependency {
		t.Fatalf("surface = %q", findings[0].Surface)
	}
}

func TestMatchSurfaceContract(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0009",
		Components: []string{"org.keycloak:keycloak-core"},
		Ranges:     []string{"< 2.0.0"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	cases := []struct {
		origin  string
		surface string
	}{
		{OriginMavenDependencyTree, SurfaceDependency},
		{OriginMavenPOM, SurfaceDependency},
		{OriginGradleLockfile, SurfaceDependency},
		{OriginJarPomProperties, SurfaceComponent},
		{OriginJarManifest, SurfaceComponent},
		{OriginJarName, SurfaceComponent},
		{OriginCycloneDX, SurfaceComponent},
		{OriginCycloneDXRoot, SurfaceComponent},
		{OriginOperatorManifest, SurfaceComponent},
	}
	for _, testCase := range cases {
		findings, _ := scanner.matchComponents([]Component{{
			Group:      "org.keycloak",
			Artifact:   "keycloak-core",
			Version:    "1.0.0",
			Ecosystem:  "maven",
			Origin:     testCase.origin,
			Confidence: model.Firm,
		}})
		if len(findings) != 1 {
			t.Fatalf("origin %q: got %d findings", testCase.origin, len(findings))
		}
		surface := findings[0].Surface
		if surface != testCase.surface {
			t.Fatalf("origin %q surface = %q, want %q", testCase.origin, surface, testCase.surface)
		}
		if strings.Contains(surface, "server") || strings.Contains(surface, "active") {
			t.Fatalf("origin %q produced a server/active surface %q", testCase.origin, surface)
		}
	}
}

func TestMatchSeverityFallback(t *testing.T) {
	cases := []struct {
		name     string
		severity string
		score    float64
		want     model.Severity
	}{
		{"explicit", "critical", 0, model.Critical},
		{"moderate alias", "moderate", 0, model.Medium},
		{"cvss fallback", "bogus", 7.5, model.High},
		{"zero", "", 0, model.Info},
	}
	for _, testCase := range cases {
		advisory := &cvedb.Advisory{Severity: testCase.severity, Score: testCase.score}
		if got := severityFromAdvisory(advisory); got != testCase.want {
			t.Fatalf("%s: severity = %v, want %v", testCase.name, got, testCase.want)
		}
	}
	if got := severityFromAdvisory(nil); got != model.Info {
		t.Fatalf("nil advisory severity = %v", got)
	}
}

func TestUpgradeHint(t *testing.T) {
	cases := []struct {
		advisory *cvedb.Advisory
		want     string
	}{
		{&cvedb.Advisory{Ranges: []string{"< 26.0.6"}}, ">= 26.0.6"},
		{&cvedb.Advisory{Ranges: []string{"<= 26.2.5"}}, "> 26.2.5"},
		{&cvedb.Advisory{Ranges: []string{"< 22.0.10", ">= 23.0.0, < 24.0.3"}}, ">= 22.0.10 or >= 24.0.3"},
		{&cvedb.Advisory{Patched: []string{"26.0.6"}}, "patched release: 26.0.6"},
		{&cvedb.Advisory{}, ""},
	}
	for _, testCase := range cases {
		got := upgradeHint(testCase.advisory)
		if testCase.want == "" {
			if got != "" {
				t.Fatalf("upgradeHint = %q, want empty", got)
			}
			continue
		}
		if !strings.Contains(got, testCase.want) {
			t.Fatalf("upgradeHint = %q, want it to contain %q", got, testCase.want)
		}
	}
}

func TestMergeComponentsDeduplicates(t *testing.T) {
	merged := mergeComponents([]Component{
		{Group: "org.keycloak", Artifact: "keycloak-core", Version: "26.0.0", Ecosystem: "maven", Origin: OriginJarName, Sources: []string{"a.jar"}, Confidence: model.Tentative},
		{Group: "org.keycloak", Artifact: "keycloak-core", Version: "26.0.0", Ecosystem: "maven", Origin: OriginJarPomProperties, Sources: []string{"b.jar"}, Confidence: model.Certain},
		{Group: "org.keycloak", Artifact: "keycloak-core", Version: "26.0.1", Ecosystem: "maven", Origin: OriginMavenDependencyTree, Sources: []string{"tree.txt"}, Confidence: model.Certain},
	})
	if len(merged) != 2 {
		t.Fatalf("got %d components, want 2: %v", len(merged), componentCoordinates(merged))
	}
	core := findComponent(t, merged, "org.keycloak:keycloak-core")
	if core.Version != "26.0.0" {
		t.Fatalf("merged component version = %q", core.Version)
	}
	if core.Origin != OriginJarPomProperties || core.Confidence != model.Certain {
		t.Fatalf("merged origin/confidence = %q/%q", core.Origin, core.Confidence)
	}
	if len(core.Sources) != 2 {
		t.Fatalf("merged sources = %v", core.Sources)
	}
}

func TestDedupeFindingsKeepsStrongerConfidence(t *testing.T) {
	findings := dedupeFindings([]Finding{
		{CVE: "CVE-2099-0010", Confidence: model.Tentative, Surface: SurfaceComponent, Component: Component{Group: "org.keycloak", Artifact: "keycloak-core", Version: "1.0.0"}},
		{CVE: "CVE-2099-0010", Confidence: model.Certain, Surface: SurfaceDependency, Component: Component{Group: "org.keycloak", Artifact: "keycloak-core", Version: "1.0.0"}},
	})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Confidence != model.Certain || findings[0].Surface != SurfaceDependency {
		t.Fatalf("dedupe kept %q/%q", findings[0].Confidence, findings[0].Surface)
	}
}

func TestAdvisoryIndexDeduplicatesEntries(t *testing.T) {
	advisory := &cvedb.Advisory{
		CVE:        "CVE-2099-0011",
		Components: []string{"org.keycloak:keycloak-core", "org.keycloak:keycloak-core", "keycloak-core"},
		Ranges:     []string{"< 2.0.0"},
	}
	scanner := newMatchingScanner(t, []*cvedb.Advisory{advisory})
	findings, _ := scanner.matchComponents([]Component{{
		Group:     "org.keycloak",
		Artifact:  "keycloak-core",
		Version:   "1.0.0",
		Ecosystem: "maven",
		Origin:    OriginMavenPOM,
	}})
	if len(findings) != 1 {
		t.Fatalf("got %d findings for duplicate advisory components, want 1", len(findings))
	}
}

func TestReportFinalizeSortsAndCounts(t *testing.T) {
	report := &Report{
		Findings: []Finding{
			{CVE: "CVE-1", Severity: model.Low, Component: Component{Group: "g", Artifact: "a", Version: "1"}},
			{CVE: "CVE-2", Severity: model.Critical, Component: Component{Group: "g", Artifact: "a", Version: "1"}},
			{CVE: "CVE-3", Severity: model.Medium, Component: Component{Group: "g", Artifact: "a", Version: "1"}},
		},
		Components: []Component{{Group: "g", Artifact: "a", Version: "1"}, {Group: "g", Artifact: "a", Version: "1"}},
	}
	report.finalize()
	if len(report.Findings) != 3 || len(report.Components) != 1 {
		t.Fatalf("finalize lengths = %d findings, %d components", len(report.Findings), len(report.Components))
	}
	if report.Findings[0].CVE != "CVE-2" || report.Findings[1].CVE != "CVE-3" || report.Findings[2].CVE != "CVE-1" {
		t.Fatalf("findings not sorted by severity: %v", findingCVEs(report.Findings))
	}
	if report.Stats.Critical != 1 || report.Stats.Medium != 1 || report.Stats.Low != 1 || report.Stats.Findings != 3 {
		t.Fatalf("stats = %+v", report.Stats)
	}
}
