package components

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func sampleReport() *Report {
	return &Report{
		Tool:        "keyclohack",
		Command:     "components",
		GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		SurfaceNote: NoteSurface,
		Inputs: []Input{
			{Path: "pom.xml", Kind: OriginMavenPOM, Status: InputScanned, Components: 2},
			{Path: "broken.json", Kind: "unsupported", Status: InputSkipped},
		},
		Components: []Component{
			{Group: "org.keycloak", Artifact: "keycloak-core", Version: "26.0.0", Ecosystem: "maven", Origin: OriginMavenPOM, Sources: []string{"pom.xml"}, Confidence: model.Firm},
		},
		Findings: []Finding{
			{
				CVE:          "CVE-2099-0001",
				Severity:     model.High,
				Score:        7.5,
				Summary:      "Sample advisory",
				Component:    Component{Group: "org.keycloak", Artifact: "keycloak-core", Version: "26.0.0", Ecosystem: "maven", Origin: OriginMavenPOM, Sources: []string{"pom.xml"}},
				Surface:      SurfaceDependency,
				Confidence:   model.Certain,
				MatchReason:  `exact Maven coordinate org.keycloak:keycloak-core matches advisory component "org.keycloak:keycloak-core"; version 26.0.0 satisfies range "< 26.0.6"`,
				MatchedRange: "< 26.0.6",
				Ranges:       []string{"< 26.0.6"},
				UpgradeHint:  "upgrade to a release matching >= 26.0.6",
				References:   []string{"https://example.test/CVE-2099-0001"},
			},
		},
		Stats: Stats{
			Components:   1,
			Findings:     1,
			High:         1,
			FilesScanned: 1,
			FilesSkipped: 1,
		},
		Warnings: []string{"input.json: malformed fixture"},
	}
}

func TestRenderJSON(t *testing.T) {
	var buffer bytes.Buffer
	if err := Render(sampleReport(), "json", &buffer); err != nil {
		t.Fatalf("Render: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &decoded); err != nil {
		t.Fatalf("rendered JSON is invalid: %v", err)
	}
	note, _ := decoded["surface_note"].(string)
	if !strings.Contains(note, "never active server findings") {
		t.Fatalf("surface_note = %q", note)
	}
	findings, _ := decoded["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings length = %d", len(findings))
	}
	finding, _ := findings[0].(map[string]any)
	if finding["surface"] != SurfaceDependency {
		t.Fatalf("finding surface = %v", finding["surface"])
	}
	if finding["confidence"] != "certain" {
		t.Fatalf("finding confidence = %v", finding["confidence"])
	}
	if reason, _ := finding["match_reason"].(string); reason == "" {
		t.Fatal("finding match_reason is empty")
	}
	if finding["severity"] != "high" {
		t.Fatalf("finding severity = %v", finding["severity"])
	}
}

func TestRenderMarkdown(t *testing.T) {
	var buffer bytes.Buffer
	if err := Render(sampleReport(), "markdown", &buffer); err != nil {
		t.Fatalf("Render: %v", err)
	}
	output := buffer.String()
	for _, want := range []string{
		"# keyclohack components report",
		"## Findings",
		"| Severity | CVE | Component |",
		"| HIGH | CVE-2099-0001 |",
		"Match reason:",
		"Surface: dependency",
		"## Scanned inputs",
		"## Discovered components",
		"## Warnings",
		"never active server findings",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, output)
		}
	}
}

func TestRenderTable(t *testing.T) {
	var buffer bytes.Buffer
	if err := Render(sampleReport(), "table", &buffer); err != nil {
		t.Fatalf("Render: %v", err)
	}
	output := buffer.String()
	for _, want := range []string{
		"keyclohack components",
		"SEVERITY",
		"CVE",
		"COMPONENT",
		"Surface:",
		"HIGH",
		"CVE-2099-0001",
		"org.keycloak:keycloak-core",
		"Warnings:",
		"Note:",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("table output missing %q:\n%s", want, output)
		}
	}
}

func TestRenderEmptyReport(t *testing.T) {
	report := &Report{Tool: "keyclohack", Command: "components", GeneratedAt: time.Now().UTC(), SurfaceNote: NoteSurface}
	for _, format := range []string{"table", "markdown", "json"} {
		var buffer bytes.Buffer
		if err := Render(report, format, &buffer); err != nil {
			t.Fatalf("Render(%s): %v", format, err)
		}
		if buffer.Len() == 0 {
			t.Fatalf("Render(%s) produced no output", format)
		}
	}
	var buffer bytes.Buffer
	if err := Render(report, "table", &buffer); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(buffer.String(), "No vulnerable components found") {
		t.Fatalf("empty table output = %s", buffer.String())
	}
}

func TestRenderErrors(t *testing.T) {
	var buffer bytes.Buffer
	if err := Render(nil, "json", &buffer); err == nil {
		t.Fatal("nil report must fail")
	}
	if err := Render(sampleReport(), "html", &buffer); err == nil {
		t.Fatal("unknown format must fail")
	}
	if err := Render(sampleReport(), "json", nil); err == nil {
		t.Fatal("nil writer must fail")
	}
}

func TestRenderFormatAliases(t *testing.T) {
	for _, format := range []string{"", "table", "text", "console"} {
		var buffer bytes.Buffer
		if err := Render(sampleReport(), format, &buffer); err != nil {
			t.Fatalf("Render(%q): %v", format, err)
		}
	}
	var buffer bytes.Buffer
	if err := Render(sampleReport(), "md", &buffer); err != nil {
		t.Fatalf("Render(md): %v", err)
	}
	if !strings.Contains(buffer.String(), "# keyclohack components report") {
		t.Fatal("md alias did not render markdown")
	}
}

func TestSortedFindingsBySeverity(t *testing.T) {
	findings := []Finding{
		{CVE: "CVE-3", Severity: model.Low},
		{CVE: "CVE-1", Severity: model.Critical},
		{CVE: "CVE-2", Severity: model.Critical},
	}
	sorted := sortedFindingsBySeverity(findings)
	if sorted[0].CVE != "CVE-1" || sorted[1].CVE != "CVE-2" || sorted[2].CVE != "CVE-3" {
		t.Fatalf("sorted = %v", findingCVEs(sorted))
	}
	if findings[0].CVE != "CVE-3" {
		t.Fatal("sortedFindingsBySeverity must not modify its input")
	}
}

func TestMarkdownCellEscapesPipes(t *testing.T) {
	if got := markdownCell("a|b\nc"); got != `a\|b c` {
		t.Fatalf("markdownCell = %q", got)
	}
}

func TestTruncateCell(t *testing.T) {
	if got := truncateCell("short", 10); got != "short" {
		t.Fatalf("truncateCell = %q", got)
	}
	if got := truncateCell(strings.Repeat("x", 20), 10); !strings.HasSuffix(got, "...") {
		t.Fatalf("truncateCell = %q", got)
	}
}
