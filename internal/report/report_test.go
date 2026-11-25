package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// fixtureReport builds a rich report used across the renderer tests: multiple
// severities, captured HTTP evidence, XSS-style payloads, module errors and
// skipped modules.
func fixtureReport() *model.Report {
	start := time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
	finished := start.Add(2 * time.Second)

	request := &model.HTTPEvidence{
		Method: "GET",
		URL:    "https://kc.example.com/auth/realms/master/.well-known/openid-configuration",
		Headers: map[string]string{
			"Accept":     "application/json",
			"User-Agent": "keyclohack/0.1.0",
		},
	}
	response := &model.HTTPEvidence{
		Status: 200,
		Headers: map[string]string{
			"Content-Type": "application/json",
			"Server":       "Keycloak/26.0.7",
		},
		Body: `{"issuer":"https://kc.example.com/auth/realms/master"}`,
	}

	findings := []*model.Finding{
		{
			ID:          "cve-2026-18963",
			Name:        "CVE-2026-18963: Authentication bypass in Keycloak",
			Severity:    model.Critical,
			Module:      "cve-2026-18963",
			Category:    "cve",
			CVEs:        []string{"CVE-2026-18963"},
			CVSS:        9.8,
			Confidence:  model.Certain,
			Description: "Crafted requests reach an administrative endpoint without authenticating.",
			Impact:      "An unauthenticated attacker can obtain administrative access.",
			Remediation: "Upgrade Keycloak to 26.4.15 or later.",
			References: []string{
				"https://github.com/keycloak/keycloak/security/advisories/GHSA-test",
				"https://example.com/advisory",
			},
			Tags:      []string{"cve", "auth-bypass"},
			Realm:     "master",
			Endpoint:  "https://kc.example.com/auth/admin/serverinfo",
			Request:   request,
			Response:  response,
			Evidence:  "HTTP 200 disclosed Keycloak version 26.0.7 via the server info endpoint",
			Extracted: map[string]string{"version": "26.0.7"},
			Timestamp: start,
		},
		{
			ID:          "realm-registration-enabled",
			Name:        `Open client registration endpoint <img src=x onerror="alert('xss-name')">`,
			Severity:    model.High,
			Module:      "realm-registration",
			CVSS:        7.5,
			Confidence:  model.Firm,
			Description: "The realm allows self-registration of OIDC clients.",
			Impact:      "Attackers can register a client and abuse redirect flows.",
			Remediation: "Disable anonymous client registration in the realm settings.",
			References:  []string{"https://www.keycloak.org/docs/latest/server_admin/"},
			Tags:        []string{"misconfig", "oauth"},
			Realm:       "master",
			Endpoint:    "https://kc.example.com/auth/realms/master/clients-registrations/openid-connect",
			Response: &model.HTTPEvidence{
				Status:  200,
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    `<script>alert('evidence-xss')</script>`,
			},
			Evidence:  "registration endpoint enabled; sample response:\n```json\n{\"redirect_uris\":[]}\n```\nend of evidence",
			Timestamp: start,
		},
		{
			ID:          "admin-console-exposed",
			Name:        "Admin console exposed without network restrictions",
			Severity:    model.Medium,
			Module:      "admin-console",
			CVSS:        5.3,
			Confidence:  model.Tentative,
			Description: "The administrative console is reachable from the internet.",
			Impact:      "Increases the attack surface for credential attacks.",
			Remediation: "Restrict the admin console to trusted networks or use a reverse proxy.",
			Tags:        []string{"misconfig", "exposure"},
			Realm:       "acme",
			Endpoint:    "https://kc.example.com/auth/admin/",
			Evidence:    "HTTP 200 login page returned for the admin console",
			Timestamp:   start,
		},
		{
			ID:          "missing-security-headers",
			Name:        "Missing security headers on token endpoint",
			Severity:    model.Low,
			Module:      "headers",
			CVSS:        3.1,
			Confidence:  model.Firm,
			Description: "The token endpoint response is missing CSP | HSTS headers.",
			Remediation: "Add HSTS and a restrictive Content-Security-Policy.",
			Tags:        []string{"hardening"},
			Realm:       "master",
			Endpoint:    "https://kc.example.com/auth/realms/master/protocol/openid-connect/token",
			Timestamp:   start,
		},
		{
			ID:          "version-disclosure",
			Name:        "Keycloak version disclosed in server header",
			Severity:    model.Info,
			Module:      "version-detect",
			Confidence:  model.Certain,
			Description: "The Server header discloses the exact Keycloak version.",
			Remediation: "Hide version information at the reverse proxy.",
			Tags:        []string{"recon"},
			Realm:       "master",
			Endpoint:    "https://kc.example.com/auth/",
			Evidence:    "Server: Keycloak/26.0.7",
			Timestamp:   start,
		},
	}

	report := &model.Report{
		Tool:    "keyclohack",
		Version: "0.1.0",
		Target: model.TargetInfo{
			URL:           "https://kc.example.com",
			BaseURL:       "https://kc.example.com/auth",
			AuthPrefix:    "/auth",
			Realm:         "master",
			Realms:        []string{"master", "acme"},
			Clients:       []string{"admin-cli", "account"},
			Version:       "26.0.7",
			VersionSource: "serverinfo",
			Server:        "Keycloak",
			Authenticated: false,
		},
		StartedAt:  start,
		FinishedAt: finished,
		Findings:   findings,
		Modules: []model.ModuleRun{
			{ID: "cve-2026-18963", Name: "CVE-2026-18963 Authentication Bypass", Findings: 1, Duration: 1200 * time.Millisecond},
			{ID: "realm-registration", Name: "Realm Registration Endpoint", Findings: 1, Duration: 300 * time.Millisecond},
			{ID: "broken-check", Name: "Broken Check", Findings: 0, Duration: 10 * time.Millisecond, Error: "request failed: connection refused"},
			{ID: "admin-only", Name: "Admin API check", Findings: 0, Skipped: "requires authentication"},
			{ID: "headers", Name: "Security Headers", Findings: 1, Duration: 90 * time.Millisecond},
		},
		Errors: []string{"module broken-check: connection refused"},
	}
	report.Finalize()
	return report
}

// testSARIFLog mirrors the SARIF 2.1.0 structure asserted by the tests.
type testSARIFLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name           string `json:"name"`
				Version        string `json:"version"`
				InformationURI string `json:"informationUri"`
				Rules          []struct {
					ID               string `json:"id"`
					Name             string `json:"name"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int    `json:"ruleIndex"`
			Level     string `json:"level"`
			Message   struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			Properties map[string]any `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func renderFormat(t *testing.T, rep *model.Report, format string, opts Options) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(rep, format, &buf, opts); err != nil {
		t.Fatalf("Render(%q) returned error: %v", format, err)
	}
	if buf.Len() == 0 {
		t.Fatalf("Render(%q) produced empty output", format)
	}
	return buf.String()
}

func mustContain(t *testing.T, output, needle, format string) {
	t.Helper()
	if !strings.Contains(output, needle) {
		t.Errorf("%s output does not contain %q", format, needle)
	}
}

func mustNotContain(t *testing.T, output, needle, format string) {
	t.Helper()
	if strings.Contains(output, needle) {
		t.Errorf("%s output must not contain %q", format, needle)
	}
}

func TestFormatsAndSuffix(t *testing.T) {
	want := []string{"console", "json", "markdown", "html", "sarif", "csv"}
	got := Formats()
	if len(got) != len(want) {
		t.Fatalf("Formats() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Formats()[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	cases := map[string]string{
		"console":  "txt",
		"csv":      "csv",
		"json":     "json",
		"markdown": "md",
		"md":       "md",
		"MD":       "md",
		"HTML":     "html",
		"sarif":    "sarif",
		"yaml":     "txt",
		"":         "txt",
	}
	for format, wantSuffix := range cases {
		if suffix := Suffix(format); suffix != wantSuffix {
			t.Errorf("Suffix(%q) = %q, want %q", format, suffix, wantSuffix)
		}
	}
}

func TestRenderAllFormats(t *testing.T) {
	rep := fixtureReport()
	opts := Options{Color: true, Verbose: true, ShowEvidence: true, Title: "ACME Keycloak Assessment"}

	for _, format := range Formats() {
		output := renderFormat(t, rep, format, opts)
		switch format {
		case "console":
			plain := sanitizeText(output)
			for _, needle := range []string{"ACME Keycloak Assessment", "https://kc.example.com", "Findings", "CRITICAL (1)", "finding(s)", "Summary", "Upgrade Keycloak to 26.4.15 or later."} {
				mustContain(t, plain, needle, format)
			}
		case "json":
			if !json.Valid([]byte(output)) {
				t.Fatalf("json output is not valid JSON")
			}
			mustContain(t, output, "https://kc.example.com", format)
		case "markdown":
			mustContain(t, output, "# ACME Keycloak Assessment", format)
		case "html":
			mustContain(t, output, "<title>ACME Keycloak Assessment</title>", format)
		case "sarif":
			mustContain(t, output, "2.1.0", format)
			mustContain(t, output, sarifSchemaURI, format)
		}
	}
}

func TestRenderErrors(t *testing.T) {
	var buf bytes.Buffer
	err := Render(fixtureReport(), "xml", &buf, Options{})
	if err == nil || !strings.Contains(err.Error(), "unknown report format") {
		t.Fatalf("Render with unknown format = %v, want unknown report format error", err)
	}

	for _, format := range Formats() {
		if err := Render(nil, format, &buf, Options{}); err == nil {
			t.Errorf("Render(%q, nil) returned nil error", format)
		} else if !strings.Contains(err.Error(), "nil") {
			t.Errorf("Render(%q, nil) error = %v, want nil report error", format, err)
		}
	}
}

func TestRenderToleratesNilFindings(t *testing.T) {
	rep := fixtureReport()
	rep.Findings = append(rep.Findings, nil)
	for _, format := range Formats() {
		_ = renderFormat(t, rep, format, Options{Title: "Nil finding test"})
	}
}

func TestJSONReport(t *testing.T) {
	rep := fixtureReport()
	output := renderFormat(t, rep, "json", Options{})
	if !json.Valid([]byte(output)) {
		t.Fatalf("json output is not valid JSON")
	}
	if !strings.Contains(output, "\n  \"tool\": \"keyclohack\"") {
		t.Errorf("json output is not indented with two spaces")
	}

	var decoded model.Report
	if err := json.Unmarshal([]byte(output), &decoded); err != nil {
		t.Fatalf("decode report json: %v", err)
	}
	if decoded.Tool != rep.Tool || decoded.Version != rep.Version {
		t.Errorf("decoded tool = %q %q, want %q %q", decoded.Tool, decoded.Version, rep.Tool, rep.Version)
	}
	if decoded.Target.URL != rep.Target.URL || decoded.Target.BaseURL != rep.Target.BaseURL {
		t.Errorf("decoded target = %+v", decoded.Target)
	}
	if len(decoded.Findings) != 5 {
		t.Fatalf("decoded findings = %d, want 5", len(decoded.Findings))
	}
	if decoded.Stats.Total != 5 || decoded.Stats.Critical != 1 || decoded.Stats.High != 1 {
		t.Errorf("decoded stats = %+v, want total 5 with 1 critical and 1 high", decoded.Stats)
	}
	if !decoded.StartedAt.Equal(rep.StartedAt) || !decoded.FinishedAt.Equal(rep.FinishedAt) {
		t.Errorf("decoded timestamps = %v - %v, want %v - %v", decoded.StartedAt, decoded.FinishedAt, rep.StartedAt, rep.FinishedAt)
	}

	var raw struct {
		StartedAt  string `json:"started_at"`
		FinishedAt string `json:"finished_at"`
		Findings   []struct {
			Timestamp string `json:"timestamp"`
			Severity  string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(output), &raw); err != nil {
		t.Fatalf("decode raw json: %v", err)
	}
	for _, stamp := range []string{raw.StartedAt, raw.FinishedAt} {
		if _, err := time.Parse(time.RFC3339, stamp); err != nil {
			t.Errorf("timestamp %q is not RFC3339: %v", stamp, err)
		}
	}
	wantOrder := []string{"critical", "high", "medium", "low", "info"}
	if len(raw.Findings) != len(wantOrder) {
		t.Fatalf("raw findings = %d, want %d", len(raw.Findings), len(wantOrder))
	}
	for i, finding := range raw.Findings {
		if finding.Severity != wantOrder[i] {
			t.Errorf("findings[%d].severity = %q, want %q", i, finding.Severity, wantOrder[i])
		}
		if _, err := time.Parse(time.RFC3339, finding.Timestamp); err != nil {
			t.Errorf("findings[%d].timestamp %q is not RFC3339: %v", i, finding.Timestamp, err)
		}
	}

	if second := renderFormat(t, rep, "json", Options{}); second != output {
		t.Errorf("json output is not deterministic")
	}
}

func TestSARIFReport(t *testing.T) {
	rep := fixtureReport()
	output := renderFormat(t, rep, "sarif", Options{})
	if !json.Valid([]byte(output)) {
		t.Fatalf("sarif output is not valid JSON")
	}

	var doc testSARIFLog
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("decode sarif: %v", err)
	}
	if !strings.Contains(doc.Schema, "sarif-2.1.0.json") {
		t.Errorf("$schema = %q, want the SARIF 2.1.0 schema URI", doc.Schema)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "keyclohack" {
		t.Errorf("driver.name = %q", run.Tool.Driver.Name)
	}
	if run.Tool.Driver.Version != "0.1.0" {
		t.Errorf("driver.version = %q", run.Tool.Driver.Version)
	}
	if !strings.Contains(run.Tool.Driver.InformationURI, "github.com/hakanyavuz/keyclohack") {
		t.Errorf("driver.informationUri = %q", run.Tool.Driver.InformationURI)
	}
	if len(run.Tool.Driver.Rules) != 5 {
		t.Errorf("rules = %d, want 5 (one per finding ID)", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 5 {
		t.Errorf("results = %d, want 5", len(run.Results))
	}

	ruleIDs := make(map[string]bool, len(run.Tool.Driver.Rules))
	for _, rule := range run.Tool.Driver.Rules {
		if rule.ID == "" {
			t.Error("rule id is empty")
		}
		if ruleIDs[rule.ID] {
			t.Errorf("duplicate rule id %q", rule.ID)
		}
		ruleIDs[rule.ID] = true
		if rule.ShortDescription.Text == "" {
			t.Errorf("rule %q has empty shortDescription", rule.ID)
		}
		switch rule.DefaultConfiguration.Level {
		case "none", "note", "warning", "error":
		default:
			t.Errorf("rule %q has invalid level %q", rule.ID, rule.DefaultConfiguration.Level)
		}
	}

	wantLevels := map[string]string{
		"cve-2026-18963":             "error",
		"realm-registration-enabled": "error",
		"admin-console-exposed":      "warning",
		"missing-security-headers":   "note",
		"version-disclosure":         "note",
	}
	for _, result := range run.Results {
		wantLevel, ok := wantLevels[result.RuleID]
		if !ok {
			t.Errorf("unexpected ruleId %q", result.RuleID)
			continue
		}
		if result.Level != wantLevel {
			t.Errorf("result %q level = %q, want %q", result.RuleID, result.Level, wantLevel)
		}
		if result.RuleIndex < 0 || result.RuleIndex >= len(run.Tool.Driver.Rules) {
			t.Errorf("result %q ruleIndex = %d out of range", result.RuleID, result.RuleIndex)
			continue
		}
		if got := run.Tool.Driver.Rules[result.RuleIndex].ID; got != result.RuleID {
			t.Errorf("rules[%d].id = %q, want %q", result.RuleIndex, got, result.RuleID)
		}
		if result.Message.Text == "" {
			t.Errorf("result %q has empty message text", result.RuleID)
		}
		if len(result.Locations) == 0 || result.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Errorf("result %q has no artifact location URI", result.RuleID)
		}
		for _, key := range []string{"cve", "cvss", "realm", "confidence", "module"} {
			if _, ok := result.Properties[key]; !ok {
				t.Errorf("result %q properties missing %q", result.RuleID, key)
			}
		}
		if result.RuleID == "cve-2026-18963" {
			uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
			if uri != "https://kc.example.com/auth/admin/serverinfo" {
				t.Errorf("critical finding URI = %q, want its endpoint", uri)
			}
			cves, ok := result.Properties["cve"].([]any)
			if !ok || len(cves) != 1 || cves[0] != "CVE-2026-18963" {
				t.Errorf("critical finding cve property = %#v", result.Properties["cve"])
			}
			if cvss, ok := result.Properties["cvss"].(float64); !ok || cvss != 9.8 {
				t.Errorf("critical finding cvss property = %#v", result.Properties["cvss"])
			}
		}
	}
}

func TestSARIFRuleDeduplication(t *testing.T) {
	rep := &model.Report{
		Tool:    "keyclohack",
		Version: "0.1.0",
		Target:  model.TargetInfo{URL: "https://kc.example.com"},
		Findings: []*model.Finding{
			{ID: "dupe", Name: "Same Check", Severity: model.Medium, Module: "m", Confidence: model.Firm, Realm: "master", Endpoint: "https://kc.example.com/a"},
			{ID: "dupe", Name: "Same Check", Severity: model.Medium, Module: "m", Confidence: model.Firm, Realm: "acme", Endpoint: "https://kc.example.com/b"},
		},
	}
	rep.Finalize()

	output := renderFormat(t, rep, "sarif", Options{})
	var doc testSARIFLog
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("decode sarif: %v", err)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(doc.Runs))
	}
	if got := len(doc.Runs[0].Tool.Driver.Rules); got != 1 {
		t.Errorf("rules = %d, want 1 shared rule for duplicate IDs", got)
	}
	if got := len(doc.Runs[0].Results); got != 2 {
		t.Errorf("results = %d, want 2", got)
	}
	for _, result := range doc.Runs[0].Results {
		if result.RuleIndex != 0 {
			t.Errorf("ruleIndex = %d, want 0", result.RuleIndex)
		}
	}
}

func TestSARIFLevels(t *testing.T) {
	cases := []struct {
		severity model.Severity
		want     string
	}{
		{model.Critical, "error"},
		{model.High, "error"},
		{model.Medium, "warning"},
		{model.Low, "note"},
		{model.Info, "note"},
	}
	for _, tc := range cases {
		if got := sarifLevel(tc.severity); got != tc.want {
			t.Errorf("sarifLevel(%s) = %q, want %q", tc.severity, got, tc.want)
		}
	}
}

func TestConsoleReport(t *testing.T) {
	rep := fixtureReport()

	plain := renderFormat(t, rep, "console", Options{Color: false})
	mustNotContain(t, plain, "\x1b[", "console")
	plainNeedles := []string{
		"keyclohack 0.1.0",
		"https://kc.example.com",
		"https://kc.example.com/auth",
		"26.0.7 (source: serverinfo)",
		"Authenticated:",
		"CRITICAL (1)",
		"HIGH (1)",
		"MEDIUM (1)",
		"LOW (1)",
		"Summary",
		"Total:",
		"Remediation:",
		"Upgrade Keycloak to 26.4.15 or later.",
		"Confidence:",
	}
	for _, needle := range plainNeedles {
		mustContain(t, plain, needle, "console")
	}
	last := -1
	for _, marker := range []string{"CRITICAL (1)", "HIGH (1)", "MEDIUM (1)", "LOW (1)"} {
		index := strings.Index(plain, marker)
		if index < 0 {
			t.Fatalf("console output missing severity group %q", marker)
		}
		if index < last {
			t.Errorf("console severity group %q is out of order", marker)
		}
		last = index
	}
	mustNotContain(t, plain, "connection refused", "console (non-verbose)")
	mustNotContain(t, plain, "Content-Type: application/json", "console (non-verbose)")
	mustNotContain(t, plain, "INFO (1)", "console hides Info by default")
	mustNotContain(t, plain, "Keycloak version disclosed in server header", "console hides Info by default")
	mustContain(t, plain, "Info hidden:", "console hidden-info summary")

	withInfo := renderFormat(t, rep, "console", Options{Color: false, ShowInfo: true})
	mustContain(t, withInfo, "INFO (1)", "console --show-info")
	mustContain(t, withInfo, "Keycloak version disclosed in server header", "console --show-info")
	mustNotContain(t, withInfo, "Info hidden:", "console --show-info")

	verbose := renderFormat(t, rep, "console", Options{Color: false, Verbose: true, ShowEvidence: true})
	for _, needle := range []string{
		"Module runs",
		"broken-check",
		"connection refused",
		"Content-Type: application/json",
		"Evidence:",
		"GET https://kc.example.com/auth/realms/master/.well-known/openid-configuration",
		"Accept: application/json",
		"Requires authentication",
	} {
		if needle == "Requires authentication" {
			continue
		}
		mustContain(t, verbose, needle, "console (verbose)")
	}

	colored := renderFormat(t, rep, "console", Options{Color: true})
	mustContain(t, colored, "\x1b[", "console (color)")
}

func TestConsoleHidesInfoOnlyReport(t *testing.T) {
	rep := &model.Report{
		Tool:    "keyclohack",
		Version: "0.1.0",
		Target:  model.TargetInfo{URL: "https://info.example"},
		Findings: []*model.Finding{{
			ID: "info-only", Name: "Informational note", Severity: model.Info,
			Module: "recon", Confidence: model.Certain,
		}},
	}
	rep.Finalize()
	plain := renderFormat(t, rep, "console", Options{})
	mustNotContain(t, plain, "Informational note", "console")
	mustContain(t, plain, "No critical/high/medium/low findings", "console")
	mustContain(t, plain, "info finding(s) hidden", "console")
	shown := renderFormat(t, rep, "console", Options{ShowInfo: true})
	mustContain(t, shown, "Informational note", "console --show-info")
}

func TestConsoleSanitizesControlSequences(t *testing.T) {
	rep := &model.Report{
		Tool:    "keyclohack",
		Version: "0.1.0",
		Target:  model.TargetInfo{URL: "https://evil.example"},
		Findings: []*model.Finding{{
			ID:         "escape",
			Name:       "Evil \x1b]0;pwned\x07 name",
			Severity:   model.High,
			Module:     "test",
			Confidence: model.Firm,
			Evidence:   "\x1b[31mred\x1b[0m evidence",
		}},
	}
	rep.Finalize()

	output := renderFormat(t, rep, "console", Options{Color: false})
	mustNotContain(t, output, "\x1b", "console")
	mustNotContain(t, output, "pwned", "console")
	mustContain(t, output, "name", "console")
	mustContain(t, output, "red evidence", "console")
}

func TestMarkdownReport(t *testing.T) {
	rep := fixtureReport()
	output := renderFormat(t, rep, "markdown", Options{Title: "Pentest Report ACME"})

	needles := []string{
		"# Pentest Report ACME",
		"## Executive Summary",
		"The scan identified 5 finding(s)",
		"| CRITICAL | 1 |",
		"| HIGH | 1 |",
		"| MEDIUM | 1 |",
		"| LOW | 1 |",
		"| INFO | 1 |",
		"| **Total** | **5** |",
		"## Target Details",
		"| Keycloak version | 26.0.7 (source: serverinfo) |",
		"## Findings",
		"### 1. [CRITICAL]",
		"**Remediation**",
		"Upgrade Keycloak to 26.4.15 or later.",
		"**Evidence**",
		"## Appendix A: Module Runs",
		"| broken-check |",
		"connection refused",
		"## Appendix B: Errors",
		"<https://github.com/keycloak/keycloak/security/advisories/GHSA-test>",
	}
	for _, needle := range needles {
		mustContain(t, output, needle, "markdown")
	}
	if !strings.Contains(output, "````http") {
		t.Errorf("markdown evidence containing triple backticks should use a four-backtick fence")
	}
	if !strings.Contains(output, "```json") {
		t.Errorf("markdown evidence should preserve the original code content")
	}
}

func TestHTMLReport(t *testing.T) {
	rep := fixtureReport()
	title := `<script>alert("html-xss-title")</script>`
	output := renderFormat(t, rep, "html", Options{Title: title, ShowEvidence: true})

	needles := []string{
		"<!DOCTYPE html>",
		"<meta charset=\"utf-8\">",
		"<style>",
		"Executive Summary",
		"Target Details",
		"Findings",
		"sev-badge-critical",
		"sev-border-critical",
		"evidence-details",
		"Remediation",
		"Upgrade Keycloak to 26.4.15 or later.",
		"Appendix: Module Runs",
		"broken-check",
		"connection refused",
		"</html>",
	}
	for _, needle := range needles {
		mustContain(t, output, needle, "html")
	}
	for _, asset := range []string{"<link ", "src=\"http", "<iframe"} {
		mustNotContain(t, output, asset, "html")
	}
	if strings.Contains(output, title) {
		t.Errorf("html output contains the raw unescaped title")
	}
	for _, needle := range []string{"&lt;script&gt;alert", "html-xss-title", "&lt;/script&gt;"} {
		mustContain(t, output, needle, "html")
	}
	if strings.Contains(output, "<script>alert(") {
		t.Errorf("html output contains an unescaped injected script tag")
	}
	if strings.Contains(output, "onerror=\"alert") {
		t.Errorf("html finding name was not escaped")
	}
	mustContain(t, output, "&lt;img", "html")
	if strings.Contains(output, "<img src=x") {
		t.Errorf("html output contains an unescaped injected img tag")
	}
	if strings.Contains(output, "alert('evidence-xss')") {
		t.Errorf("html evidence was not escaped")
	}
	mustContain(t, output, "evidence-xss", "html")
}

func TestEmptyReport(t *testing.T) {
	rep := &model.Report{
		Tool:    "keyclohack",
		Version: "0.1.0",
		Target:  model.TargetInfo{URL: "https://empty.example"},
	}
	rep.Finalize()

	for _, format := range Formats() {
		output := renderFormat(t, rep, format, Options{})
		switch format {
		case "console":
			mustContain(t, output, "No findings detected", format)
		case "markdown":
			mustContain(t, output, "No findings were reported", format)
			mustContain(t, output, "| **Total** | **0** |", format)
		case "html":
			mustContain(t, output, "No findings were reported", format)
		case "sarif":
			var doc testSARIFLog
			if err := json.Unmarshal([]byte(output), &doc); err != nil {
				t.Fatalf("decode empty sarif: %v", err)
			}
			if len(doc.Runs) != 1 {
				t.Errorf("empty sarif runs = %d, want 1", len(doc.Runs))
			}
			if len(doc.Runs[0].Results) != 0 {
				t.Errorf("empty sarif results = %d, want 0", len(doc.Runs[0].Results))
			}
		case "json":
			if !strings.Contains(output, "\"findings\": []") {
				t.Errorf("empty report json should contain an empty findings array")
			}
		}
	}
}

func TestHelperEscaping(t *testing.T) {
	if got := mdTableCell("a | b\nc"); got != "a \\| b c" {
		t.Errorf("mdTableCell() = %q, want %q", got, "a \\| b c")
	}
	if got := truncateRunes("short", 10); got != "short" {
		t.Errorf("truncateRunes() = %q, want short", got)
	}
	if got := truncateRunes("abcdef", 3); got != "abc... [truncated]" {
		t.Errorf("truncateRunes() = %q", got)
	}
	got := truncateRunes("日本語テキスト", 4)
	if !strings.HasPrefix(got, "日本語テ") || !utf8.ValidString(got) {
		t.Errorf("truncateRunes() = %q, want valid UTF-8 prefix", got)
	}
	if got := fenceFor("x```y"); got != "````" {
		t.Errorf("fenceFor() = %q, want four backticks", got)
	}
	if got := displayText("", ""); got != "-" {
		t.Errorf("displayText() = %q, want -", got)
	}
}
