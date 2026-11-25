package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// SARIF 2.1.0 object model. Only the subset emitted by keyclohack is modeled;
// property maps are used for the free-form properties fields.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool     `json:"tool"`
	Results    []sarifResult `json:"results"`
	ColumnKind string        `json:"columnKind,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name,omitempty"`
	ShortDescription     sarifMessage       `json:"shortDescription"`
	FullDescription      *sarifMessage      `json:"fullDescription,omitempty"`
	Help                 *sarifHelp         `json:"help,omitempty"`
	HelpURI              string             `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfiguration `json:"defaultConfiguration"`
	Properties           map[string]any     `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// RenderSARIF writes a SARIF 2.1.0 document suitable for GitHub code scanning
// and other SARIF consumers.
//
// Critical/high findings map to "error", medium to "warning" and low/info to
// "note". Rules are deduplicated by finding ID and referenced by ruleIndex.
func RenderSARIF(rep *model.Report, w io.Writer, opts Options) error {
	if rep == nil {
		return errNilReport
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(buildSARIF(rep)); err != nil {
		return fmt.Errorf("render sarif report: %w", err)
	}
	return nil
}

// buildSARIF converts a report into a SARIF log.
func buildSARIF(rep *model.Report) *sarifLog {
	findings := sortedFindings(rep.Findings)
	rules := make([]sarifRule, 0, len(findings))
	results := make([]sarifResult, 0, len(findings))
	ruleIndexes := make(map[string]int, len(findings))

	for _, finding := range findings {
		ruleID := sarifRuleID(finding)
		index, seen := ruleIndexes[ruleID]
		if !seen {
			index = len(rules)
			ruleIndexes[ruleID] = index
			rules = append(rules, buildSARIFRule(ruleID, finding))
		}
		results = append(results, buildSARIFResult(rep, finding, ruleID, index))
	}

	return &sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           renderTool(rep),
				Version:        renderVersion(rep),
				InformationURI: toolHomepage,
				Rules:          rules,
			}},
			Results:    results,
			ColumnKind: "utf16CodeUnits",
		}},
	}
}

// sarifRuleID returns the stable rule identifier for a finding.
func sarifRuleID(f *model.Finding) string {
	if id := strings.TrimSpace(f.ID); id != "" {
		return id
	}
	name := sanitizeRuleName(f.Name)
	if name == "" {
		return "unknown-finding"
	}
	return "finding-" + name
}

// buildSARIFRule converts a finding's metadata into a SARIF rule descriptor.
func buildSARIFRule(ruleID string, f *model.Finding) sarifRule {
	rule := sarifRule{
		ID:                   ruleID,
		Name:                 sanitizeRuleName(ruleID),
		ShortDescription:     sarifMessage{Text: displayText(f.Name, ruleID)},
		DefaultConfiguration: sarifConfiguration{Level: sarifLevel(f.Severity)},
	}
	if description := strings.TrimSpace(f.Description); description != "" {
		rule.FullDescription = &sarifMessage{Text: description}
	}
	if helpText := sarifHelpText(f); helpText != "" {
		rule.Help = &sarifHelp{Text: helpText, Markdown: helpText}
	}
	for _, reference := range f.References {
		reference = strings.TrimSpace(reference)
		if strings.HasPrefix(reference, "http://") || strings.HasPrefix(reference, "https://") {
			rule.HelpURI = reference
			break
		}
	}
	properties := map[string]any{
		"severity":   f.Severity.String(),
		"confidence": string(f.Confidence),
		"module":     f.Module,
	}
	if len(f.CVEs) > 0 {
		properties["cve"] = append([]string(nil), f.CVEs...)
	}
	if f.CVSS > 0 {
		properties["cvss"] = f.CVSS
	}
	if len(f.Tags) > 0 {
		properties["tags"] = append([]string(nil), f.Tags...)
	}
	rule.Properties = properties
	return rule
}

// buildSARIFResult converts a finding into a SARIF result.
func buildSARIFResult(rep *model.Report, f *model.Finding, ruleID string, ruleIndex int) sarifResult {
	cves := append([]string{}, f.CVEs...)
	properties := map[string]any{
		"cve":        cves,
		"cvss":       f.CVSS,
		"realm":      f.Realm,
		"confidence": string(f.Confidence),
		"module":     f.Module,
	}
	result := sarifResult{
		RuleID:     ruleID,
		RuleIndex:  ruleIndex,
		Level:      sarifLevel(f.Severity),
		Message:    sarifMessage{Text: sarifResultMessage(f)},
		Locations:  []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: sarifURI(rep, f)}}}},
		Properties: properties,
	}
	return result
}

// sarifLevel maps a finding severity onto a SARIF result level.
func sarifLevel(severity model.Severity) string {
	switch severity {
	case model.Critical, model.High:
		return "error"
	case model.Medium:
		return "warning"
	case model.Low, model.Info:
		return "note"
	}
	return "note"
}

// sarifResultMessage builds a concise, single-line result message.
func sarifResultMessage(f *model.Finding) string {
	name := displayText(f.Name, displayText(f.ID, "security finding"))
	details := []string{"severity: " + f.Severity.String()}
	if f.Confidence != "" {
		details = append(details, "confidence: "+string(f.Confidence))
	}
	if len(f.CVEs) > 0 {
		details = append(details, "CVE: "+strings.Join(f.CVEs, ", "))
	}
	if f.Realm != "" {
		details = append(details, "realm: "+f.Realm)
	}
	if f.Endpoint != "" {
		details = append(details, f.Endpoint)
	}
	if evidence := evidenceLine(f); evidence != "" {
		details = append(details, "evidence: "+clipString(oneLine(evidence), 200))
	}
	return name + " (" + strings.Join(details, "; ") + ")"
}

// sarifURI returns the artifact URI for a finding's location.
func sarifURI(rep *model.Report, f *model.Finding) string {
	base := ""
	if rep != nil {
		base = strings.TrimSpace(rep.Target.BaseURL)
		if base == "" {
			base = strings.TrimSpace(rep.Target.URL)
		}
	}
	endpoint := strings.TrimSpace(f.Endpoint)
	switch {
	case endpoint == "":
	case strings.Contains(endpoint, "://"):
		return endpoint
	case strings.HasPrefix(endpoint, "/") && base != "":
		return strings.TrimRight(base, "/") + endpoint
	case base != "" && !strings.Contains(endpoint, ":"):
		return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(endpoint, "/")
	default:
		return endpoint
	}
	if base != "" {
		return base
	}
	if rep != nil {
		if targetURL := strings.TrimSpace(rep.Target.URL); targetURL != "" {
			return targetURL
		}
	}
	return "unknown"
}

// sarifHelpText builds the rule help text from remediation, impact and refs.
func sarifHelpText(f *model.Finding) string {
	var sections []string
	if remediation := strings.TrimSpace(f.Remediation); remediation != "" {
		sections = append(sections, "**Remediation**\n\n"+remediation)
	}
	if impact := strings.TrimSpace(f.Impact); impact != "" {
		sections = append(sections, "**Impact**\n\n"+impact)
	}
	references := make([]string, 0, len(f.References))
	for _, reference := range f.References {
		if reference = strings.TrimSpace(reference); reference != "" {
			references = append(references, "- "+reference)
		}
	}
	if len(references) > 0 {
		sections = append(sections, "**References**\n\n"+strings.Join(references, "\n"))
	}
	return strings.Join(sections, "\n\n")
}

// sanitizeRuleName turns a name into a SARIF-safe rule identifier.
func sanitizeRuleName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-.")
}

// displayText returns the primary text, or fallback when it is empty.
func displayText(primary, fallback string) string {
	if text := strings.TrimSpace(primary); text != "" {
		return text
	}
	if text := strings.TrimSpace(fallback); text != "" {
		return text
	}
	return "-"
}
