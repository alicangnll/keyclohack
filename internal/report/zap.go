package report

// OWASP ZAP interoperability. The renderer emits the "traditional JSON report
// with requests and responses" produced by ZAP's report generation add-on
// (the traditional-json-plus template), so keyclohack findings can be consumed
// by ZAP-centric dashboards and parsers. See docs/EXPORT.md for the mapping and
// compatibility notes.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

const (
	// zapTimeLayout matches the timestamp style of ZAP reports,
	// e.g. "Wed, 12 Feb 2025 08:18:12".
	zapTimeLayout = "Mon, 02 Jan 2006 15:04:05"
)

// ZAP traditional JSON object model. Field names and order follow ZAP's
// traditional-json-plus report template; optional sections ZAP emits (insights,
// statistics, sequences) are intentionally omitted.

type zapReport struct {
	ProgramName string    `json:"@programName"`
	Version     string    `json:"@version"`
	Generated   string    `json:"@generated"`
	Sites       []zapSite `json:"site"`
}

type zapSite struct {
	Name   string     `json:"@name"`
	Host   string     `json:"@host"`
	Port   string     `json:"@port"`
	SSL    string     `json:"@ssl"`
	Alerts []zapAlert `json:"alerts"`
}

type zapAlert struct {
	PluginID   string        `json:"pluginid"`
	AlertRef   string        `json:"alertRef"`
	Alert      string        `json:"alert"`
	Name       string        `json:"name"`
	RiskCode   string        `json:"riskcode"`
	Confidence string        `json:"confidence"`
	RiskDesc   string        `json:"riskdesc"`
	Desc       string        `json:"desc"`
	Instances  []zapInstance `json:"instances"`
	Count      string        `json:"count"`
	Systemic   bool          `json:"systemic"`
	Solution   string        `json:"solution"`
	OtherInfo  string        `json:"otherinfo"`
	Reference  string        `json:"reference"`
	CWEID      string        `json:"cweid"`
	WASCID     string        `json:"wascid"`
	SourceID   string        `json:"sourceid"`
	Tags       []zapTag      `json:"tags,omitempty"`
}

type zapInstance struct {
	ID             string `json:"id"`
	URI            string `json:"uri"`
	NodeName       string `json:"nodeName"`
	Method         string `json:"method"`
	Param          string `json:"param"`
	Attack         string `json:"attack"`
	Evidence       string `json:"evidence"`
	OtherInfo      string `json:"otherinfo"`
	RequestHeader  string `json:"request-header,omitempty"`
	RequestBody    string `json:"request-body,omitempty"`
	ResponseHeader string `json:"response-header,omitempty"`
	ResponseBody   string `json:"response-body,omitempty"`
}

type zapTag struct {
	Tag  string `json:"tag"`
	Link string `json:"link"`
}

// renderZAP writes rep as a ZAP traditional JSON report.
func renderZAP(rep *model.Report, w io.Writer) error {
	if rep == nil {
		return errNilReport
	}
	findings := sortedFindings(rep.Findings)
	alerts := make([]zapAlert, 0, len(findings))
	for index, finding := range findings {
		alerts = append(alerts, zapAlertFor(rep, finding, index+1))
	}
	siteName, host, port, ssl := zapSiteInfo(rep)
	document := zapReport{
		ProgramName: renderTool(rep),
		Version:     renderVersion(rep),
		Generated:   formatExportTime(exportTimestamp(rep), zapTimeLayout),
		Sites: []zapSite{{
			Name:   siteName,
			Host:   host,
			Port:   port,
			SSL:    ssl,
			Alerts: alerts,
		}},
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return fmt.Errorf("render zap report: %w", err)
	}
	return nil
}

// zapSiteInfo derives the ZAP site metadata from the report target, falling
// back to the first resolvable finding endpoint for synthetic reports.
func zapSiteInfo(rep *model.Report) (name, host, port, ssl string) {
	raw := ""
	if rep != nil {
		if target := strings.TrimSpace(rep.Target.URL); target != "" {
			raw = target
		} else if base := strings.TrimSpace(rep.Target.BaseURL); base != "" {
			raw = base
		}
	}
	if raw == "" && rep != nil {
		for _, finding := range sortedFindings(rep.Findings) {
			candidate := strings.TrimSpace(sarifURI(rep, finding))
			if candidate != "" && candidate != "unknown" {
				raw = candidate
				break
			}
		}
	}
	if raw == "" {
		return "unknown", "unknown", "", "false"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw, raw, "", "false"
	}
	ssl = "false"
	if strings.EqualFold(parsed.Scheme, "https") {
		ssl = "true"
	}
	port = parsed.Port()
	if port == "" {
		if ssl == "true" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return raw, parsed.Hostname(), port, ssl
}

// zapAlertFor converts one finding into a ZAP alert with a single instance.
func zapAlertFor(rep *model.Report, f *model.Finding, instanceID int) zapAlert {
	pluginID := zapPluginID(f)
	name := oneLine(sanitizeText(displayText(f.Name, f.ID)))
	instances := []zapInstance{zapInstanceFor(rep, f, instanceID)}
	return zapAlert{
		PluginID:   pluginID,
		AlertRef:   pluginID,
		Alert:      name,
		Name:       name,
		RiskCode:   zapRiskCode(f.Severity),
		Confidence: zapConfidenceCode(f.Confidence),
		RiskDesc:   zapRiskLabel(f.Severity) + " (" + zapConfidenceLabel(f.Confidence) + ")",
		Desc:       zapDescription(f),
		Instances:  instances,
		Count:      strconv.Itoa(len(instances)),
		Systemic:   false,
		Solution:   strings.TrimSpace(sanitizeText(f.Remediation)),
		OtherInfo:  zapOtherInfo(rep, f),
		Reference:  zapReferences(f),
		CWEID:      zapCWEID(f),
		WASCID:     "",
		SourceID:   zapSourceID(f),
		Tags:       zapTags(f),
	}
}

// zapDescription renders the alert description, folding the finding impact into
// it because the ZAP JSON schema has no dedicated impact field.
func zapDescription(f *model.Finding) string {
	var sections []string
	if description := strings.TrimSpace(f.Description); description != "" {
		sections = append(sections, sanitizeText(description))
	}
	if impact := strings.TrimSpace(f.Impact); impact != "" {
		sections = append(sections, "Impact: "+sanitizeText(impact))
	}
	return strings.Join(sections, "\n\n")
}

// zapOtherInfo renders finding metadata that has no dedicated ZAP field,
// including the original severity, CVE identifiers and the full evidence text.
func zapOtherInfo(rep *model.Report, f *model.Finding) string {
	var lines []string
	if id := strings.TrimSpace(f.ID); id != "" {
		lines = append(lines, "keyclohack finding: "+id)
	}
	lines = append(lines, "original severity: "+f.Severity.String()+zapSeverityNote(f.Severity))
	lines = append(lines, "original confidence: "+confidenceLabel(f.Confidence))
	if f.CVSS > 0 {
		lines = append(lines, "CVSS: "+strconv.FormatFloat(f.CVSS, 'f', -1, 64))
	}
	if cves := cleanList(f.CVEs); len(cves) > 0 {
		lines = append(lines, "CVEs: "+strings.Join(cves, ", "))
	}
	if tags := cleanList(f.Tags); len(tags) > 0 {
		lines = append(lines, "tags: "+strings.Join(tags, ", "))
	}
	if module := strings.TrimSpace(f.Module); module != "" {
		lines = append(lines, "module: "+module)
	}
	if category := strings.TrimSpace(f.Category); category != "" {
		lines = append(lines, "category: "+category)
	}
	if realm := strings.TrimSpace(f.Realm); realm != "" {
		lines = append(lines, "realm: "+realm)
	}
	if endpoint := strings.TrimSpace(f.Endpoint); endpoint != "" {
		lines = append(lines, "endpoint: "+endpoint)
	}
	if target := burpTargetHost(rep); target != "" {
		lines = append(lines, "target: "+target)
	}
	if evidence := strings.TrimSpace(f.Evidence); evidence != "" {
		lines = append(lines, "", "Evidence:", sanitizeText(evidence))
	}
	return strings.Join(lines, "\n")
}

// zapReferences renders finding references as newline separated text.
func zapReferences(f *model.Finding) string {
	return strings.Join(cleanList(f.References), "\n")
}

// zapTags renders finding tags and CVEs as ZAP tag objects; CVE tags link to
// the NVD entry.
func zapTags(f *model.Finding) []zapTag {
	tags := make([]zapTag, 0, len(f.Tags)+len(f.CVEs))
	for _, tag := range cleanList(f.Tags) {
		tags = append(tags, zapTag{Tag: tag})
	}
	for _, cve := range cleanList(f.CVEs) {
		tag := zapTag{Tag: cve}
		if strings.HasPrefix(strings.ToUpper(cve), "CVE-") {
			tag.Link = "https://nvd.nist.gov/vuln/detail/" + cve
		}
		tags = append(tags, tag)
	}
	return tags
}

// zapCWEID returns a CWE identifier when a tag carries one, so ZAP consumers
// can still group findings by weakness class.
func zapCWEID(f *model.Finding) string {
	for _, tag := range cleanList(f.Tags) {
		upper := strings.ToUpper(tag)
		if strings.HasPrefix(upper, "CWE-") {
			if id := strings.TrimSpace(strings.TrimPrefix(upper, "CWE-")); id != "" {
				return id
			}
		}
	}
	return ""
}

// zapInstanceFor converts a finding and its captured HTTP traffic into one ZAP
// alert instance.
func zapInstanceFor(rep *model.Report, f *model.Finding, instanceID int) zapInstance {
	instance := zapInstance{
		ID:        strconv.Itoa(instanceID),
		URI:       oneLine(sanitizeText(sarifURI(rep, f))),
		NodeName:  "",
		Method:    requestMethod(f),
		Param:     "",
		Attack:    "",
		Evidence:  clipString(oneLine(sanitizeText(exportEvidence(f))), 500),
		OtherInfo: "",
	}
	if f.Request != nil {
		header, body := rawHTTPRequest(rep, f)
		instance.RequestHeader = header
		instance.RequestBody = body
	}
	if f.Response != nil {
		header, body := rawHTTPResponse(f)
		instance.ResponseHeader = header
		instance.ResponseBody = body
	}
	return instance
}

// exportEvidence returns the captured evidence text with a request/response
// summary fallback for findings that only carry HTTP evidence objects.
func exportEvidence(f *model.Finding) string {
	if f == nil {
		return ""
	}
	if evidence := strings.TrimSpace(f.Evidence); evidence != "" {
		return evidence
	}
	return evidenceLine(f)
}

// zapSeverityNote explains the Critical to High downgrade in the exported
// document.
func zapSeverityNote(severity model.Severity) string {
	if severity == model.Critical {
		return " (mapped to High: ZAP has no Critical risk code)"
	}
	return ""
}

// zapRiskCode maps a model severity onto a ZAP risk code: 0 informational,
// 1 low, 2 medium, 3 high. Critical findings map to high.
func zapRiskCode(severity model.Severity) string {
	switch severity {
	case model.Critical, model.High:
		return "3"
	case model.Medium:
		return "2"
	case model.Low:
		return "1"
	}
	return "0"
}

// zapRiskLabel is the human readable risk used in riskdesc.
func zapRiskLabel(severity model.Severity) string {
	switch severity {
	case model.Critical, model.High:
		return "High"
	case model.Medium:
		return "Medium"
	case model.Low:
		return "Low"
	}
	return "Informational"
}

// zapConfidenceCode maps a model confidence onto a ZAP confidence code:
// 1 low, 2 medium, 3 high. Tentative maps to low, firm to medium and certain to
// high.
func zapConfidenceCode(confidence model.Confidence) string {
	switch confidence {
	case model.Certain:
		return "3"
	case model.Firm:
		return "2"
	case model.Tentative:
		return "1"
	}
	return "2"
}

// zapConfidenceLabel is the human readable confidence used in riskdesc.
func zapConfidenceLabel(confidence model.Confidence) string {
	switch confidence {
	case model.Certain:
		return "High"
	case model.Firm:
		return "Medium"
	case model.Tentative:
		return "Low"
	}
	return "Medium"
}

// confidenceLabel returns the model confidence name, defaulting to firm.
func confidenceLabel(confidence model.Confidence) string {
	switch confidence {
	case model.Certain, model.Firm, model.Tentative:
		return string(confidence)
	}
	return string(model.Firm)
}

// zapPluginID derives a stable numeric ZAP plugin ID from the finding identity.
func zapPluginID(f *model.Finding) string {
	sum := findingDigest(f)
	plugin := binary.BigEndian.Uint32(sum[:4])%90000 + 10000
	return strconv.FormatUint(uint64(plugin), 10)
}

// zapSourceID derives a stable numeric ZAP source history ID.
func zapSourceID(f *model.Finding) string {
	sum := findingDigest(f)
	source := binary.BigEndian.Uint32(sum[4:8])%100000 + 1
	return strconv.FormatUint(uint64(source), 10)
}
