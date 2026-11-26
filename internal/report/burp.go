package report

// Burp Suite issue XML interoperability plus the shared export plumbing used by
// the ZAP renderer in zap.go.
//
// The Burp renderer emits the documented Burp Suite "issues" XML export format
// (the same document Burp Professional produces for its scanner) so keyclohack
// findings can be imported into Burp-centric triage workflows and into
// third-party parsers that consume Burp XML. See docs/EXPORT.md for the field
// mapping and compatibility notes.

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/redact"
)

const (
	// ExportFormatBurp is the Burp Suite issue XML export format.
	ExportFormatBurp = "burp"
	// ExportFormatZAP is the OWASP ZAP traditional JSON export format.
	ExportFormatZAP = "zap"

	burpXMLHeader = `<?xml version="1.0" encoding="UTF-8"?>`
	burpXMLDTD    = `<!DOCTYPE issues [
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
<!ATTLIST issues exportTime CDATA "">
<!ELEMENT issue (serialNumber, type, name, host, path, location, severity, confidence, issueBackground?, remediationBackground?, references?, vulnerabilityClassifications?, issueDetail?, requestresponse*)>
<!ELEMENT serialNumber (#PCDATA)>
<!ELEMENT type (#PCDATA)>
<!ELEMENT name (#PCDATA)>
<!ELEMENT host (#PCDATA)>
<!ATTLIST host ip CDATA "">
<!ELEMENT path (#PCDATA)>
<!ELEMENT location (#PCDATA)>
<!ELEMENT severity (#PCDATA)>
<!ELEMENT confidence (#PCDATA)>
<!ELEMENT issueBackground (#PCDATA)>
<!ELEMENT remediationBackground (#PCDATA)>
<!ELEMENT references (#PCDATA)>
<!ELEMENT vulnerabilityClassifications (#PCDATA)>
<!ELEMENT issueDetail (#PCDATA)>
<!ELEMENT requestresponse (request?, response?)>
<!ELEMENT request (#PCDATA)>
<!ATTLIST request method CDATA "">
<!ATTLIST request base64 (true|false) "false">
<!ELEMENT response (#PCDATA)>
<!ATTLIST response base64 (true|false) "false">
]>`

	// burpExportTimeLayout mirrors the Java Date.toString() timestamps Burp
	// writes ("Wed Nov 25 15:00:02 UTC 2026").
	burpExportTimeLayout = "Mon Jan 02 15:04:05 MST 2006"
)

// ExportOptions controls the interoperability exporters. Credential redaction
// is on by default: unless ShowSecrets is set, RenderExport runs
// redact.Report so Authorization headers, cookies, passwords and tokens never
// reach the exported document.
type ExportOptions struct {
	ShowSecrets bool
}

// ExportFormats returns the supported interoperability export formats.
func ExportFormats() []string {
	return []string{ExportFormatBurp, ExportFormatZAP}
}

// NormalizeExportFormat resolves a user supplied format name to its canonical
// identifier, accepting case and surrounding whitespace differences.
func NormalizeExportFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case ExportFormatBurp:
		return ExportFormatBurp, nil
	case ExportFormatZAP:
		return ExportFormatZAP, nil
	}
	return "", fmt.Errorf("report: unsupported export format %q (supported: %s)",
		format, strings.Join(ExportFormats(), ", "))
}

// ExportSuffix returns the recommended file extension for an export format.
func ExportSuffix(format string) string {
	canonical, err := NormalizeExportFormat(format)
	if err != nil {
		return "txt"
	}
	switch canonical {
	case ExportFormatBurp:
		return "xml"
	case ExportFormatZAP:
		return "json"
	}
	return "txt"
}

// RenderExport renders rep as a Burp Suite XML or OWASP ZAP JSON document.
//
// Unless opts.ShowSecrets is set the report is passed through redact.Report
// first, so exported evidence cannot leak credentials.
func RenderExport(rep *model.Report, format string, w io.Writer, opts ExportOptions) error {
	if rep == nil {
		return errNilReport
	}
	if w == nil {
		return errors.New("report: nil writer")
	}
	canonical, err := NormalizeExportFormat(format)
	if err != nil {
		return err
	}
	if !opts.ShowSecrets {
		rep = redactExportURLs(redact.Report(rep))
	}
	switch canonical {
	case ExportFormatBurp:
		return renderBurp(rep, w)
	case ExportFormatZAP:
		return renderZAP(rep, w)
	}
	return fmt.Errorf("report: unsupported export format %q", format)
}

// LoadReport decodes a keyclohack JSON report (the format written by the scan
// command) from data and rejects input that is not a report document.
func LoadReport(data []byte) (*model.Report, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("report: empty input")
	}
	var rep model.Report
	if err := json.Unmarshal(trimmed, &rep); err != nil {
		return nil, fmt.Errorf("report: decode JSON report: %w", err)
	}
	if !looksLikeReport(&rep) {
		return nil, errors.New("report: input is not a keyclohack JSON report")
	}
	return &rep, nil
}

// looksLikeReport reports whether rep carries any identifying scan metadata.
// A clean scan (zero findings) still records its tool, target and timestamps,
// so those fields distinguish a report from unrelated JSON.
func looksLikeReport(rep *model.Report) bool {
	if rep == nil {
		return false
	}
	return strings.TrimSpace(rep.Tool) != "" ||
		strings.TrimSpace(rep.Target.URL) != "" ||
		strings.TrimSpace(rep.Target.BaseURL) != "" ||
		!rep.StartedAt.IsZero() ||
		!rep.FinishedAt.IsZero() ||
		len(rep.Findings) > 0 ||
		len(rep.Modules) > 0 ||
		len(rep.Errors) > 0
}

// redactExportURLs strips credentials embedded in URL userinfo from a report
// copy, so target and endpoint URLs cannot leak basic-auth material that the
// free-text redaction patterns do not match. It runs as part of the default
// redaction pass and is skipped when --show-secrets is requested.
func redactExportURLs(rep *model.Report) *model.Report {
	if rep == nil {
		return nil
	}
	out := *rep
	out.Target.URL = exportURL(redact.String(out.Target.URL))
	out.Target.BaseURL = exportURL(redact.String(out.Target.BaseURL))
	findings := make([]*model.Finding, len(rep.Findings))
	for i, finding := range rep.Findings {
		if finding == nil {
			continue
		}
		copied := *finding
		copied.Endpoint = exportURL(redact.String(copied.Endpoint))
		findings[i] = &copied
	}
	out.Findings = findings
	return &out
}

// exportTimestamp returns the instant recorded for the exported document,
// preferring the scan end time so the document reflects the completed scan.
func exportTimestamp(rep *model.Report) time.Time {
	if rep == nil {
		return time.Time{}
	}
	if !rep.FinishedAt.IsZero() {
		return rep.FinishedAt
	}
	return rep.StartedAt
}

// formatExportTime formats t in UTC using layout, rendering an empty string for
// the zero time so exports of synthetic reports stay deterministic.
func formatExportTime(t time.Time, layout string) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(layout)
}

// renderBurp writes rep as a Burp Suite XML issues document.
func renderBurp(rep *model.Report, w io.Writer) error {
	findings := sortedFindings(rep.Findings)
	var b strings.Builder
	b.Grow(512 + len(findings)*1024)
	b.WriteString(burpXMLHeader)
	b.WriteByte('\n')
	b.WriteString(burpXMLDTD)
	b.WriteByte('\n')
	b.WriteString("<issues burpVersion=\"")
	b.WriteString(xmlAttr(renderTool(rep) + "/" + renderVersion(rep)))
	b.WriteString("\" exportTime=\"")
	b.WriteString(xmlAttr(formatExportTime(exportTimestamp(rep), burpExportTimeLayout)))
	b.WriteString("\">\n")
	for _, finding := range findings {
		writeBurpIssue(&b, rep, finding)
	}
	b.WriteString("</issues>\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("render burp report: %w", err)
	}
	return nil
}

// writeBurpIssue appends one <issue> element. Optional elements are omitted
// when the finding carries no data for them, matching Burp's own exporters.
func writeBurpIssue(b *strings.Builder, rep *model.Report, f *model.Finding) {
	if f == nil {
		return
	}
	host, path, location := burpTargetURLs(rep, f)

	b.WriteString("  <issue>\n")
	b.WriteString("    <serialNumber>")
	b.WriteString(burpSerialNumber(f))
	b.WriteString("</serialNumber>\n")
	b.WriteString("    <type>")
	b.WriteString(burpIssueType(f))
	b.WriteString("</type>\n")
	b.WriteString("    <name>")
	b.WriteString(xmlCDATA(displayText(f.Name, f.ID)))
	b.WriteString("</name>\n")
	b.WriteString("    <host>")
	b.WriteString(xmlText(host))
	b.WriteString("</host>\n")
	b.WriteString("    <path>")
	b.WriteString(xmlCDATA(path))
	b.WriteString("</path>\n")
	b.WriteString("    <location>")
	b.WriteString(xmlCDATA(location))
	b.WriteString("</location>\n")
	b.WriteString("    <severity>")
	b.WriteString(burpSeverity(f.Severity))
	b.WriteString("</severity>\n")
	b.WriteString("    <confidence>")
	b.WriteString(burpConfidence(f.Confidence))
	b.WriteString("</confidence>\n")
	if background := burpIssueBackground(f); background != "" {
		writeBurpCDATAElement(b, "issueBackground", background)
	}
	if remediation := strings.TrimSpace(f.Remediation); remediation != "" {
		writeBurpCDATAElement(b, "remediationBackground", remediation)
	}
	if references := burpReferencesHTML(f); references != "" {
		writeBurpCDATAElement(b, "references", references)
	}
	if classifications := burpClassificationsHTML(f); classifications != "" {
		writeBurpCDATAElement(b, "vulnerabilityClassifications", classifications)
	}
	if detail := burpIssueDetail(rep, f); detail != "" {
		writeBurpCDATAElement(b, "issueDetail", detail)
	}
	writeBurpRequestResponse(b, rep, f)
	b.WriteString("  </issue>\n")
}

// writeBurpCDATAElement writes one CDATA-wrapped element indented by four
// spaces, which is how Burp renders free-text issue fields.
func writeBurpCDATAElement(b *strings.Builder, name, value string) {
	b.WriteString("    <")
	b.WriteString(name)
	b.WriteString(">")
	b.WriteString(xmlCDATA(value))
	b.WriteString("</")
	b.WriteString(name)
	b.WriteString(">\n")
}

// burpTargetURLs derives the Burp host, path and location values for a finding.
//
// Burp separates the target origin ("host"), the request path ("path") and the
// location ("location", which may carry parameter annotations). keyclohack
// records absolute endpoints, so the endpoint is resolved against the report
// target and split back into origin and path.
func burpTargetURLs(rep *model.Report, f *model.Finding) (host, path, location string) {
	location = strings.TrimSpace(sarifURI(rep, f))
	if location == "" || location == "unknown" {
		location = strings.TrimSpace(burpTargetHost(rep))
	}
	if location == "" {
		return "unknown", "/", "unknown"
	}
	u, err := url.Parse(location)
	if err != nil || u.Host == "" {
		return strings.TrimRight(location, "/"), "/", location
	}
	host = u.Scheme + "://" + u.Host
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return host, path, location
}

// burpTargetHost returns the scan target recorded in the report.
func burpTargetHost(rep *model.Report) string {
	if rep == nil {
		return ""
	}
	if target := strings.TrimSpace(rep.Target.URL); target != "" {
		return target
	}
	return strings.TrimSpace(rep.Target.BaseURL)
}

// burpSeverity maps a model severity onto the four Burp severity names. Burp
// has no Critical severity, so critical findings are exported as High.
func burpSeverity(severity model.Severity) string {
	switch severity {
	case model.Critical, model.High:
		return "High"
	case model.Medium:
		return "Medium"
	case model.Low:
		return "Low"
	}
	return "Information"
}

// burpConfidence maps a model confidence onto a Burp confidence name.
func burpConfidence(confidence model.Confidence) string {
	switch confidence {
	case model.Certain:
		return "Certain"
	case model.Firm:
		return "Firm"
	case model.Tentative:
		return "Tentative"
	}
	return "Firm"
}

// burpIssueBackground combines the finding description and impact, which is
// where Burp keeps the explanatory issue background.
func burpIssueBackground(f *model.Finding) string {
	var sections []string
	if description := strings.TrimSpace(f.Description); description != "" {
		sections = append(sections, description)
	}
	if impact := strings.TrimSpace(f.Impact); impact != "" {
		sections = append(sections, "Impact\n\n"+impact)
	}
	return strings.Join(sections, "\n\n")
}

// burpReferencesHTML renders references as the HTML list Burp uses.
func burpReferencesHTML(f *model.Finding) string {
	items := make([]string, 0, len(f.References))
	for _, reference := range f.References {
		reference = strings.TrimSpace(reference)
		if reference == "" {
			continue
		}
		items = append(items, "<li><a href=\""+xmlAttr(reference)+"\">"+xmlAttr(reference)+"</a></li>")
	}
	if len(items) == 0 {
		return ""
	}
	return "<ul>\n" + strings.Join(items, "\n") + "\n</ul>"
}

// burpClassificationsHTML renders CVEs, tags and the finding classification as
// the HTML list Burp keeps in vulnerabilityClassifications. Third-party
// parsers extract CWE identifiers from this element, so any CWE-shaped tags are
// preserved verbatim.
func burpClassificationsHTML(f *model.Finding) string {
	items := make([]string, 0, len(f.CVEs)+len(f.Tags)+2)
	for _, cve := range f.CVEs {
		cve = strings.TrimSpace(cve)
		if cve == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(cve), "CVE-") {
			link := "https://nvd.nist.gov/vuln/detail/" + cve
			items = append(items, "<li><a href=\""+xmlAttr(link)+"\">"+xmlAttr(cve)+"</a></li>")
			continue
		}
		items = append(items, "<li>"+xmlAttr(cve)+"</li>")
	}
	for _, tag := range f.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		items = append(items, "<li>tag: "+xmlAttr(tag)+"</li>")
	}
	if category := strings.TrimSpace(f.Category); category != "" {
		items = append(items, "<li>category: "+xmlAttr(category)+"</li>")
	}
	if module := strings.TrimSpace(f.Module); module != "" {
		items = append(items, "<li>module: "+xmlAttr(module)+"</li>")
	}
	if len(items) == 0 {
		return ""
	}
	return "<ul>\n" + strings.Join(items, "\n") + "\n</ul>"
}

// burpIssueDetail renders the finding metadata and captured evidence shown in
// Burp's issue detail pane. Request and response captures are attached as a
// requestresponse element instead, but a response captured without a request
// is summarised here because a request element is required for that block.
func burpIssueDetail(rep *model.Report, f *model.Finding) string {
	var lines []string
	lines = append(lines, "Severity: "+f.Severity.String()+burpSeverityNote(f.Severity))
	lines = append(lines, "Confidence: "+strings.ToLower(burpConfidence(f.Confidence)))
	if f.CVSS > 0 {
		lines = append(lines, fmt.Sprintf("CVSS: %s", strconv.FormatFloat(f.CVSS, 'f', -1, 64)))
	}
	if cves := cleanList(f.CVEs); len(cves) > 0 {
		lines = append(lines, "CVEs: "+strings.Join(cves, ", "))
	}
	if tags := cleanList(f.Tags); len(tags) > 0 {
		lines = append(lines, "Tags: "+strings.Join(tags, ", "))
	}
	if module := strings.TrimSpace(f.Module); module != "" {
		lines = append(lines, "Module: "+module)
	}
	if category := strings.TrimSpace(f.Category); category != "" {
		lines = append(lines, "Category: "+category)
	}
	if realm := strings.TrimSpace(f.Realm); realm != "" {
		lines = append(lines, "Realm: "+realm)
	}
	if endpoint := strings.TrimSpace(f.Endpoint); endpoint != "" {
		lines = append(lines, "Endpoint: "+endpoint)
	}
	if target := burpTargetHost(rep); target != "" {
		lines = append(lines, "Target: "+target)
	}
	if evidence := strings.TrimSpace(f.Evidence); evidence != "" {
		lines = append(lines, "", "Evidence:", evidence)
	}
	if f.Request == nil && f.Response != nil {
		if line := responseLine(f.Response); line != "" {
			lines = append(lines, "", "Response: "+line)
		}
		if body := strings.TrimSpace(f.Response.Body); body != "" {
			lines = append(lines, "Response body:", body)
		}
	}
	return strings.Join(lines, "\n")
}

// burpSeverityNote explains the Critical to High downgrade in the exported
// document.
func burpSeverityNote(severity model.Severity) string {
	if severity == model.Critical {
		return " (mapped to High: Burp has no Critical severity)"
	}
	return ""
}

// writeBurpRequestResponse attaches captured HTTP evidence to an issue. The
// request element is required by third-party Burp XML parsers, so the block is
// only written when a request was captured; request and response payloads are
// always Base64 encoded, which is what Burp recommends for machine parsing.
func writeBurpRequestResponse(b *strings.Builder, rep *model.Report, f *model.Finding) {
	if f.Request == nil {
		return
	}
	b.WriteString("    <requestresponse>\n")
	b.WriteString("      <request method=\"")
	b.WriteString(xmlAttr(requestMethod(f)))
	b.WriteString("\" base64=\"true\">")
	b.WriteString(xmlCDATA(base64.StdEncoding.EncodeToString([]byte(burpRawRequest(rep, f)))))
	b.WriteString("</request>\n")
	if f.Response != nil {
		b.WriteString("      <response base64=\"true\">")
		b.WriteString(xmlCDATA(base64.StdEncoding.EncodeToString([]byte(burpRawResponse(f)))))
		b.WriteString("</response>\n")
	}
	b.WriteString("    </requestresponse>\n")
}

// burpRawRequest renders captured request evidence as a raw HTTP message.
func burpRawRequest(rep *model.Report, f *model.Finding) string {
	header, body := rawHTTPRequest(rep, f)
	return header + body
}

// burpRawResponse renders captured response evidence as a raw HTTP message.
func burpRawResponse(f *model.Finding) string {
	header, body := rawHTTPResponse(f)
	return header + body
}

// findingDigest returns a stable digest of a finding's identity. Exports derive
// numeric identifiers from it so repeated exports assign identical Burp serial
// numbers, issue types and ZAP plugin IDs.
func findingDigest(f *model.Finding) [sha1.Size]byte {
	key := ""
	if f != nil {
		for _, candidate := range []string{f.ID, f.Name, f.Fingerprint, f.Endpoint} {
			if candidate = strings.TrimSpace(candidate); candidate != "" {
				key = candidate
				break
			}
		}
	}
	return sha1.Sum([]byte("keyclohack:" + key))
}

// burpSerialNumber derives a stable positive 64-bit serial number for an issue.
func burpSerialNumber(f *model.Finding) string {
	sum := findingDigest(f)
	serial := binary.BigEndian.Uint64(sum[:8]) & 0x7FFFFFFFFFFFFFFF
	if serial == 0 {
		serial = 1
	}
	return strconv.FormatUint(serial, 10)
}

// burpIssueType derives a stable numeric issue type in Burp's 7-digit range.
func burpIssueType(f *model.Finding) string {
	sum := findingDigest(f)
	issueType := binary.BigEndian.Uint32(sum[8:12])%9000000 + 1000000
	return strconv.Itoa(int(issueType))
}

// rawHTTPRequest renders captured request evidence as a raw HTTP/1.1 header
// block and body. A Host header is synthesised when the capture lacks one.
func rawHTTPRequest(rep *model.Report, f *model.Finding) (header, body string) {
	if f == nil || f.Request == nil {
		return "", ""
	}
	request := f.Request
	method := strings.TrimSpace(request.Method)
	if method == "" {
		method = "GET"
	}
	target := strings.TrimSpace(request.URL)
	if target == "" {
		target = strings.TrimSpace(sarifURI(rep, f))
	}
	requestURI, hostHeader := target, ""
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		hostHeader = u.Host
		if uri := u.RequestURI(); uri != "" {
			requestURI = uri
		}
	}
	if requestURI == "" {
		requestURI = "/"
	}
	var b strings.Builder
	b.WriteString(method + " " + firstLine(requestURI) + " HTTP/1.1\r\n")
	if !hasHeader(request.Headers, "Host") && hostHeader != "" {
		b.WriteString("Host: " + hostHeader + "\r\n")
	}
	for _, line := range sortedHeaders(request.Headers) {
		b.WriteString(line + "\r\n")
	}
	b.WriteString("\r\n")
	return b.String(), request.Body
}

// rawHTTPResponse renders captured response evidence as a raw HTTP/1.1 header
// block and body.
func rawHTTPResponse(f *model.Finding) (header, body string) {
	if f == nil || f.Response == nil {
		return "", ""
	}
	response := f.Response
	status := response.Status
	if status <= 0 {
		status = http.StatusOK
	}
	statusLine := fmt.Sprintf("HTTP/1.1 %d", status)
	if text := http.StatusText(status); text != "" {
		statusLine += " " + text
	}
	var b strings.Builder
	b.WriteString(statusLine + "\r\n")
	for _, line := range sortedHeaders(response.Headers) {
		b.WriteString(line + "\r\n")
	}
	b.WriteString("\r\n")
	return b.String(), response.Body
}

// requestMethod returns the captured request method or GET as a fallback.
func requestMethod(f *model.Finding) string {
	if f != nil && f.Request != nil {
		if method := strings.TrimSpace(f.Request.Method); method != "" {
			return method
		}
	}
	return "GET"
}

// exportURL strips embedded HTTP basic-auth credentials from a URL so exports
// never leak a user:password@host pair that redaction patterns do not catch.
func exportURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User == nil {
		return raw
	}
	parsed.User = url.User("redacted")
	return parsed.String()
}

// hasHeader reports whether headers contains name, case-insensitively.
func hasHeader(headers map[string]string, name string) bool {
	for key := range headers {
		if strings.EqualFold(strings.TrimSpace(key), name) {
			return true
		}
	}
	return false
}

// cleanList trims and drops empty entries from a string slice.
func cleanList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// firstLine strips any line break from a value that must stay on one line.
func firstLine(value string) string {
	if index := strings.IndexAny(value, "\r\n"); index >= 0 {
		return value[:index]
	}
	return value
}

// xmlText escapes and sanitises s for XML element content.
func xmlText(s string) string {
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(sanitizeText(s))); err != nil {
		return ""
	}
	return b.String()
}

// xmlCDATA wraps s in a CDATA section, splitting the section around any
// "]]>" terminator so the document stays well-formed.
func xmlCDATA(s string) string {
	s = strings.ReplaceAll(sanitizeText(s), "]]>", "]]]]><![CDATA[>")
	return "<![CDATA[" + s + "]]>"
}

// xmlAttr escapes s for use inside a double-quoted XML attribute.
func xmlAttr(s string) string {
	return strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
		"\n", "&#xA;",
		"\r", "&#xD;",
		"\t", "&#x9;",
	).Replace(sanitizeText(s))
}
