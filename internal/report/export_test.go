package report

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"strconv"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// exportFixtureReport returns the shared renderer fixture used by the export
// tests. Credential material is injected by addSecrets where needed.
func exportFixtureReport() *model.Report {
	return fixtureReport()
}

// findingByID returns the finding with the given ID from a report fixture.
func findingByID(rep *model.Report, id string) *model.Finding {
	for _, finding := range rep.Findings {
		if finding != nil && finding.ID == id {
			return finding
		}
	}
	return nil
}

// addSecrets injects credential-shaped values into HTTP evidence so the
// redaction tests have something to look for.
func addSecrets(f *model.Finding) {
	if f == nil {
		return
	}
	f.Evidence = "Authorization: Bearer super-secret-token-123456\nHTTP 200 disclosed Keycloak version 26.0.7"
	if f.Request == nil {
		f.Request = &model.HTTPEvidence{Method: "GET"}
	}
	if f.Request.Headers == nil {
		f.Request.Headers = map[string]string{}
	}
	f.Request.Headers["Authorization"] = "Bearer super-secret-token-123456"
	f.Request.Body = "grant_type=password&client_secret=shh-secret&username=admin"
	if f.Response == nil {
		f.Response = &model.HTTPEvidence{Status: 200}
	}
	if f.Response.Headers == nil {
		f.Response.Headers = map[string]string{}
	}
	f.Response.Headers["Set-Cookie"] = "KEYCLOAK_SESSION=session-secret-value"
}

// renderExportOutput renders rep in format and fails the test on error.
func renderExportOutput(t *testing.T, rep *model.Report, format string, opts ExportOptions) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderExport(rep, format, &buf, opts); err != nil {
		t.Fatalf("RenderExport(%q) returned error: %v", format, err)
	}
	if buf.Len() == 0 {
		t.Fatalf("RenderExport(%q) produced empty output", format)
	}
	return buf.String()
}

// Burp XML document model used by the tests. It mirrors the documented issue
// XML format produced by Burp Suite.
type testBurpRequestResponse struct {
	Request  *testBurpRequest  `xml:"request"`
	Response *testBurpResponse `xml:"response"`
}

type testBurpRequest struct {
	Method string `xml:"method,attr"`
	Base64 string `xml:"base64,attr"`
	Value  string `xml:",chardata"`
}

type testBurpResponse struct {
	Base64 string `xml:"base64,attr"`
	Value  string `xml:",chardata"`
}

type testBurpIssue struct {
	SerialNumber          string                   `xml:"serialNumber"`
	Type                  string                   `xml:"type"`
	Name                  string                   `xml:"name"`
	Host                  string                   `xml:"host"`
	Path                  string                   `xml:"path"`
	Location              string                   `xml:"location"`
	Severity              string                   `xml:"severity"`
	Confidence            string                   `xml:"confidence"`
	IssueBackground       string                   `xml:"issueBackground"`
	RemediationBackground string                   `xml:"remediationBackground"`
	References            string                   `xml:"references"`
	Classifications       string                   `xml:"vulnerabilityClassifications"`
	IssueDetail           string                   `xml:"issueDetail"`
	RequestResponse       *testBurpRequestResponse `xml:"requestresponse"`
}

type testBurpDocument struct {
	XMLName     xml.Name        `xml:"issues"`
	BurpVersion string          `xml:"burpVersion,attr"`
	ExportTime  string          `xml:"exportTime,attr"`
	Issues      []testBurpIssue `xml:"issue"`
}

// ZAP traditional JSON document model used by the tests.
type testZAPInstance struct {
	ID             string `json:"id"`
	URI            string `json:"uri"`
	NodeName       string `json:"nodeName"`
	Method         string `json:"method"`
	Param          string `json:"param"`
	Attack         string `json:"attack"`
	Evidence       string `json:"evidence"`
	OtherInfo      string `json:"otherinfo"`
	RequestHeader  string `json:"request-header"`
	RequestBody    string `json:"request-body"`
	ResponseHeader string `json:"response-header"`
	ResponseBody   string `json:"response-body"`
}

type testZAPTag struct {
	Tag  string `json:"tag"`
	Link string `json:"link"`
}

type testZAPAlert struct {
	PluginID   string            `json:"pluginid"`
	AlertRef   string            `json:"alertRef"`
	Alert      string            `json:"alert"`
	Name       string            `json:"name"`
	RiskCode   string            `json:"riskcode"`
	Confidence string            `json:"confidence"`
	RiskDesc   string            `json:"riskdesc"`
	Desc       string            `json:"desc"`
	Instances  []testZAPInstance `json:"instances"`
	Count      string            `json:"count"`
	Systemic   bool              `json:"systemic"`
	Solution   string            `json:"solution"`
	OtherInfo  string            `json:"otherinfo"`
	Reference  string            `json:"reference"`
	CWEID      string            `json:"cweid"`
	WASCID     string            `json:"wascid"`
	SourceID   string            `json:"sourceid"`
	Tags       []testZAPTag      `json:"tags"`
}

type testZAPSite struct {
	Name   string         `json:"@name"`
	Host   string         `json:"@host"`
	Port   string         `json:"@port"`
	SSL    string         `json:"@ssl"`
	Alerts []testZAPAlert `json:"alerts"`
}

type testZAPDocument struct {
	ProgramName string        `json:"@programName"`
	Version     string        `json:"@version"`
	Generated   string        `json:"@generated"`
	Sites       []testZAPSite `json:"site"`
}

// parseBurpExport parses a Burp export and fails the test if it is not
// well-formed XML.
func parseBurpExport(t *testing.T, output string) testBurpDocument {
	t.Helper()
	var doc testBurpDocument
	if err := xml.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("Burp export is not well-formed XML: %v\n%s", err, output)
	}
	if doc.XMLName.Local != "issues" {
		t.Fatalf("Burp export root element = %q, want issues", doc.XMLName.Local)
	}
	return doc
}

// parseZAPExport parses a ZAP export and fails the test if it is not valid JSON
// or does not use the traditional report layout.
func parseZAPExport(t *testing.T, output string) testZAPDocument {
	t.Helper()
	if !json.Valid([]byte(output)) {
		t.Fatalf("ZAP export is not valid JSON:\n%s", output)
	}
	var doc testZAPDocument
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("decode ZAP export: %v", err)
	}
	if len(doc.Sites) != 1 {
		t.Fatalf("ZAP export has %d sites, want 1", len(doc.Sites))
	}
	return doc
}

func TestExportFormats(t *testing.T) {
	wantFormats := []string{"burp", "zap"}
	got := ExportFormats()
	if len(got) != len(wantFormats) {
		t.Fatalf("ExportFormats() = %v, want %v", got, wantFormats)
	}
	for i := range wantFormats {
		if got[i] != wantFormats[i] {
			t.Errorf("ExportFormats()[%d] = %q, want %q", i, got[i], wantFormats[i])
		}
	}

	normalizeCases := map[string]string{
		"burp":    "burp",
		" BURP ":  "burp",
		"zap":     "zap",
		"Zap":     "zap",
		"\tzap\n": "zap",
	}
	for input, want := range normalizeCases {
		if canonical, err := NormalizeExportFormat(input); err != nil || canonical != want {
			t.Errorf("NormalizeExportFormat(%q) = (%q, %v), want (%q, nil)", input, canonical, err, want)
		}
	}
	for _, invalid := range []string{"", "xml", "sarif", "burp-xml", "zap-json"} {
		if _, err := NormalizeExportFormat(invalid); err == nil {
			t.Errorf("NormalizeExportFormat(%q) returned nil error", invalid)
		} else if !strings.Contains(err.Error(), "unsupported export format") {
			t.Errorf("NormalizeExportFormat(%q) error = %v, want unsupported format error", invalid, err)
		}
	}

	suffixCases := map[string]string{
		"burp": "xml",
		"zap":  "json",
		"BURP": "xml",
		"":     "txt",
		"xml":  "txt",
	}
	for format, want := range suffixCases {
		if suffix := ExportSuffix(format); suffix != want {
			t.Errorf("ExportSuffix(%q) = %q, want %q", format, suffix, want)
		}
	}
}

func TestRenderExportBurp(t *testing.T) {
	rep := exportFixtureReport()
	addSecrets(findingByID(rep, "cve-2026-18963"))
	output := renderExportOutput(t, rep, ExportFormatBurp, ExportOptions{ShowSecrets: true})

	if !strings.HasPrefix(output, "<?xml") {
		t.Fatalf("Burp export does not start with an XML declaration")
	}
	if !strings.Contains(output, "<!DOCTYPE issues [") {
		t.Errorf("Burp export is missing the issue XML DOCTYPE")
	}

	doc := parseBurpExport(t, output)
	if doc.BurpVersion != "keyclohack/0.1.0" {
		t.Errorf("burpVersion = %q, want keyclohack/0.1.0", doc.BurpVersion)
	}
	wantTime := rep.FinishedAt.UTC().Format(burpExportTimeLayout)
	if doc.ExportTime != wantTime {
		t.Errorf("exportTime = %q, want %q", doc.ExportTime, wantTime)
	}
	if len(doc.Issues) != len(rep.Findings) {
		t.Fatalf("exported %d issues, want %d", len(doc.Issues), len(rep.Findings))
	}

	var cve *testBurpIssue
	var info *testBurpIssue
	for i := range doc.Issues {
		issue := &doc.Issues[i]
		switch {
		case strings.Contains(issue.Name, "CVE-2026-18963"):
			cve = issue
		case strings.Contains(issue.Name, "version disclosed"):
			info = issue
		}
	}
	if cve == nil {
		t.Fatalf("exported issues do not contain the CVE finding: %+v", doc.Issues)
	}
	if info == nil {
		t.Fatalf("exported issues do not contain the info finding: %+v", doc.Issues)
	}

	if cve.Severity != "High" {
		t.Errorf("critical finding severity = %q, want High", cve.Severity)
	}
	if cve.Confidence != "Certain" {
		t.Errorf("critical finding confidence = %q, want Certain", cve.Confidence)
	}
	if cve.Host != "https://kc.example.com" {
		t.Errorf("host = %q, want https://kc.example.com", cve.Host)
	}
	if cve.Path != "/auth/admin/serverinfo" {
		t.Errorf("path = %q, want /auth/admin/serverinfo", cve.Path)
	}
	if cve.Location != "https://kc.example.com/auth/admin/serverinfo" {
		t.Errorf("location = %q, want the finding endpoint", cve.Location)
	}
	for _, needle := range []string{"Crafted requests", "Impact", "unauthenticated attacker"} {
		mustContain(t, cve.IssueBackground, needle, "burp issueBackground")
	}
	mustContain(t, cve.RemediationBackground, "Upgrade Keycloak", "burp remediationBackground")
	mustContain(t, cve.References, "GHSA-test", "burp references")
	mustContain(t, cve.Classifications, "CVE-2026-18963", "burp vulnerabilityClassifications")
	mustContain(t, cve.Classifications, "https://nvd.nist.gov/vuln/detail/CVE-2026-18963", "burp vulnerabilityClassifications")
	mustContain(t, cve.Classifications, "tag: cve", "burp vulnerabilityClassifications")
	mustContain(t, cve.IssueDetail, "CVSS: 9.8", "burp issueDetail")
	mustContain(t, cve.IssueDetail, "mapped to High", "burp issueDetail")
	mustContain(t, cve.IssueDetail, "Evidence:", "burp issueDetail")

	if _, err := strconv.ParseInt(cve.SerialNumber, 10, 64); err != nil {
		t.Errorf("serialNumber %q is not numeric: %v", cve.SerialNumber, err)
	}
	if _, err := strconv.ParseInt(cve.Type, 10, 32); err != nil {
		t.Errorf("issue type %q is not numeric: %v", cve.Type, err)
	}

	if cve.RequestResponse == nil || cve.RequestResponse.Request == nil {
		t.Fatalf("critical issue is missing captured request evidence")
	}
	if cve.RequestResponse.Request.Method != "GET" {
		t.Errorf("request method = %q, want GET", cve.RequestResponse.Request.Method)
	}
	if cve.RequestResponse.Request.Base64 != "true" {
		t.Errorf("request base64 = %q, want true", cve.RequestResponse.Request.Base64)
	}
	rawRequest, err := base64.StdEncoding.DecodeString(cve.RequestResponse.Request.Value)
	if err != nil {
		t.Fatalf("decode exported request: %v", err)
	}
	request := string(rawRequest)
	for _, needle := range []string{"GET /auth/realms/master/.well-known/openid-configuration HTTP/1.1", "Host: kc.example.com", "Authorization: Bearer super-secret-token-123456"} {
		mustContain(t, request, needle, "burp request")
	}
	if cve.RequestResponse.Response == nil {
		t.Fatalf("critical issue is missing captured response evidence")
	}
	if cve.RequestResponse.Response.Base64 != "true" {
		t.Errorf("response base64 = %q, want true", cve.RequestResponse.Response.Base64)
	}
	rawResponse, err := base64.StdEncoding.DecodeString(cve.RequestResponse.Response.Value)
	if err != nil {
		t.Fatalf("decode exported response: %v", err)
	}
	response := string(rawResponse)
	for _, needle := range []string{"HTTP/1.1 200 OK", "Server: Keycloak/26.0.7", "\"issuer\""} {
		mustContain(t, response, needle, "burp response")
	}

	if info.Severity != "Information" {
		t.Errorf("info finding severity = %q, want Information", info.Severity)
	}
	if info.RequestResponse != nil {
		t.Errorf("finding without captured request should not have a requestresponse block")
	}
	mustContain(t, info.IssueDetail, "Evidence:", "burp info issueDetail")

	if second := renderExportOutput(t, rep, ExportFormatBurp, ExportOptions{ShowSecrets: true}); second != output {
		t.Errorf("Burp export is not deterministic")
	}
}

func TestRenderExportZAP(t *testing.T) {
	rep := exportFixtureReport()
	addSecrets(findingByID(rep, "cve-2026-18963"))
	output := renderExportOutput(t, rep, ExportFormatZAP, ExportOptions{ShowSecrets: true})
	doc := parseZAPExport(t, output)

	if doc.ProgramName != "keyclohack" {
		t.Errorf("@programName = %q, want keyclohack", doc.ProgramName)
	}
	if doc.Version != "0.1.0" {
		t.Errorf("@version = %q, want 0.1.0", doc.Version)
	}
	wantTime := rep.FinishedAt.UTC().Format(zapTimeLayout)
	if doc.Generated != wantTime {
		t.Errorf("@generated = %q, want %q", doc.Generated, wantTime)
	}

	site := doc.Sites[0]
	if site.Name != "https://kc.example.com" {
		t.Errorf("site @name = %q, want https://kc.example.com", site.Name)
	}
	if site.Host != "kc.example.com" {
		t.Errorf("site @host = %q, want kc.example.com", site.Host)
	}
	if site.Port != "443" {
		t.Errorf("site @port = %q, want 443", site.Port)
	}
	if site.SSL != "true" {
		t.Errorf("site @ssl = %q, want true", site.SSL)
	}
	if len(site.Alerts) != len(rep.Findings) {
		t.Fatalf("exported %d alerts, want %d", len(site.Alerts), len(rep.Findings))
	}

	ordered := sortedFindings(rep.Findings)
	if site.Alerts[0].Alert != ordered[0].Name {
		t.Errorf("first alert = %q, want critical finding %q", site.Alerts[0].Alert, ordered[0].Name)
	}

	var cve *testZAPAlert
	var info *testZAPAlert
	for i := range site.Alerts {
		alert := &site.Alerts[i]
		switch {
		case strings.Contains(alert.Alert, "CVE-2026-18963"):
			cve = alert
		case strings.Contains(alert.Alert, "version disclosed"):
			info = alert
		}
	}
	if cve == nil || info == nil {
		t.Fatalf("exported alerts are missing expected findings: %+v", site.Alerts)
	}

	if cve.RiskCode != "3" {
		t.Errorf("critical riskcode = %q, want 3", cve.RiskCode)
	}
	if cve.Confidence != "3" {
		t.Errorf("certain confidence = %q, want 3", cve.Confidence)
	}
	if cve.RiskDesc != "High (High)" {
		t.Errorf("riskdesc = %q, want High (High)", cve.RiskDesc)
	}
	for _, needle := range []string{"Crafted requests", "Impact", "unauthenticated attacker"} {
		mustContain(t, cve.Desc, needle, "zap desc")
	}
	mustContain(t, cve.Solution, "Upgrade Keycloak", "zap solution")
	mustContain(t, cve.Reference, "GHSA-test", "zap reference")
	for _, needle := range []string{"keyclohack finding: cve-2026-18963", "CVE-2026-18963", "original severity: critical", "mapped to High", "Evidence:"} {
		mustContain(t, cve.OtherInfo, needle, "zap otherinfo")
	}
	if cve.Count != "1" {
		t.Errorf("alert count = %q, want 1", cve.Count)
	}
	if cve.Systemic {
		t.Errorf("systemic = true, want false")
	}
	if len(cve.Instances) != 1 {
		t.Fatalf("alert has %d instances, want 1", len(cve.Instances))
	}
	instance := cve.Instances[0]
	if instance.URI != "https://kc.example.com/auth/admin/serverinfo" {
		t.Errorf("instance uri = %q, want the finding endpoint", instance.URI)
	}
	if instance.Method != "GET" {
		t.Errorf("instance method = %q, want GET", instance.Method)
	}
	for _, needle := range []string{"GET /auth/realms/master/.well-known/openid-configuration HTTP/1.1", "Host: kc.example.com", "Authorization: Bearer super-secret-token-123456"} {
		mustContain(t, instance.RequestHeader, needle, "zap request-header")
	}
	mustContain(t, instance.RequestBody, "client_secret=shh-secret", "zap request-body")
	for _, needle := range []string{"HTTP/1.1 200 OK", "Server: Keycloak/26.0.7"} {
		mustContain(t, instance.ResponseHeader, needle, "zap response-header")
	}
	mustContain(t, instance.ResponseBody, "\"issuer\"", "zap response-body")

	foundCVETag, foundPlainTag := false, false
	for _, tag := range cve.Tags {
		if tag.Tag == "CVE-2026-18963" && tag.Link == "https://nvd.nist.gov/vuln/detail/CVE-2026-18963" {
			foundCVETag = true
		}
		if tag.Tag == "cve" {
			foundPlainTag = true
		}
	}
	if !foundCVETag || !foundPlainTag {
		t.Errorf("alert tags = %+v, want CVE tag with NVD link and cve tag", cve.Tags)
	}

	if info.RiskCode != "0" {
		t.Errorf("info riskcode = %q, want 0", info.RiskCode)
	}
	if info.RiskDesc != "Informational (High)" {
		t.Errorf("info riskdesc = %q, want Informational (High)", info.RiskDesc)
	}

	if second := renderExportOutput(t, rep, ExportFormatZAP, ExportOptions{ShowSecrets: true}); second != output {
		t.Errorf("ZAP export is not deterministic")
	}
}

func TestRenderExportRedactsCredentials(t *testing.T) {
	rep := exportFixtureReport()
	cve := findingByID(rep, "cve-2026-18963")
	if cve == nil {
		t.Fatalf("fixture is missing the cve-2026-18963 finding")
	}
	addSecrets(cve)
	cve.Endpoint = "https://user:pass-secret@kc.example.com/auth/admin/serverinfo"

	secrets := []string{"super-secret-token-123456", "shh-secret", "session-secret-value", "pass-secret"}
	for _, format := range ExportFormats() {
		redacted := renderExportOutput(t, rep, format, ExportOptions{})
		for _, secret := range secrets {
			mustNotContain(t, redacted, secret, format+" redacted export")
		}
		mustContain(t, redacted, "<redacted>", format+" redacted export")
		mustContain(t, redacted, "redacted@kc.example.com", format+" url userinfo redaction")

		leaky := renderExportOutput(t, rep, format, ExportOptions{ShowSecrets: true})
		mustContain(t, leaky, "pass-secret", format+" show-secrets")
		switch format {
		case ExportFormatBurp:
			doc := parseBurpExport(t, leaky)
			var issue *testBurpIssue
			for i := range doc.Issues {
				if strings.Contains(doc.Issues[i].Name, "CVE-2026-18963") {
					issue = &doc.Issues[i]
				}
			}
			if issue == nil || issue.RequestResponse == nil || issue.RequestResponse.Request == nil {
				t.Fatalf("show-secrets Burp export is missing captured request")
			}
			decoded, err := base64.StdEncoding.DecodeString(issue.RequestResponse.Request.Value)
			if err != nil {
				t.Fatalf("decode show-secrets request: %v", err)
			}
			mustContain(t, string(decoded), "super-secret-token-123456", "burp show-secrets")
		case ExportFormatZAP:
			mustContain(t, leaky, "super-secret-token-123456", "zap show-secrets")
		}
	}
}

func TestRenderExportEscapesHostileContent(t *testing.T) {
	rep := exportFixtureReport()
	cve := findingByID(rep, "cve-2026-18963")
	if cve == nil {
		t.Fatalf("fixture is missing the cve-2026-18963 finding")
	}
	hostileName := "Hostile ]]> name <script>alert('x')</script> & more"
	cve.Name = hostileName
	cve.Evidence = "payload ]]> escaped <script>alert('x')</script> & done"

	burp := renderExportOutput(t, rep, ExportFormatBurp, ExportOptions{ShowSecrets: true})
	doc := parseBurpExport(t, burp)
	var exported *testBurpIssue
	for i := range doc.Issues {
		if strings.Contains(doc.Issues[i].Name, "Hostile") {
			exported = &doc.Issues[i]
		}
	}
	if exported == nil {
		t.Fatalf("hostile finding missing from Burp export")
	}
	if exported.Name != sanitizeText(hostileName) {
		t.Errorf("Burp name round-trip = %q, want %q", exported.Name, sanitizeText(hostileName))
	}
	mustContain(t, exported.IssueDetail, "]]> escaped", "burp issueDetail")

	zap := renderExportOutput(t, rep, ExportFormatZAP, ExportOptions{ShowSecrets: true})
	zapDoc := parseZAPExport(t, zap)
	var exportedAlert *testZAPAlert
	for i := range zapDoc.Sites[0].Alerts {
		if strings.Contains(zapDoc.Sites[0].Alerts[i].Alert, "Hostile") {
			exportedAlert = &zapDoc.Sites[0].Alerts[i]
		}
	}
	if exportedAlert == nil {
		t.Fatalf("hostile finding missing from ZAP export")
	}
	if exportedAlert.Alert != hostileName {
		t.Errorf("ZAP alert round-trip = %q, want %q", exportedAlert.Alert, hostileName)
	}
	if len(exportedAlert.Instances) != 1 || !strings.Contains(exportedAlert.Instances[0].Evidence, "]]> escaped") {
		t.Errorf("ZAP evidence did not round-trip: %+v", exportedAlert.Instances)
	}
}

func TestRenderExportEmptyReport(t *testing.T) {
	rep := &model.Report{
		Tool:    "keyclohack",
		Version: "0.1.0",
		Target:  model.TargetInfo{URL: "https://kc.example.com"},
	}
	burp := parseBurpExport(t, renderExportOutput(t, rep, ExportFormatBurp, ExportOptions{}))
	if len(burp.Issues) != 0 {
		t.Errorf("empty report exported %d Burp issues, want 0", len(burp.Issues))
	}
	if burp.ExportTime != "" {
		t.Errorf("empty report exportTime = %q, want empty", burp.ExportTime)
	}

	zap := parseZAPExport(t, renderExportOutput(t, rep, ExportFormatZAP, ExportOptions{}))
	if len(zap.Sites[0].Alerts) != 0 {
		t.Errorf("empty report exported %d ZAP alerts, want 0", len(zap.Sites[0].Alerts))
	}
	if zap.Generated != "" {
		t.Errorf("empty report @generated = %q, want empty", zap.Generated)
	}
	if zap.Sites[0].Name != "https://kc.example.com" {
		t.Errorf("empty report site = %q, want target URL", zap.Sites[0].Name)
	}
}

func TestRenderExportToleratesNilFindings(t *testing.T) {
	rep := exportFixtureReport()
	rep.Findings = append(rep.Findings, nil)
	parseBurpExport(t, renderExportOutput(t, rep, ExportFormatBurp, ExportOptions{}))
	parseZAPExport(t, renderExportOutput(t, rep, ExportFormatZAP, ExportOptions{}))
}

func TestRenderExportErrors(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderExport(nil, ExportFormatBurp, &buf, ExportOptions{}); err == nil {
		t.Errorf("RenderExport(nil report) returned nil error")
	} else if !strings.Contains(err.Error(), "nil report") {
		t.Errorf("RenderExport(nil report) error = %v, want nil report error", err)
	}
	if err := RenderExport(fixtureReport(), "xml", &buf, ExportOptions{}); err == nil {
		t.Errorf("RenderExport(unknown format) returned nil error")
	} else if !strings.Contains(err.Error(), "unsupported export format") {
		t.Errorf("RenderExport(unknown format) error = %v, want unsupported format error", err)
	}
	if err := RenderExport(fixtureReport(), ExportFormatZAP, nil, ExportOptions{}); err == nil {
		t.Errorf("RenderExport(nil writer) returned nil error")
	} else if !strings.Contains(err.Error(), "nil writer") {
		t.Errorf("RenderExport(nil writer) error = %v, want nil writer error", err)
	}
}

func TestLoadReport(t *testing.T) {
	rep := fixtureReport()
	var buf bytes.Buffer
	if err := RenderJSON(rep, &buf, Options{}); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	loaded, err := LoadReport(buf.Bytes())
	if err != nil {
		t.Fatalf("LoadReport(valid report) returned error: %v", err)
	}
	if loaded.Tool != rep.Tool || loaded.Version != rep.Version {
		t.Errorf("loaded tool metadata = %q/%q, want %q/%q", loaded.Tool, loaded.Version, rep.Tool, rep.Version)
	}
	if loaded.Target.URL != rep.Target.URL {
		t.Errorf("loaded target = %q, want %q", loaded.Target.URL, rep.Target.URL)
	}
	if len(loaded.Findings) != len(rep.Findings) {
		t.Errorf("loaded %d findings, want %d", len(loaded.Findings), len(rep.Findings))
	}

	clean, err := json.Marshal(&model.Report{Tool: "keyclohack", Target: model.TargetInfo{URL: "https://kc.example.com"}})
	if err != nil {
		t.Fatalf("marshal clean report: %v", err)
	}
	if _, err := LoadReport(clean); err != nil {
		t.Errorf("LoadReport(clean report) returned error: %v", err)
	}

	malformed := map[string][]byte{
		"nil input":          nil,
		"empty input":        []byte("   \n\t "),
		"truncated json":     []byte("{"),
		"invalid json":       []byte("{\"findings\": ["),
		"json array":         []byte("[]"),
		"json null":          []byte("null"),
		"wrong field type":   []byte("{\"findings\": \"nope\"}"),
		"unrelated document": []byte("{\"hello\": \"world\"}"),
		"trailing data":      []byte("{\"tool\": \"keyclohack\"} {}"),
	}
	for name, input := range malformed {
		if _, err := LoadReport(input); err == nil {
			t.Errorf("LoadReport(%s) returned nil error", name)
		}
	}
}
