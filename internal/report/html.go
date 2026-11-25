package report

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// htmlReportView is the template model for the standalone HTML report.
type htmlReportView struct {
	Title        string
	Tool         string
	ToolVersion  string
	ToolHomepage string
	Generated    string
	RiskSummary  string
	Target       htmlTargetView
	StatsRows    []htmlStatView
	Total        int
	Findings     []htmlFindingView
	Modules      []htmlModuleView
	Errors       []string
	HasFindings  bool
	HasModules   bool
}

type htmlTargetView struct {
	URL            string
	BaseURL        string
	AuthPrefix     string
	VersionDisplay string
	VersionHint    string
	Server         string
	Realm          string
	Realms         string
	Clients        string
	Authenticated  string
	Started        string
	Finished       string
	Duration       string
}

type htmlStatView struct {
	Label string
	Count int
	Class string
}

type htmlFindingView struct {
	Index          int
	Name           string
	Severity       string
	SeverityClass  string
	Module         string
	Category       string
	Confidence     string
	Realm          string
	Endpoint       string
	CVEs           string
	CVSS           string
	Tags           string
	Description    string
	Impact         string
	Remediation    string
	Evidence       string
	References     []string
	HasDescription bool
	HasImpact      bool
	HasRemediation bool
	HasEvidence    bool
	HasReferences  bool
}

type htmlModuleView struct {
	ID          string
	Name        string
	Findings    int
	Duration    string
	Status      string
	StatusClass string
	Error       string
	Skipped     string
}

// htmlTemplateText is a single self-contained document: embedded CSS, no
// external assets, print friendly, with collapsible evidence blocks.
const htmlTemplateText = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="keyclohack">
<title>{{.Title}}</title>
<style>
:root {
  --bg: #f6f8fa;
  --panel: #ffffff;
  --text: #1f2328;
  --muted: #656d76;
  --border: #d0d7de;
  --critical: #cf222e;
  --high: #bc4c00;
  --medium: #9a6700;
  --low: #0969da;
  --info: #6e7781;
  --accent: #0969da;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  font-size: 15px;
}
a { color: var(--accent); overflow-wrap: anywhere; }
code, pre {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
}
.wrap { max-width: 1040px; margin: 0 auto; padding: 0 24px; }
.muted { color: var(--muted); }
.page-header {
  background: #0d1117;
  color: #f0f3f6;
  padding: 34px 0 28px;
  border-bottom: 4px solid var(--critical);
}
.page-header .eyebrow {
  text-transform: uppercase;
  letter-spacing: .08em;
  font-size: 12px;
  color: #9aa4b2;
  margin: 0 0 8px;
}
.page-header h1 { margin: 0 0 10px; font-size: 28px; line-height: 1.25; }
.subtitle { margin: 4px 0; color: #c9d1d9; }
.page-header .muted { color: #9aa4b2; }
.section {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 22px 24px;
  margin: 24px 0;
}
.section h2 { margin: 0 0 14px; font-size: 20px; }
.risk-summary { font-size: 15.5px; margin: 0 0 16px; }
.cards { display: flex; flex-wrap: wrap; gap: 10px; margin: 0 0 18px; }
.card {
  min-width: 104px;
  border: 1px solid var(--border);
  border-left-width: 5px;
  border-radius: 8px;
  padding: 10px 14px;
  background: #fbfcfd;
}
.card-label {
  display: block;
  font-size: 11px;
  letter-spacing: .06em;
  text-transform: uppercase;
  color: var(--muted);
}
.card-count { font-size: 24px; font-weight: 700; }
.card.sev-critical { border-left-color: var(--critical); }
.card.sev-high { border-left-color: var(--high); }
.card.sev-medium { border-left-color: var(--medium); }
.card.sev-low { border-left-color: var(--low); }
.card.sev-info { border-left-color: var(--info); }
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  color: #ffffff;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .05em;
  text-transform: uppercase;
  white-space: nowrap;
}
.sev-badge-critical { background: var(--critical); }
.sev-badge-high { background: var(--high); }
.sev-badge-medium { background: var(--medium); }
.sev-badge-low { background: var(--low); }
.sev-badge-info { background: var(--info); }
.sev-badge-unknown { background: var(--muted); }
table.data { width: 100%; border-collapse: collapse; margin: 6px 0 2px; }
table.data th, table.data td {
  border: 1px solid var(--border);
  padding: 7px 10px;
  text-align: left;
  vertical-align: top;
}
table.data thead th {
  background: #f6f8fa;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: .04em;
  color: var(--muted);
}
table.data .num { text-align: right; white-space: nowrap; }
table.kv th { width: 190px; background: #f6f8fa; font-weight: 600; }
table.compact th, table.compact td { padding: 5px 9px; font-size: 14px; }
table.data tr.total td { font-weight: 700; background: #f6f8fa; }
.finding {
  border: 1px solid var(--border);
  border-left: 5px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
  margin: 0 0 20px;
  background: var(--panel);
}
.finding.sev-border-critical { border-left-color: var(--critical); }
.finding.sev-border-high { border-left-color: var(--high); }
.finding.sev-border-medium { border-left-color: var(--medium); }
.finding.sev-border-low { border-left-color: var(--low); }
.finding.sev-border-info { border-left-color: var(--info); }
.finding-header { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 10px; }
.finding-header h3 { margin: 0; font-size: 17px; line-height: 1.35; }
.finding .index { color: var(--muted); font-weight: 400; margin-right: 4px; }
.finding h4 {
  margin: 16px 0 6px;
  font-size: 13px;
  text-transform: uppercase;
  letter-spacing: .05em;
  color: var(--muted);
}
.finding p { margin: 6px 0; }
.evidence-details { margin: 12px 0 4px; }
.evidence-details summary { cursor: pointer; font-weight: 600; color: var(--accent); padding: 4px 0; }
pre.evidence {
  background: #0d1117;
  color: #e6edf3;
  padding: 14px;
  border-radius: 8px;
  overflow-x: auto;
  font-size: 12.5px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 520px;
  overflow-y: auto;
}
ul.refs li, ul.errors li { margin: 4px 0; overflow-wrap: anywhere; }
.toolbar { margin: 0 0 16px; }
.toolbar button {
  margin-right: 8px;
  padding: 6px 12px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: #f6f8fa;
  color: var(--text);
  cursor: pointer;
  font-size: 13px;
}
.toolbar button:hover { background: #eef1f4; }
.status-ok { color: #1a7f37; }
.status-error { color: var(--critical); font-weight: 600; }
.status-skipped { color: var(--medium); }
.page-footer {
  border-top: 1px solid var(--border);
  margin-top: 32px;
  padding: 22px 0 40px;
  color: var(--muted);
  font-size: 13px;
}
.page-footer .wrap p { margin: 4px 0; }
@media (max-width: 640px) {
  .cards { gap: 8px; }
  table.kv th { width: auto; }
  .finding-header { display: block; }
}
@media print {
  body { background: #ffffff; font-size: 12px; }
  .section, .finding { break-inside: avoid; page-break-inside: avoid; }
  .no-print { display: none !important; }
  pre.evidence { max-height: none; }
  details.evidence-details > summary { display: none; }
}
</style>
</head>
<body>
<header class="page-header">
  <div class="wrap">
    <p class="eyebrow">{{.Tool}} {{.ToolVersion}} &middot; authorized security assessment</p>
    <h1>{{.Title}}</h1>
    <p class="subtitle">Target: <strong>{{.Target.URL}}</strong></p>
    <p class="subtitle muted">Started {{.Target.Started}} &middot; Finished {{.Target.Finished}} &middot; {{.Target.Duration}}</p>
  </div>
</header>
<main class="wrap">
  <section class="section" id="summary">
    <h2>Executive Summary</h2>
    <p class="risk-summary">{{.RiskSummary}}</p>
    <div class="cards">
      {{range .StatsRows}}
      <div class="card sev-{{.Class}}"><span class="card-label">{{.Label}}</span><span class="card-count">{{.Count}}</span></div>
      {{end}}
    </div>
    <table class="data summary-table">
      <thead><tr><th>Severity</th><th class="num">Findings</th></tr></thead>
      <tbody>
        {{range .StatsRows}}<tr><td><span class="badge sev-badge-{{.Class}}">{{.Label}}</span></td><td class="num">{{.Count}}</td></tr>{{end}}
        <tr class="total"><td>Total</td><td class="num">{{.Total}}</td></tr>
      </tbody>
    </table>
  </section>
  <section class="section" id="target">
    <h2>Target Details</h2>
    <table class="data kv">
      <tbody>
        <tr><th>URL</th><td>{{.Target.URL}}</td></tr>
        <tr><th>Base URL</th><td>{{.Target.BaseURL}}</td></tr>
        <tr><th>Auth prefix</th><td>{{.Target.AuthPrefix}}</td></tr>
        <tr><th>Keycloak version</th><td>{{.Target.VersionDisplay}}</td></tr>
        <tr><th>Version hint</th><td>{{.Target.VersionHint}}</td></tr>
        <tr><th>Server</th><td>{{.Target.Server}}</td></tr>
        <tr><th>Realm</th><td>{{.Target.Realm}}</td></tr>
        <tr><th>Realms</th><td>{{.Target.Realms}}</td></tr>
        <tr><th>Clients</th><td>{{.Target.Clients}}</td></tr>
        <tr><th>Authenticated</th><td>{{.Target.Authenticated}}</td></tr>
        <tr><th>Scan started</th><td>{{.Target.Started}}</td></tr>
        <tr><th>Scan finished</th><td>{{.Target.Finished}}</td></tr>
        <tr><th>Duration</th><td>{{.Target.Duration}}</td></tr>
      </tbody>
    </table>
  </section>
  <section class="section" id="findings">
    <h2>Findings <span class="muted">({{.Total}})</span></h2>
    {{if not .HasFindings}}<p class="muted">No findings were reported for this target.</p>{{end}}
    {{if .HasFindings}}<p class="toolbar no-print"><button type="button" data-expand="1">Expand all evidence</button><button type="button" data-expand="0">Collapse all evidence</button></p>{{end}}
    {{range .Findings}}
    <article class="finding sev-border-{{.SeverityClass}}">
      <div class="finding-header">
        <span class="badge sev-badge-{{.SeverityClass}}">{{.Severity}}</span>
        <h3><span class="index">#{{.Index}}</span> {{.Name}}</h3>
      </div>
      <table class="data kv compact">
        <tbody>
          <tr><th>Module</th><td>{{.Module}}</td></tr>
          {{if .Category}}<tr><th>Category</th><td>{{.Category}}</td></tr>{{end}}
          <tr><th>Confidence</th><td>{{.Confidence}}</td></tr>
          {{if .Realm}}<tr><th>Realm</th><td>{{.Realm}}</td></tr>{{end}}
          {{if .Endpoint}}<tr><th>Endpoint</th><td><code>{{.Endpoint}}</code></td></tr>{{end}}
          {{if .CVEs}}<tr><th>CVE</th><td>{{.CVEs}}</td></tr>{{end}}
          {{if .CVSS}}<tr><th>CVSS</th><td>{{.CVSS}}</td></tr>{{end}}
          {{if .Tags}}<tr><th>Tags</th><td>{{.Tags}}</td></tr>{{end}}
        </tbody>
      </table>
      {{if .HasDescription}}<h4>Description</h4><p>{{.Description}}</p>{{end}}
      {{if .HasEvidence}}<details class="evidence-details"><summary>Evidence</summary><pre class="evidence">{{.Evidence}}</pre></details>{{end}}
      {{if .HasImpact}}<h4>Impact</h4><p>{{.Impact}}</p>{{end}}
      {{if .HasRemediation}}<h4>Remediation</h4><p>{{.Remediation}}</p>{{end}}
      {{if .HasReferences}}<h4>References</h4><ul class="refs">{{range .References}}<li><a href="{{.}}" rel="noopener noreferrer">{{.}}</a></li>{{end}}</ul>{{end}}
    </article>
    {{end}}
  </section>
  <section class="section" id="appendix">
    <h2>Appendix: Module Runs</h2>
    {{if .HasModules}}
    <table class="data">
      <thead><tr><th>Module</th><th>Name</th><th class="num">Findings</th><th class="num">Duration</th><th>Status</th></tr></thead>
      <tbody>
        {{range .Modules}}
        <tr>
          <td><code>{{.ID}}</code></td>
          <td>{{.Name}}</td>
          <td class="num">{{.Findings}}</td>
          <td class="num">{{.Duration}}</td>
          <td class="{{.StatusClass}}">{{.Status}}{{if .Error}} <span class="muted">{{.Error}}</span>{{end}}{{if .Skipped}} <span class="muted">{{.Skipped}}</span>{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p class="muted">No module run information was recorded.</p>{{end}}
    {{if .Errors}}
    <h3>Errors</h3>
    <ul class="errors">{{range .Errors}}<li>{{.}}</li>{{end}}</ul>
    {{end}}
  </section>
</main>
<footer class="page-footer">
  <div class="wrap">
    <p>Generated by <a href="{{.ToolHomepage}}">{{.Tool}}</a> {{.ToolVersion}} &middot; {{.Generated}}</p>
    <p class="muted">This report is intended for authorized security testing only. Findings may include sensitive technical details; handle and distribute responsibly.</p>
  </div>
</footer>
<script>
(function () {
  function setAll(open) {
    var nodes = document.querySelectorAll("details.evidence-details");
    for (var i = 0; i < nodes.length; i++) { nodes[i].open = open; }
  }
  document.addEventListener("click", function (event) {
    var target = event.target;
    if (!target || !target.getAttribute) { return; }
    var flag = target.getAttribute("data-expand");
    if (flag === "1") { setAll(true); }
    if (flag === "0") { setAll(false); }
  });
  window.addEventListener("beforeprint", function () { setAll(true); });
})();
</script>
</body>
</html>
`

var htmlTemplate = template.Must(template.New("keyclohack-report").Parse(htmlTemplateText))

// RenderHTML writes a single self-contained HTML report. All dynamic values are
// escaped by html/template, so evidence cannot inject markup or script.
func RenderHTML(rep *model.Report, w io.Writer, opts Options) error {
	if rep == nil {
		return errNilReport
	}
	view := newHTMLView(rep, opts)
	var buffer bytes.Buffer
	if err := htmlTemplate.Execute(&buffer, view); err != nil {
		return fmt.Errorf("render html report: %w", err)
	}
	_, err := w.Write(buffer.Bytes())
	return err
}

// newHTMLView converts a report into the HTML template model.
func newHTMLView(rep *model.Report, opts Options) *htmlReportView {
	findings := sortedFindings(rep.Findings)
	stats := reportStats(rep, findings)
	view := &htmlReportView{
		Title:        renderTitle(opts),
		Tool:         renderTool(rep),
		ToolVersion:  renderVersion(rep),
		ToolHomepage: toolHomepage,
		Generated:    formatTimestamp(scanTimestamp(rep)),
		RiskSummary:  riskSummary(stats),
		Target: htmlTargetView{
			URL:            display(rep.Target.URL),
			BaseURL:        display(rep.Target.BaseURL),
			AuthPrefix:     display(rep.Target.AuthPrefix),
			VersionDisplay: versionDisplay(rep),
			VersionHint:    display(rep.Target.VersionHint),
			Server:         display(rep.Target.Server),
			Realm:          display(rep.Target.Realm),
			Realms:         displayList(rep.Target.Realms),
			Clients:        displayList(rep.Target.Clients),
			Authenticated:  yesNo(rep.Target.Authenticated),
			Started:        formatTimestamp(rep.StartedAt),
			Finished:       formatTimestamp(rep.FinishedAt),
			Duration:       formatDuration(reportDuration(rep)),
		},
		Total:       stats.Total,
		HasFindings: len(findings) > 0,
	}
	for _, severity := range model.AllSeverities() {
		view.StatsRows = append(view.StatsRows, htmlStatView{
			Label: severity.Label(),
			Count: countFor(stats, severity),
			Class: severityClass(severity),
		})
	}
	for index, finding := range findings {
		view.Findings = append(view.Findings, newHTMLFinding(index+1, finding))
	}
	view.Modules = newHTMLModules(rep.Modules)
	view.HasModules = len(view.Modules) > 0
	view.Errors = collectErrors(rep)
	return view
}

// newHTMLFinding converts one finding into its template model.
func newHTMLFinding(index int, f *model.Finding) htmlFindingView {
	view := htmlFindingView{
		Index:         index,
		Name:          display(f.Name),
		Severity:      f.Severity.Label(),
		SeverityClass: severityClass(f.Severity),
		Module:        display(f.Module),
		Category:      strings.TrimSpace(f.Category),
		Confidence:    display(string(f.Confidence)),
		Realm:         strings.TrimSpace(f.Realm),
		Endpoint:      strings.TrimSpace(f.Endpoint),
		CVEs:          strings.Join(f.CVEs, ", "),
		Tags:          strings.Join(f.Tags, ", "),
		Description:   strings.TrimSpace(f.Description),
		Impact:        strings.TrimSpace(f.Impact),
		Remediation:   strings.TrimSpace(f.Remediation),
		Evidence:      evidenceDetail(f, 4000),
	}
	if f.CVSS > 0 {
		view.CVSS = fmt.Sprintf("%.1f", f.CVSS)
	}
	for _, ref := range f.References {
		if trimmed := strings.TrimSpace(ref); trimmed != "" {
			view.References = append(view.References, trimmed)
		}
	}
	view.HasDescription = view.Description != ""
	view.HasImpact = view.Impact != ""
	view.HasRemediation = view.Remediation != ""
	view.HasEvidence = view.Evidence != ""
	view.HasReferences = len(view.References) > 0
	return view
}

// newHTMLModules converts module runs into their template model.
func newHTMLModules(modules []model.ModuleRun) []htmlModuleView {
	out := make([]htmlModuleView, 0, len(modules))
	for _, module := range modules {
		status, class := "ok", "status-ok"
		switch {
		case strings.TrimSpace(module.Error) != "":
			status, class = "error", "status-error"
		case strings.TrimSpace(module.Skipped) != "":
			status, class = "skipped", "status-skipped"
		}
		out = append(out, htmlModuleView{
			ID:          display(module.ID),
			Name:        display(module.Name),
			Findings:    module.Findings,
			Duration:    formatDuration(moduleDuration(module)),
			Status:      status,
			StatusClass: class,
			Error:       strings.TrimSpace(module.Error),
			Skipped:     strings.TrimSpace(module.Skipped),
		})
	}
	return out
}
