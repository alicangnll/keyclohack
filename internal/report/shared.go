package report

// Shared helpers used by the console, JSON, Markdown, HTML and SARIF renderers.

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

const (
	defaultToolName = "keyclohack"
	toolHomepage    = "https://github.com/hakanyavuz/keyclohack"
	defaultTitle    = "Keycloak Security Scan Report"
	consoleWidth    = 78
	sarifVersion    = "2.1.0"
	sarifSchemaURI  = "https://json.schemastore.org/sarif-2.1.0.json"
)

// ANSI SGR sequences. They are only emitted when Options.Color is set.
const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
	ansiGreen = "\x1b[32m"
)

// ansiSeverity maps a severity to the SGR sequence used in console output.
var ansiSeverity = map[model.Severity]string{
	model.Critical: "\x1b[1;97;41m", // bold white on red
	model.High:     "\x1b[1;31m",    // bold red
	model.Medium:   "\x1b[1;33m",    // bold yellow
	model.Low:      "\x1b[36m",      // cyan
	model.Info:     "\x1b[34m",      // blue
}

// errNilReport is returned by every renderer when it receives a nil report.
var errNilReport = errors.New("report: nil report")

// renderTool returns the tool name recorded in the report or the default.
func renderTool(rep *model.Report) string {
	if rep != nil {
		if name := strings.TrimSpace(rep.Tool); name != "" {
			return name
		}
	}
	return defaultToolName
}

// renderVersion returns the tool version recorded in the report or "dev".
func renderVersion(rep *model.Report) string {
	if rep != nil {
		if v := strings.TrimSpace(rep.Version); v != "" {
			return v
		}
	}
	return "dev"
}

// renderTitle returns the report title, falling back to a generic default.
func renderTitle(opts Options) string {
	if title := strings.TrimSpace(opts.Title); title != "" {
		return title
	}
	return defaultTitle
}

// paint wraps s in an ANSI style when color output is enabled.
func paint(s, code string, enabled bool) string {
	if !enabled || code == "" {
		return s
	}
	return code + s + ansiReset
}

// severityANSI returns the SGR sequence for a severity (bold when unknown).
func severityANSI(severity model.Severity) string {
	if code, ok := ansiSeverity[severity]; ok {
		return code
	}
	return ansiBold
}

// severityClass returns the lowercase CSS class name for a severity.
func severityClass(severity model.Severity) string {
	switch severity {
	case model.Critical:
		return "critical"
	case model.High:
		return "high"
	case model.Medium:
		return "medium"
	case model.Low:
		return "low"
	case model.Info:
		return "info"
	}
	return "unknown"
}

// sortedFindings drops nil entries and orders findings by severity (highest
// first) and then by name and id so every output format is deterministic.
func sortedFindings(in []*model.Finding) []*model.Finding {
	out := make([]*model.Finding, 0, len(in))
	for _, f := range in {
		if f != nil {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	return out
}

// findingsBySeverity groups findings by severity.
func findingsBySeverity(findings []*model.Finding) map[model.Severity][]*model.Finding {
	grouped := make(map[model.Severity][]*model.Finding, len(model.AllSeverities()))
	for _, f := range findings {
		grouped[f.Severity] = append(grouped[f.Severity], f)
	}
	return grouped
}

// countFor returns the count of findings at a severity in stats.
func countFor(stats model.Stats, severity model.Severity) int {
	switch severity {
	case model.Critical:
		return stats.Critical
	case model.High:
		return stats.High
	case model.Medium:
		return stats.Medium
	case model.Low:
		return stats.Low
	case model.Info:
		return stats.Info
	}
	return 0
}

// computedStats counts findings by severity without trusting the cached stats.
func computedStats(findings []*model.Finding) model.Stats {
	stats := model.Stats{Total: len(findings)}
	for _, f := range findings {
		switch f.Severity {
		case model.Critical:
			stats.Critical++
		case model.High:
			stats.High++
		case model.Medium:
			stats.Medium++
		case model.Low:
			stats.Low++
		case model.Info:
			stats.Info++
		}
	}
	return stats
}

// reportStats returns severity counts derived from findings, falling back to
// the report's cached stats when the report carries none.
func reportStats(rep *model.Report, findings []*model.Finding) model.Stats {
	stats := computedStats(findings)
	if stats.Total == 0 && rep != nil && rep.Stats.Total > 0 {
		return rep.Stats
	}
	return stats
}

// reportDuration returns the scan duration, deriving it from timestamps when
// the explicit field is not populated.
func reportDuration(rep *model.Report) time.Duration {
	if rep == nil {
		return 0
	}
	if rep.DurationMS > 0 {
		return time.Duration(rep.DurationMS) * time.Millisecond
	}
	if !rep.StartedAt.IsZero() && !rep.FinishedAt.IsZero() && rep.FinishedAt.After(rep.StartedAt) {
		return rep.FinishedAt.Sub(rep.StartedAt)
	}
	return 0
}

// moduleDuration returns a module's duration in either representation.
func moduleDuration(m model.ModuleRun) time.Duration {
	if m.DurationMS > 0 {
		return time.Duration(m.DurationMS) * time.Millisecond
	}
	return m.Duration
}

// formatDuration renders a duration compactly ("834ms", "1.2s", "2s").
func formatDuration(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	return d.Round(time.Millisecond).String()
}

// formatTimestamp renders a timestamp as RFC 3339 or "-" when unset.
func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}

// scanTimestamp picks the best available timestamp for report headers.
func scanTimestamp(rep *model.Report) time.Time {
	if rep == nil {
		return time.Time{}
	}
	if !rep.StartedAt.IsZero() {
		return rep.StartedAt
	}
	return rep.FinishedAt
}

// display trims a value and substitutes "-" for empty input.
func display(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return "-"
	}
	return s
}

// displayList joins a list, substituting "-" when it is empty.
func displayList(list []string) string {
	clean := make([]string, 0, len(list))
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return "-"
	}
	return strings.Join(clean, ", ")
}

// yesNo renders a boolean for human readable reports.
func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// versionDisplay renders the detected Keycloak version and its source.
func versionDisplay(rep *model.Report) string {
	version := strings.TrimSpace(rep.Target.Version)
	source := strings.TrimSpace(rep.Target.VersionSource)
	switch {
	case version == "" && source == "":
		return "-"
	case version == "":
		return "unknown (source: " + source + ")"
	case source == "":
		return version
	default:
		return version + " (source: " + source + ")"
	}
}

// collectErrors merges module errors and top-level scan errors.
func collectErrors(rep *model.Report) []string {
	if rep == nil {
		return nil
	}
	out := make([]string, 0, len(rep.Errors)+len(rep.Modules))
	for _, m := range rep.Modules {
		msg := strings.TrimSpace(m.Error)
		if msg == "" {
			continue
		}
		id := strings.TrimSpace(m.ID)
		if id == "" {
			id = strings.TrimSpace(m.Name)
		}
		if id != "" {
			out = append(out, id+": "+msg)
		} else {
			out = append(out, msg)
		}
	}
	for _, e := range rep.Errors {
		if msg := strings.TrimSpace(e); msg != "" {
			out = append(out, msg)
		}
	}
	return out
}

// sanitizeText strips ANSI escape sequences and control characters so
// attacker-controlled evidence cannot manipulate a terminal.
func sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x1b {
			i += size
			if i < len(s) {
				switch s[i] {
				case '[': // CSI: skip until a final byte 0x40-0x7e
					i++
					for i < len(s) {
						c := s[i]
						i++
						if c >= 0x40 && c <= 0x7e {
							break
						}
					}
				case ']': // OSC: skip until BEL or ST
					i++
					for i < len(s) {
						if s[i] == 0x07 {
							i++
							break
						}
						if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
							i += 2
							break
						}
						i++
					}
				default:
					i++ // drop the byte following the escape introducer
				}
			}
			continue
		}
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// Drop remaining control characters.
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// oneLine collapses all whitespace runs into single spaces.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// truncateRunes shortens s to max runes, appending a truncation marker.
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max]) + "... [truncated]"
}

// clipString shortens s to max runes without a marker.
func clipString(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

// wrapText word-wraps text to width runes, preserving explicit newlines.
func wrapText(s string, width int) []string {
	if width < 10 {
		width = 10
	}
	var out []string
	for _, paragraph := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		words := strings.Fields(paragraph)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := words[0]
		for _, word := range words[1:] {
			if utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
				out = append(out, line)
				line = word
				continue
			}
			line += " " + word
		}
		out = append(out, line)
	}
	return out
}

// sortedHeaders renders HTTP headers in deterministic order.
func sortedHeaders(headers map[string]string) []string {
	if len(headers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key+": "+headers[key])
	}
	return out
}

// requestLine renders the request line of captured HTTP evidence.
func requestLine(ev *model.HTTPEvidence) string {
	if ev == nil {
		return ""
	}
	var parts []string
	if ev.Method != "" {
		parts = append(parts, ev.Method)
	}
	if ev.URL != "" {
		parts = append(parts, ev.URL)
	}
	return strings.Join(parts, " ")
}

// responseLine renders the status line of captured HTTP evidence.
func responseLine(ev *model.HTTPEvidence) string {
	if ev == nil {
		return ""
	}
	var line string
	if ev.Status > 0 {
		line = fmt.Sprintf("HTTP %d", ev.Status)
	}
	rest := strings.TrimSpace(strings.Join(nonEmpty(ev.Method, ev.URL), " "))
	if rest != "" {
		if line == "" {
			line = rest
		} else {
			line += " " + rest
		}
	}
	return line
}

func nonEmpty(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

// sameText reports whether two text blobs are equal after trimming.
func sameText(a, b string) bool {
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

// evidenceLine returns a single-line evidence summary for a finding.
func evidenceLine(f *model.Finding) string {
	if f == nil {
		return ""
	}
	if ev := oneLine(sanitizeText(f.Evidence)); ev != "" {
		return ev
	}
	if f.Response != nil {
		line := oneLine(responseLine(f.Response))
		if f.Response.Body != "" {
			line += fmt.Sprintf(" (body: %d bytes)", len(f.Response.Body))
		}
		return strings.TrimSpace(line)
	}
	if f.Request != nil {
		return oneLine(requestLine(f.Request))
	}
	return ""
}

// evidenceDetail returns a multi-line evidence block, truncated to maxRunes.
func evidenceDetail(f *model.Finding, maxRunes int) string {
	if f == nil {
		return ""
	}
	var lines []string
	evidence := strings.TrimSpace(f.Evidence)
	if evidence != "" {
		lines = append(lines, evidence)
	}
	if f.Request != nil {
		if line := strings.TrimSpace(requestLine(f.Request)); line != "" {
			lines = append(lines, line)
		}
		lines = append(lines, sortedHeaders(f.Request.Headers)...)
		if body := strings.TrimSpace(f.Request.Body); body != "" && !sameText(body, evidence) {
			lines = append(lines, body)
		}
	}
	if f.Response != nil {
		if line := strings.TrimSpace(responseLine(f.Response)); line != "" {
			lines = append(lines, line)
		}
		lines = append(lines, sortedHeaders(f.Response.Headers)...)
		if body := strings.TrimSpace(f.Response.Body); body != "" && !sameText(body, evidence) {
			lines = append(lines, body)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return truncateRunes(sanitizeText(strings.Join(lines, "\n")), maxRunes)
}

// fenceFor returns a markdown code fence long enough to wrap s.
func fenceFor(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
			continue
		}
		run = 0
	}
	width := longest + 1
	if width < 3 {
		width = 3
	}
	return strings.Repeat("`", width)
}

// codeFence wraps content in a fenced markdown code block.
func codeFence(content, language string) string {
	content = strings.TrimRight(content, "\n")
	fence := fenceFor(content)
	return fence + language + "\n" + content + "\n" + fence
}

// mdTableCell escapes a value for use inside a markdown table cell.
func mdTableCell(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	if s == "" {
		return "-"
	}
	return s
}

// mdPlain collapses newlines for inline markdown text.
func mdPlain(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	return strings.ReplaceAll(s, "\n", " ")
}

// riskSummary produces the executive summary sentence.
func riskSummary(stats model.Stats) string {
	if stats.Total == 0 {
		return "The scan did not identify any security findings for this target."
	}
	parts := make([]string, 0, len(model.AllSeverities()))
	for _, severity := range model.AllSeverities() {
		if count := countFor(stats, severity); count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count, severity.String()))
		}
	}
	summary := fmt.Sprintf("The scan identified %d finding(s): %s.", stats.Total, strings.Join(parts, ", "))
	switch {
	case stats.Critical > 0:
		summary += " Critical findings indicate an immediate risk of compromise and should be remediated first."
	case stats.High > 0:
		summary += " High severity findings should be remediated as a priority."
	}
	return summary
}

// writeAll writes the accumulated output in one call.
func writeAll(w io.Writer, output string) error {
	_, err := io.WriteString(w, output)
	return err
}
