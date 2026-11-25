package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// RenderConsole writes a wpscan-style colored terminal report.
//
// The output is grouped by severity (critical first) and includes the target
// summary, per-finding metadata, evidence and remediation, and a scan summary.
// ANSI colors are only emitted when opts.Color is set. Module details and scan
// errors are included when opts.Verbose is set.
func RenderConsole(rep *model.Report, w io.Writer, opts Options) error {
	if rep == nil {
		return errNilReport
	}

	findings := sortedFindings(rep.Findings)
	hiddenInfo := 0
	if !opts.ShowInfo {
		visible := findings[:0]
		for _, finding := range findings {
			if finding.Severity == model.Info {
				hiddenInfo++
				continue
			}
			visible = append(visible, finding)
		}
		findings = visible
	}
	// Do not use reportStats here: its zero-finding fallback would reintroduce
	// hidden Info findings through the cached report stats.
	stats := computedStats(findings)
	grouped := findingsBySeverity(findings)
	color := opts.Color
	rule := strings.Repeat("=", consoleWidth)
	divider := strings.Repeat("-", consoleWidth)

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s - %s\n", paint("keyclohack", ansiBold, color), renderVersion(rep), renderTitle(opts))
	b.WriteString(rule)
	b.WriteByte('\n')
	writeConsoleTarget(&b, rep)
	b.WriteString(rule)
	b.WriteByte('\n')

	if stats.Total == 0 {
		if hiddenInfo > 0 {
			fmt.Fprintf(&b, "\n%s No critical/high/medium/low findings; %s info finding(s) hidden (use --show-info).\n",
				paint("[i]", ansiGreen, color), paint(fmt.Sprintf("%d", hiddenInfo), ansiBold, color))
		} else {
			fmt.Fprintf(&b, "\n%s No findings detected.\n", paint("[i]", ansiGreen, color))
		}
	} else {
		fmt.Fprintf(&b, "\nFindings: %s\n", paint(fmt.Sprintf("%d", stats.Total), ansiBold, color))
	}

	index := 0
	for _, severity := range model.AllSeverities() {
		group := grouped[severity]
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s %s (%d)\n", paint("[!]", ansiBold, color), paint(severity.Label(), severityANSI(severity), color), len(group))
		b.WriteString(divider)
		b.WriteByte('\n')
		for _, finding := range group {
			index++
			writeConsoleFinding(&b, index, finding, opts)
		}
	}

	writeConsoleSummary(&b, rep, stats, hiddenInfo, color)
	if opts.Verbose {
		writeConsoleModules(&b, rep, color)
		writeConsoleErrors(&b, rep)
	}
	b.WriteString(rule)
	b.WriteByte('\n')

	return writeAll(w, b.String())
}

// writeConsoleTarget renders the target summary block.
func writeConsoleTarget(b *strings.Builder, rep *model.Report) {
	target := rep.Target
	row := func(label, value string) {
		fmt.Fprintf(b, " %-14s %s\n", label+":", consoleSafe(value))
	}
	row("Target", display(target.URL))
	row("Base URL", display(target.BaseURL))
	if strings.TrimSpace(target.AuthPrefix) != "" {
		row("Auth prefix", target.AuthPrefix)
	}
	row("Keycloak", versionDisplay(rep))
	if strings.TrimSpace(target.Version) == "" && strings.TrimSpace(target.VersionHint) != "" {
		row("Version hint", target.VersionHint)
	}
	if strings.TrimSpace(target.Server) != "" {
		row("Server", target.Server)
	}
	row("Realm", display(target.Realm))
	if len(target.Realms) > 0 {
		row("Realms", displayList(target.Realms))
	}
	if len(target.Clients) > 0 {
		row("Clients", displayList(target.Clients))
	}
	row("Authenticated", yesNo(target.Authenticated))
	row("Started", formatTimestamp(rep.StartedAt))
	finished := formatTimestamp(rep.FinishedAt)
	if duration := reportDuration(rep); duration > 0 && !rep.FinishedAt.IsZero() {
		finished += " (duration: " + formatDuration(duration) + ")"
	}
	row("Finished", finished)
}

// writeConsoleFinding renders one finding block.
func writeConsoleFinding(b *strings.Builder, index int, f *model.Finding, opts Options) {
	label := paint(f.Severity.Label(), severityANSI(f.Severity), opts.Color)
	name := consoleSafe(oneLine(f.Name))
	if name == "" {
		name = consoleSafe(display(f.ID))
	}
	fmt.Fprintf(b, "\n %s %d. %s\n", label, index, name)

	meta := func(key, value string) {
		fmt.Fprintf(b, "       %-12s %s\n", key+":", consoleSafe(value))
	}
	meta("Module", display(f.Module))
	if opts.Verbose {
		meta("Finding ID", display(f.ID))
		if strings.TrimSpace(f.Category) != "" {
			meta("Category", f.Category)
		}
	}
	meta("Confidence", display(string(f.Confidence)))
	if strings.TrimSpace(f.Realm) != "" {
		meta("Realm", f.Realm)
	}
	if strings.TrimSpace(f.Endpoint) != "" {
		meta("Endpoint", f.Endpoint)
	}
	if len(f.CVEs) > 0 {
		meta("CVE", strings.Join(f.CVEs, ", "))
	}
	if f.CVSS > 0 {
		meta("CVSS", fmt.Sprintf("%.1f", f.CVSS))
	}
	if opts.Verbose && len(f.Tags) > 0 {
		meta("Tags", strings.Join(f.Tags, ", "))
	}

	if opts.ShowEvidence {
		if block := evidenceDetail(f, 2000); block != "" {
			writeConsoleEvidence(b, block)
		}
	} else if line := evidenceLine(f); line != "" {
		meta("Evidence", truncateRunes(line, 280))
	}

	if opts.Verbose && strings.TrimSpace(f.Description) != "" {
		writeConsoleProse(b, "Description", f.Description)
	}
	writeConsoleProse(b, "Remediation", display(f.Remediation))
	if opts.Verbose && strings.TrimSpace(f.Impact) != "" {
		writeConsoleProse(b, "Impact", f.Impact)
	}
	writeConsoleReferences(b, f.References)
}

// writeConsoleEvidence renders a captured HTTP exchange block.
func writeConsoleEvidence(b *strings.Builder, block string) {
	b.WriteString("       Evidence:\n")
	for _, line := range strings.Split(block, "\n") {
		fmt.Fprintf(b, "         %s\n", consoleSafe(strings.TrimRight(line, " \t")))
	}
}

// writeConsoleProse renders a wrapped, labeled paragraph.
func writeConsoleProse(b *strings.Builder, label, text string) {
	text = consoleSafe(strings.TrimSpace(text))
	if text == "" {
		return
	}
	lines := wrapText(text, 56)
	fmt.Fprintf(b, "       %-12s %s\n", label+":", lines[0])
	indent := strings.Repeat(" ", 20)
	for _, line := range lines[1:] {
		fmt.Fprintf(b, "%s%s\n", indent, line)
	}
}

// writeConsoleReferences lists a finding's references.
func writeConsoleReferences(b *strings.Builder, references []string) {
	clean := make([]string, 0, len(references))
	for _, ref := range references {
		if trimmed := strings.TrimSpace(ref); trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	if len(clean) == 0 {
		return
	}
	b.WriteString("       References:\n")
	const limit = 6
	for i, ref := range clean {
		if i == limit {
			fmt.Fprintf(b, "         ... (%d more)\n", len(clean)-limit)
			break
		}
		fmt.Fprintf(b, "         - %s\n", consoleSafe(ref))
	}
}

// writeConsoleSummary renders the scan summary block.
func writeConsoleSummary(b *strings.Builder, rep *model.Report, stats model.Stats, hiddenInfo int, color bool) {
	b.WriteString("\n")
	b.WriteString(strings.Repeat("=", consoleWidth))
	b.WriteByte('\n')
	b.WriteString(" Summary\n")
	b.WriteString(strings.Repeat("-", consoleWidth))
	b.WriteByte('\n')

	counts := make([]string, 0, len(model.AllSeverities()))
	for _, severity := range model.AllSeverities() {
		if severity == model.Info && hiddenInfo > 0 {
			continue
		}
		counts = append(counts, paint(fmt.Sprintf("%s %d", severity.Label(), countFor(stats, severity)), severityANSI(severity), color))
	}
	fmt.Fprintf(b, " %s\n", strings.Join(counts, "   "))
	fmt.Fprintf(b, " %-10s %d finding(s) in %s\n", "Total:", stats.Total, formatDuration(reportDuration(rep)))
	if hiddenInfo > 0 {
		fmt.Fprintf(b, " %-10s %d (in report files; use --show-info)\n", "Info hidden:", hiddenInfo)
	}

	if len(rep.Modules) > 0 {
		errored, skipped := 0, 0
		for _, m := range rep.Modules {
			if strings.TrimSpace(m.Error) != "" {
				errored++
			}
			if strings.TrimSpace(m.Skipped) != "" {
				skipped++
			}
		}
		fmt.Fprintf(b, " %-10s %d module run(s), %d errored, %d skipped\n", "Modules:", len(rep.Modules), errored, skipped)
	}
}

// writeConsoleModules renders the verbose module run table.
func writeConsoleModules(b *strings.Builder, rep *model.Report, color bool) {
	if len(rep.Modules) == 0 {
		return
	}
	b.WriteString("\n Module runs\n")
	b.WriteString(strings.Repeat("-", consoleWidth))
	b.WriteByte('\n')
	fmt.Fprintf(b, "   %-30s %8s %10s  %s\n", "ID", "FINDINGS", "DURATION", "STATUS")
	for _, module := range rep.Modules {
		status, style := "ok", ansiGreen
		switch {
		case strings.TrimSpace(module.Error) != "":
			status, style = "error", severityANSI(model.Critical)
		case strings.TrimSpace(module.Skipped) != "":
			status, style = "skipped", severityANSI(model.Medium)
		}
		fmt.Fprintf(b, "   %-30s %8d %10s  %s\n",
			clipString(consoleSafe(module.ID), 30), module.Findings,
			formatDuration(moduleDuration(module)), paint(status, style, color))
	}
}

// writeConsoleErrors renders verbose scan and module errors.
func writeConsoleErrors(b *strings.Builder, rep *model.Report) {
	errs := collectErrors(rep)
	if len(errs) == 0 {
		return
	}
	b.WriteString("\n Errors\n")
	b.WriteString(strings.Repeat("-", consoleWidth))
	b.WriteByte('\n')
	for _, entry := range errs {
		for i, line := range wrapText(consoleSafe(entry), 62) {
			if i == 0 {
				fmt.Fprintf(b, "   - %s\n", line)
			} else {
				fmt.Fprintf(b, "     %s\n", line)
			}
		}
	}
}

// consoleSafe strips terminal control sequences from a value.
func consoleSafe(s string) string {
	return sanitizeText(s)
}
