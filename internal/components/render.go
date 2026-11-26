package components

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Formats lists the supported report formats.
func Formats() []string { return []string{"table", "json", "markdown"} }

// Render writes rep to w in the requested format: table (default), json or
// markdown (md).
func Render(rep *Report, format string, w io.Writer) error {
	if rep == nil {
		return fmt.Errorf("nil report")
	}
	if w == nil {
		return fmt.Errorf("nil writer")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table", "text", "console":
		return RenderTable(rep, w)
	case "json":
		return RenderJSON(rep, w)
	case "markdown", "md":
		return RenderMarkdown(rep, w)
	}
	return fmt.Errorf("unknown report format %q (want one of %s)", format, strings.Join(Formats(), ", "))
}

// RenderJSON writes the report as indented JSON.
func RenderJSON(rep *Report, w io.Writer) error {
	if rep == nil || w == nil {
		return fmt.Errorf("nil report or writer")
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(rep)
}

// RenderTable writes a compact human-readable findings table.
func RenderTable(rep *Report, w io.Writer) error {
	if rep == nil || w == nil {
		return fmt.Errorf("nil report or writer")
	}
	var builder strings.Builder
	builder.WriteString("keyclohack components - offline dependency/component CVE scan\n")
	builder.WriteString(strings.Repeat("=", 78))
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "Generated:   %s\n", rep.GeneratedAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Fprintf(&builder, "Inputs:      %d scanned, %d skipped\n", rep.Stats.FilesScanned, rep.Stats.FilesSkipped)
	fmt.Fprintf(&builder, "Components:  %d\n", rep.Stats.Components)
	fmt.Fprintf(&builder, "Findings:    %d (critical %d, high %d, medium %d, low %d, info %d)\n",
		rep.Stats.Findings, rep.Stats.Critical, rep.Stats.High, rep.Stats.Medium, rep.Stats.Low, rep.Stats.Info)
	if rep.KeycloakVersion != "" {
		fmt.Fprintf(&builder, "Operator Keycloak version: %s\n", rep.KeycloakVersion)
	}
	builder.WriteString("Surface:     dependency/component only - no Keycloak-server active findings\n")
	builder.WriteString(strings.Repeat("=", 78))
	builder.WriteString("\n\n")

	if len(rep.Findings) == 0 {
		builder.WriteString("No vulnerable components found in the scanned inputs.\n")
	} else {
		headers := []string{"SEVERITY", "CVE", "COMPONENT", "VERSION", "SURFACE", "CONFIDENCE", "MATCH REASON"}
		rows := make([][]string, 0, len(rep.Findings))
		for _, finding := range rep.Findings {
			rows = append(rows, []string{
				finding.Severity.Label(),
				finding.CVE,
				finding.Component.Coordinate(),
				finding.Component.Version,
				finding.Surface,
				string(finding.Confidence),
				truncateCell(finding.MatchReason, 90),
			})
		}
		writeTextTable(&builder, headers, rows)
	}
	if len(rep.Warnings) > 0 {
		builder.WriteString("\nWarnings:\n")
		limit := len(rep.Warnings)
		if limit > 5 {
			limit = 5
		}
		for _, warning := range rep.Warnings[:limit] {
			fmt.Fprintf(&builder, "  - %s\n", warning)
		}
		if len(rep.Warnings) > limit {
			fmt.Fprintf(&builder, "  ... %d more warning(s); use --format json for the full list\n", len(rep.Warnings)-limit)
		}
	}
	if len(rep.Findings) > 0 {
		builder.WriteString("\nNote: ")
		builder.WriteString(rep.SurfaceNote)
		builder.WriteString("\n")
	}
	_, err := io.WriteString(w, builder.String())
	return err
}

// RenderMarkdown writes a Markdown report.
func RenderMarkdown(rep *Report, w io.Writer) error {
	if rep == nil || w == nil {
		return fmt.Errorf("nil report or writer")
	}
	var builder strings.Builder
	builder.WriteString("# keyclohack components report\n\n")
	fmt.Fprintf(&builder, "- Generated: %s\n", rep.GeneratedAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Fprintf(&builder, "- Inputs: %d scanned, %d skipped\n", rep.Stats.FilesScanned, rep.Stats.FilesSkipped)
	fmt.Fprintf(&builder, "- Components: %d\n", rep.Stats.Components)
	fmt.Fprintf(&builder, "- Findings: %d (critical %d, high %d, medium %d, low %d, info %d)\n",
		rep.Stats.Findings, rep.Stats.Critical, rep.Stats.High, rep.Stats.Medium, rep.Stats.Low, rep.Stats.Info)
	if rep.KeycloakVersion != "" {
		fmt.Fprintf(&builder, "- Keycloak version from operator manifest: %s\n", rep.KeycloakVersion)
	}
	builder.WriteString("- Surface: ")
	builder.WriteString(rep.SurfaceNote)
	builder.WriteString("\n\n")

	builder.WriteString("## Findings\n\n")
	if len(rep.Findings) == 0 {
		builder.WriteString("No vulnerable components found in the scanned inputs.\n\n")
	} else {
		builder.WriteString("| Severity | CVE | Component | Version | Surface | Confidence | Matched range |\n")
		builder.WriteString("|----------|-----|-----------|---------|---------|------------|---------------|\n")
		for _, finding := range rep.Findings {
			fmt.Fprintf(&builder, "| %s | %s | %s | %s | %s | %s | %s |\n",
				finding.Severity.Label(),
				markdownCell(finding.CVE),
				markdownCell(finding.Component.Coordinate()),
				markdownCell(finding.Component.Version),
				markdownCell(finding.Surface),
				markdownCell(string(finding.Confidence)),
				markdownCell(finding.MatchedRange),
			)
		}
		builder.WriteString("\n")
		for _, finding := range rep.Findings {
			fmt.Fprintf(&builder, "### %s - %s %s\n\n", finding.CVE, finding.Component.Coordinate(), finding.Component.Version)
			if finding.Summary != "" {
				fmt.Fprintf(&builder, "- Summary: %s\n", finding.Summary)
			}
			fmt.Fprintf(&builder, "- Severity: %s (CVSS %.1f)\n", finding.Severity.String(), finding.Score)
			fmt.Fprintf(&builder, "- Surface: %s\n", finding.Surface)
			fmt.Fprintf(&builder, "- Confidence: %s\n", finding.Confidence)
			fmt.Fprintf(&builder, "- Match reason: %s\n", finding.MatchReason)
			if len(finding.Ranges) > 0 {
				fmt.Fprintf(&builder, "- Advisory ranges: %s\n", strings.Join(finding.Ranges, "; "))
			}
			if finding.UpgradeHint != "" {
				fmt.Fprintf(&builder, "- Upgrade hint: %s\n", finding.UpgradeHint)
			}
			if len(finding.References) > 0 {
				fmt.Fprintf(&builder, "- References: %s\n", strings.Join(finding.References, ", "))
			}
			builder.WriteString("\n")
		}
	}

	builder.WriteString("## Scanned inputs\n\n")
	builder.WriteString("| Path | Kind | Status | Components |\n")
	builder.WriteString("|------|------|--------|------------|\n")
	for _, input := range rep.Inputs {
		fmt.Fprintf(&builder, "| %s | %s | %s | %d |\n",
			markdownCell(input.Path), markdownCell(input.Kind), markdownCell(input.Status), input.Components)
	}
	builder.WriteString("\n")

	builder.WriteString("## Discovered components\n\n")
	if len(rep.Components) == 0 {
		builder.WriteString("No components discovered.\n\n")
	} else {
		builder.WriteString("| Coordinate | Version | Ecosystem | Origin | Confidence |\n")
		builder.WriteString("|------------|---------|-----------|--------|------------|\n")
		for _, component := range rep.Components {
			fmt.Fprintf(&builder, "| %s | %s | %s | %s | %s |\n",
				markdownCell(component.Coordinate()),
				markdownCell(component.Version),
				markdownCell(component.Ecosystem),
				markdownCell(component.Origin),
				markdownCell(string(component.Confidence)),
			)
		}
		builder.WriteString("\n")
	}

	if len(rep.Warnings) > 0 {
		builder.WriteString("## Warnings\n\n")
		for _, warning := range rep.Warnings {
			fmt.Fprintf(&builder, "- %s\n", warning)
		}
		builder.WriteString("\n")
	}
	_, err := io.WriteString(w, builder.String())
	return err
}

// writeTextTable writes aligned plain-text columns.
func writeTextTable(builder *strings.Builder, headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, header := range headers {
		widths[i] = len(header)
	}
	for _, row := range rows {
		for i := range headers {
			if i < len(row) && len(row[i]) > widths[i] {
				widths[i] = len(row[i])
			}
		}
	}
	writeRow := func(cells []string) {
		for i := range headers {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			if i == len(headers)-1 {
				builder.WriteString(cell)
			} else {
				fmt.Fprintf(builder, "%-*s  ", widths[i], cell)
			}
		}
		builder.WriteString("\n")
	}
	writeRow(headers)
	separator := make([]string, len(headers))
	for i := range headers {
		separator[i] = strings.Repeat("-", widths[i])
	}
	writeRow(separator)
	sortedRows := make([][]string, len(rows))
	copy(sortedRows, rows)
	for _, row := range sortedRows {
		writeRow(row)
	}
}

// markdownCell escapes pipe characters and newlines in a Markdown table cell.
func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\n", " ")
	return strings.TrimSpace(value)
}

// truncateCell shortens a cell value to at most max bytes with an ellipsis.
func truncateCell(value string, max int) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}

// sortedFindingsBySeverity returns findings sorted by severity (highest first)
// then CVE. Exposed for deterministic rendering tests.
func sortedFindingsBySeverity(findings []Finding) []Finding {
	out := append([]Finding(nil), findings...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].CVE < out[j].CVE
	})
	return out
}
