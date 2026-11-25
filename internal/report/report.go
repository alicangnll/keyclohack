// Package report renders scan reports. The full implementation lives in
// console.go, json.go, markdown.go, html.go and sarif.go.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// Options controls report rendering.
type Options struct {
	Color        bool
	Verbose      bool
	ShowEvidence bool
	// ShowInfo includes Info findings in the console renderer. File formats
	// (JSON/Markdown/HTML/SARIF/CSV) always include every finding.
	ShowInfo bool
	Title    string
}

// Formats lists the supported output formats.
func Formats() []string { return []string{"console", "json", "markdown", "html", "sarif", "csv"} }

// Suffix returns the file extension for a format.
func Suffix(format string) string {
	switch strings.ToLower(format) {
	case "json":
		return "json"
	case "markdown", "md":
		return "md"
	case "html":
		return "html"
	case "sarif":
		return "sarif"
	case "console":
		return "txt"
	case "csv":
		return "csv"
	}
	return "txt"
}

// Render dispatches to the renderer for format.
func Render(rep *model.Report, format string, w io.Writer, opts Options) error {
	switch strings.ToLower(format) {
	case "console":
		return RenderConsole(rep, w, opts)
	case "json":
		return RenderJSON(rep, w, opts)
	case "markdown", "md":
		return RenderMarkdown(rep, w, opts)
	case "html":
		return RenderHTML(rep, w, opts)
	case "sarif":
		return RenderSARIF(rep, w, opts)
	case "csv":
		return RenderCSV(rep, w, opts)
	}
	return fmt.Errorf("unknown report format %q", format)
}
