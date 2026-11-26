package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/report"
)

// exportFlagValues holds the flags of the export command.
type exportFlagValues struct {
	input       string
	format      string
	output      string
	showSecrets bool
}

// newExportCmd builds the "export" command, which converts an existing
// keyclohack JSON report into Burp Suite XML or OWASP ZAP JSON.
func newExportCmd() *cobra.Command {
	flags := &exportFlagValues{}
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export a JSON scan report to Burp Suite XML or OWASP ZAP JSON",
		Long: `Export converts an existing keyclohack JSON report (produced by scan --format json)
into an interoperability format consumed by other security tooling:

  burp  Burp Suite issue XML (<issues>/<issue> document)
  zap   OWASP ZAP traditional JSON report with requests and responses

Credentials in evidence, headers and bodies are redacted by default. Use
--show-secrets only when the export is handled and stored as sensitive data.

Output is written to stdout unless --output names a file.`,
		Example: `  keyclohack export --input report.json --format burp --output issues.xml
  keyclohack export -i report.json -f zap -o zap-report.json
  keyclohack export -i report.json -f burp > issues.xml`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runExport(flags)
		},
	}
	cmd.Flags().StringVarP(&flags.input, "input", "i", "", "keyclohack JSON report to export (use - for stdin)")
	cmd.Flags().StringVarP(&flags.format, "format", "f", "", "export format: burp, zap")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "output file (default stdout; use - for stdout)")
	cmd.Flags().BoolVar(&flags.showSecrets, "show-secrets", false, "do not redact credentials in the export (handle as sensitive)")
	return cmd
}

// runExport loads the input report and renders it in the requested format.
func runExport(flags *exportFlagValues) error {
	input := strings.TrimSpace(flags.input)
	if input == "" {
		return fmt.Errorf("--input is required (keyclohack JSON report)")
	}
	format, err := report.NormalizeExportFormat(flags.format)
	if err != nil {
		return err
	}
	data, err := readExportInput(input)
	if err != nil {
		return err
	}
	rep, err := report.LoadReport(data)
	if err != nil {
		return fmt.Errorf("load %s: %w", input, err)
	}

	output := strings.TrimSpace(flags.output)
	var out io.Writer = os.Stdout
	if output != "" && output != "-" {
		file, err := os.Create(output)
		if err != nil {
			return fmt.Errorf("create %s: %w", output, err)
		}
		defer file.Close()
		out = file
	}

	opts := report.ExportOptions{ShowSecrets: flags.showSecrets}
	if err := report.RenderExport(rep, format, out, opts); err != nil {
		return err
	}
	return nil
}

// readExportInput reads the report from a file or stdin.
func readExportInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}
