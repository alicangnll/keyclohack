package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/kcwarden"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/report"
)

type auditFlagValues struct {
	input          string
	kcwConfig      string
	format         string
	output         string
	minSeverity    string
	auditors       []string
	ignoreDisabled bool
	failOnFindings bool
	targetURL      string
	color          string
	showInfo       bool
}

func newAuditCmd() *cobra.Command {
	flags := &auditFlagValues{}
	cmd := &cobra.Command{
		Use:   "audit [realm-export.json]",
		Short: "Audit an offline Keycloak realm export with kcwarden checks",
		Long:  "Run the full kcwarden-compatible configuration audit against a realm export file.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				flags.input = args[0]
			}
			if flags.input == "" {
				return fmt.Errorf("realm export file is required (use - for stdin)")
			}
			return runAudit(flags)
		},
	}
	cmd.Flags().StringVar(&flags.kcwConfig, "kcwarden-config", "", "kcwarden-compatible YAML config (auditor allowlists + monitors)")
	cmd.Flags().StringVar(&flags.format, "format", "console", "output format: console, json, csv, markdown, html, sarif")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "output file (default stdout)")
	cmd.Flags().StringVar(&flags.minSeverity, "min-severity", "info", "minimum severity: info, low, medium, high, critical")
	cmd.Flags().StringSliceVar(&flags.auditors, "auditors", nil, "only run these kcwarden auditor classes (comma separated)")
	cmd.Flags().BoolVar(&flags.ignoreDisabled, "ignore-disabled-clients", false, "skip disabled OIDC clients")
	cmd.Flags().BoolVar(&flags.failOnFindings, "fail-on-findings", false, "exit with code 42 when findings remain")
	cmd.Flags().StringVar(&flags.targetURL, "url", "", "optional Keycloak URL used as report metadata")
	cmd.Flags().StringVar(&flags.color, "color", "auto", "console color: auto, always, never")
	cmd.Flags().BoolVar(&flags.showInfo, "show-info", false, "include Info findings in console output (they always appear in report files)")
	return cmd
}

func runAudit(flags *auditFlagValues) error {
	data, err := readAuditInput(flags.input)
	if err != nil {
		return err
	}
	export, err := kcwarden.LoadBytes(data)
	if err != nil {
		return err
	}
	cfg := kcwarden.DefaultConfig()
	if strings.TrimSpace(flags.kcwConfig) != "" {
		cfg, err = kcwarden.LoadConfig(flags.kcwConfig)
		if err != nil {
			return err
		}
	}
	if flags.ignoreDisabled {
		cfg.IgnoreDisabledClients = true
	}
	selected, err := selectKcwardenAuditors(flags.auditors)
	if err != nil {
		return err
	}
	findings := kcwarden.Run(export, cfg)
	if len(selected) > 0 {
		filtered := findings[:0]
		for _, finding := range findings {
			if selected[finding.Auditor] {
				filtered = append(filtered, finding)
			}
		}
		findings = filtered
	}
	minSeverity, err := model.ParseSeverity(flags.minSeverity)
	if err != nil {
		return fmt.Errorf("invalid --min-severity: %w", err)
	}
	if minSeverity > model.Info {
		filtered := findings[:0]
		for _, finding := range findings {
			if finding.Severity >= minSeverity {
				filtered = append(filtered, finding)
			}
		}
		findings = filtered
	}
	rep := kcwarden.BuildOfflineReport(export, findings, flags.targetURL, "keyclohack kcwarden audit")
	format := strings.ToLower(strings.TrimSpace(flags.format))
	if format == "txt" || format == "text" {
		format = "console"
	}
	if !supportedAuditFormat(format) {
		return fmt.Errorf("unsupported --format %q", flags.format)
	}
	var out io.Writer = os.Stdout
	var file *os.File
	if flags.output != "" && flags.output != "-" {
		file, err = os.Create(flags.output)
		if err != nil {
			return err
		}
		defer file.Close()
		out = file
	}
	renderOpts := report.Options{Color: auditColor(flags.color), ShowEvidence: true, ShowInfo: flags.showInfo, Title: "keyclohack kcwarden audit"}
	if err := report.Render(rep, format, out, renderOpts); err != nil {
		return err
	}
	if flags.failOnFindings && len(rep.Findings) > 0 {
		exitCode = 42
	}
	return nil
}

func readAuditInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func selectKcwardenAuditors(names []string) (map[string]bool, error) {
	if len(names) == 0 {
		return nil, nil
	}
	selected := map[string]bool{}
	for _, raw := range names {
		for _, name := range strings.Split(raw, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			found := false
			for _, spec := range kcwarden.AuditorSpecs() {
				if strings.EqualFold(spec.Class, name) || strings.EqualFold(spec.ID, name) {
					selected[spec.Class] = true
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("unknown kcwarden auditor %q", name)
			}
		}
	}
	return selected, nil
}

func supportedAuditFormat(format string) bool {
	for _, candidate := range report.Formats() {
		if strings.EqualFold(candidate, format) {
			return true
		}
	}
	return false
}

func auditColor(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "always":
		return true
	case "never":
		return false
	}
	return false
}
