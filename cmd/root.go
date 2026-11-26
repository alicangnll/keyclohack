// Package cmd implements the keyclohack CLI.
package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/build"
)

var (
	cfgFile   string
	verbose   bool
	debugFlag bool
	exitCode  int
	rootLog   *slog.Logger
)

var rootCmd = &cobra.Command{
	Use:   "keyclohack",
	Short: "Modular Keycloak security scanner (wpscan/nuclei style)",
	Long: `keyclohack scans a Keycloak deployment for known CVEs, dangerous default
configurations and weak credentials, then produces console, JSON, Markdown,
HTML and SARIF reports.

Checks live in YAML modules (loaded at startup, including embedded ones) and in
native Go modules. New vulnerabilities can therefore be added by dropping a YAML
file into a modules directory and passing --modules-dir, without rebuilding the
binary.

Reports: console, JSON, CSV, Markdown, HTML and SARIF. kcwarden-compatible
configuration auditing is available offline via download/audit/review and live
when an admin token is supplied.`,
	Version:       build.Version,
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		level := slog.LevelInfo
		if verbose {
			level = slog.LevelDebug
		}
		if debugFlag {
			level = slog.LevelDebug
		}
		rootLog = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
		return nil
	},
}

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if exitCode == 0 {
			exitCode = 1
		}
	}
	return exitCode
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "YAML configuration file (see config.example.yaml)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose logging")
	rootCmd.PersistentFlags().BoolVar(&debugFlag, "debug", false, "debug logging (implies --verbose)")
	rootCmd.AddCommand(newScanCmd(), newCVECmd(), newDiscoverCmd(), newDownloadCmd(), newAuditCmd(), newReviewCmd(), newConfigTemplateCmd(), newModulesCmd(), newVersionCmd(), newExportCmd(), newComponentsCmd())
}
