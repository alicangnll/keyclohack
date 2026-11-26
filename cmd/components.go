package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/components"
)

// componentsFlagValues holds the flags of the components command.
type componentsFlagValues struct {
	format           string
	jsonOutput       bool
	output           string
	operatorManifest string
	includeTests     bool
}

// newComponentsCmd builds the offline component/SBOM CVE scanner command.
func newComponentsCmd() *cobra.Command {
	flags := &componentsFlagValues{}
	command := &cobra.Command{
		Use:     "components [paths...]",
		Aliases: []string{"sbom", "deps"},
		Short:   "Offline CVE scan of local dependency trees, lockfiles, JARs and SBOMs",
		Long: "Scan local build artifacts only (no network access) and correlate the " +
			"discovered libraries with the Components and Ranges of the embedded Keycloak " +
			"advisory database.\n\n" +
			"Supported inputs:\n" +
			"  - Maven dependency:tree / dependency:list text output\n" +
			"  - Maven pom.xml files\n" +
			"  - Gradle dependency lockfiles (gradle.lockfile, *.lockfile)\n" +
			"  - JAR/WAR/EAR archives (META-INF/MANIFEST.MF and META-INF/maven/**/pom.properties)\n" +
			"  - CycloneDX JSON SBOMs\n" +
			"  - Keycloak Operator manifests (kind: Keycloak) whose image tag identifies " +
			"the deployed Keycloak release; pass --operator-manifest for a specific file\n\n" +
			"Every finding is labelled surface=dependency or surface=component with a " +
			"confidence and an explicit matching reason. The command never contacts a " +
			"server, so it cannot produce Keycloak-server active findings.\n\n" +
			"Exit codes: 0 = scan completed (with or without findings), 1 = invalid input " +
			"or scan error.",
		Example: "keyclohack components ./pom.xml ./gradle.lockfile\n" +
			"  keyclohack components ./dist/app.jar --format json\n" +
			"  keyclohack components ./sbom/bom.json ./target --format markdown -o components.md\n" +
			"  keyclohack components . --operator-manifest deploy/keycloak.yaml",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			format := strings.ToLower(strings.TrimSpace(flags.format))
			if flags.jsonOutput && !cmd.Flags().Changed("format") {
				format = "json"
			}
			return runComponents(flags, args, format)
		},
	}
	fl := command.Flags()
	fl.StringVarP(&flags.format, "format", "f", "table", "output format: table, json or markdown")
	fl.BoolVar(&flags.jsonOutput, "json", false, "shorthand for --format json")
	fl.StringVarP(&flags.output, "output", "o", "", "write the report to this file instead of stdout")
	fl.StringVar(&flags.operatorManifest, "operator-manifest", "", "optional Keycloak Operator manifest whose server image tag identifies the Keycloak release")
	fl.BoolVar(&flags.includeTests, "include-tests", false, "include test-scoped dependencies")
	return command
}

func runComponents(flags *componentsFlagValues, args []string, format string) error {
	switch format {
	case "", "table", "text", "console", "json", "markdown", "md":
	default:
		return fmt.Errorf("unsupported --format %q (want table, json or markdown)", flags.format)
	}

	paths := make([]string, 0, len(args))
	for _, arg := range args {
		if trimmed := strings.TrimSpace(arg); trimmed != "" {
			paths = append(paths, trimmed)
		}
	}
	operatorManifest := strings.TrimSpace(flags.operatorManifest)
	if len(paths) == 0 && operatorManifest == "" {
		return fmt.Errorf("no input paths provided (pass files/directories or --operator-manifest)")
	}

	scanner, err := components.New(components.Options{
		Paths:            paths,
		OperatorManifest: operatorManifest,
		IncludeTests:     flags.includeTests,
	})
	if err != nil {
		return err
	}
	report, err := scanner.Scan()
	if err != nil {
		return err
	}

	var buffer bytes.Buffer
	if err := components.Render(report, format, &buffer); err != nil {
		return err
	}
	outputPath := strings.TrimSpace(flags.output)
	if outputPath == "" {
		_, err := os.Stdout.Write(buffer.Bytes())
		return err
	}
	if dir := filepath.Dir(outputPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}
	if err := os.WriteFile(outputPath, buffer.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	fmt.Fprintf(os.Stderr, "[+] components report written: %s\n", outputPath)
	return nil
}
