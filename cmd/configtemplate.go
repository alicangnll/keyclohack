package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/kcwarden"
)

type configTemplateFlags struct {
	output string
}

func newConfigTemplateCmd() *cobra.Command {
	flags := &configTemplateFlags{}
	cmd := &cobra.Command{
		Use:   "generate-config-template",
		Short: "Generate a kcwarden-compatible YAML configuration template",
		RunE: func(cmd *cobra.Command, args []string) error {
			template := buildConfigTemplate()
			if flags.output == "" || flags.output == "-" {
				_, err := os.Stdout.WriteString(template)
				return err
			}
			return os.WriteFile(flags.output, []byte(template), 0o600)
		},
	}
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "output file (default stdout)")
	return cmd
}

func buildConfigTemplate() string {
	var b strings.Builder
	b.WriteString("ignore_disabled_clients: false")
	b.WriteString(string(rune(10)))
	b.WriteString("auditors:")
	b.WriteString(string(rune(10)))
	for _, spec := range kcwarden.AuditorSpecs() {
		fmt.Fprintf(&b, "  - auditor: %s", spec.Class)
		b.WriteString(string(rune(10)))
		b.WriteString("    allowed: []")
		b.WriteString(string(rune(10)))
	}
	b.WriteString("monitors:")
	b.WriteString(string(rune(10)))
	for _, name := range kcwarden.MonitorNames() {
		fmt.Fprintf(&b, "  - monitor: %s", name)
		b.WriteString(string(rune(10)))
		b.WriteString("    config: []")
		b.WriteString(string(rune(10)))
	}
	return b.String()
}
