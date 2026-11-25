package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/engine"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

type modulesFlagValues struct {
	tags        []string
	excludeTags []string
	severities  []string
	category    string
	jsonOutput  bool
	moduleDirs  []string
}

func newModulesCmd() *cobra.Command {
	flags := &modulesFlagValues{}
	cmd := &cobra.Command{
		Use:   "modules",
		Short: "List available check modules",
		Long:  "List every native and YAML check module loaded by keyclohack, including modules that are disabled or require --unsafe. Filter by tag, severity or category.",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := config.Default()
			if cfgFile != "" {
				loaded, err := config.LoadFile(cfgFile)
				if err != nil {
					return err
				}
				opts = loaded
			}
			if len(flags.moduleDirs) > 0 {
				opts.ModuleDirs = append(opts.ModuleDirs, flags.moduleDirs...)
			}
			eng, err := engine.New(opts, rootLog)
			if err != nil {
				return err
			}
			allowedSeverities := map[model.Severity]bool{}
			for _, s := range flags.severities {
				if sev, err := model.ParseSeverity(s); err == nil {
					allowedSeverities[sev] = true
				}
			}
			var mods []module.Module
			for _, m := range eng.Registry().Modules() {
				info := m.Info()
				if len(flags.tags) > 0 && !info.HasAnyTag(flags.tags) {
					continue
				}
				if info.HasAnyTag(flags.excludeTags) {
					continue
				}
				if flags.category != "" && !strings.EqualFold(info.Category, flags.category) {
					continue
				}
				if len(allowedSeverities) > 0 && !allowedSeverities[info.Severity] {
					continue
				}
				mods = append(mods, m)
			}
			sort.Slice(mods, func(i, j int) bool { return mods[i].Info().ID < mods[j].Info().ID })
			if flags.jsonOutput {
				infos := make([]module.Info, 0, len(mods))
				for _, m := range mods {
					infos = append(infos, m.Info())
				}
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(infos)
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tSEVERITY\tCATEGORY\tTAGS\tSOURCE")
			for _, m := range mods {
				info := m.Info()
				src := info.Source
				if src == "" {
					src = "native"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", info.ID, info.Severity.Label(), info.Category, strings.Join(info.Tags, ","), src)
			}
			w.Flush()
			fmt.Printf("\n%d module(s)\n", len(mods))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&flags.tags, "tags", nil, "only modules with these tags")
	cmd.Flags().StringSliceVar(&flags.excludeTags, "exclude-tags", nil, "exclude modules with these tags")
	cmd.Flags().StringSliceVar(&flags.severities, "severity", nil, "only modules with these severities")
	cmd.Flags().StringVar(&flags.category, "category", "", "only modules in this category (recon, misconfig, cve, auth)")
	cmd.Flags().BoolVar(&flags.jsonOutput, "json", false, "output JSON")
	cmd.Flags().StringSliceVar(&flags.moduleDirs, "module-dir", nil, "additional YAML module directories")
	return cmd
}
