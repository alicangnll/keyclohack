package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/cvedb"
	"github.com/hakanyavuz/keyclohack/internal/engine"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

var cveIDPattern = regexp.MustCompile("(?i)^CVE-[0-9]{4}-[0-9]{4,}$")

type cveFlagValues struct {
	url          string
	realm        string
	adminUser    string
	adminPass    string
	adminToken   string
	adminClient  string
	insecure     bool
	timeout      int
	proxy        string
	scopeFile    string
	allowPrivate bool
	jsonOutput   bool
}

func newCVECmd() *cobra.Command {
	flags := &cveFlagValues{}
	cmd := &cobra.Command{
		Use:     "cve CVE-YYYY-NNNN -u URL",
		Short:   "Run the available safe check or version check for one CVE",
		Long:    "Run one CVE against a Keycloak target. If keyclohack has a dedicated active/config check for the CVE, that check is selected; otherwise the version-based core-cve-database correlation is used. The command never prints PoC/source URLs and never performs destructive account changes.\n\nExit codes: 0 = affected/finding, 2 = target not affected, 3 = unknown/no version.",
		Args:    cobra.ExactArgs(1),
		Example: "keyclohack cve CVE-2023-0105 -u http://127.0.0.1:8080\n  keyclohack cve CVE-2026-18963 -u https://sso.example.com --json\n  keyclohack cve CVE-2026-114938 -u https://sso.example.com --admin-user admin --admin-password admin",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCVE(flags, strings.TrimSpace(args[0]))
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&flags.url, "url", "u", "", "Keycloak base URL")
	fl.StringVar(&flags.realm, "realm", "", "restrict discovery/checks to one realm")
	fl.StringVar(&flags.adminUser, "admin-user", "", "admin username for authenticated checks")
	fl.StringVar(&flags.adminPass, "admin-password", "", "admin password for authenticated checks")
	fl.StringVar(&flags.adminToken, "admin-token", "", "existing admin access token")
	fl.StringVar(&flags.adminClient, "admin-client-id", "admin-cli", "admin token client id")
	fl.BoolVar(&flags.insecure, "insecure", false, "skip TLS verification")
	fl.IntVar(&flags.timeout, "timeout", 15, "HTTP timeout in seconds")
	fl.StringVar(&flags.proxy, "proxy", "", "HTTP proxy URL")
	fl.StringVar(&flags.scopeFile, "scope-file", "", "engagement scope YAML (allow/deny hosts/CIDRs)")
	fl.BoolVar(&flags.allowPrivate, "allow-private", false, "allow explicitly listed private/link-local addresses")
	fl.BoolVar(&flags.jsonOutput, "json", false, "JSON output")
	return cmd
}

func runCVE(flags *cveFlagValues, cve string) error {
	if !cveIDPattern.MatchString(strings.ToUpper(cve)) {
		return fmt.Errorf("invalid CVE id %q (expected CVE-YYYY-NNNN)", cve)
	}
	cve = strings.ToUpper(cve)
	if strings.TrimSpace(flags.url) == "" {
		return errors.New("no target provided (use -u/--url)")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	baseOpts := config.Default()
	baseOpts.URL = flags.url
	baseOpts.AdminUser = flags.adminUser
	baseOpts.AdminPassword = flags.adminPass
	baseOpts.AdminToken = flags.adminToken
	baseOpts.AdminClientID = flags.adminClient
	baseOpts.Insecure = flags.insecure
	baseOpts.TimeoutSeconds = flags.timeout
	baseOpts.Proxy = flags.proxy
	baseOpts.ScopeFile = flags.scopeFile
	baseOpts.AllowPrivate = flags.allowPrivate
	baseOpts.Progress = "never"
	baseOpts.NoBanner = true
	baseOpts.Quiet = true
	if flags.realm != "" {
		baseOpts.Realms = []string{flags.realm}
	}

	inspectEngine, err := engine.New(baseOpts, log)
	if err != nil {
		return err
	}
	selected := []string{"core-cve-database"}
	var active []string
	if inspectEngine.Registry() != nil {
		for _, mod := range inspectEngine.Registry().Modules() {
			info := mod.Info()
			if containsCVE(info.CVEs, cve) {
				selected = append(selected, info.ID)
				active = append(active, info.ID)
			}
		}
	}
	selected = uniqueStrings(selected)
	baseOpts.Modules = selected

	advisories, _ := cvedb.Load()
	var advisory *cvedb.Advisory
	for _, item := range advisories {
		if strings.EqualFold(item.CVE, cve) {
			advisory = item
			break
		}
	}
	if advisory == nil && len(active) == 0 {
		return fmt.Errorf("%s is not in the embedded advisory DB and has no dedicated module", cve)
	}

	eng, err := engine.New(baseOpts, log)
	if err != nil {
		return err
	}
	report, err := eng.Scan(context.Background(), flags.url)
	if err != nil && report == nil {
		return err
	}
	findings := filterCVEFindings(report, cve)
	targetVersion := ""
	if report != nil {
		targetVersion = report.Target.Version
	}

	affected := false
	if advisory != nil && targetVersion != "" {
		if parsed, parseErr := version.Parse(targetVersion); parseErr == nil {
			affected = advisory.Affected(parsed)
		}
	}
	status := "unknown"
	if len(findings) > 0 {
		status = "affected"
		affected = true
	} else if targetVersion != "" && advisory != nil && len(advisory.Ranges) > 0 {
		if affected {
			status = "affected"
		} else {
			status = "not_affected"
		}
	}

	result := map[string]any{
		"cve":            cve,
		"title":          cveTitle(advisory, findings),
		"target":         flags.url,
		"version":        targetVersion,
		"affected":       affected,
		"status":         status,
		"active_checks":  active,
		"affected_range": cveRanges(advisory),
		"findings":       cveFindingSummariesJSON(findings),
		"note":           cveNote(active, advisory),
	}
	if flags.jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return err
		}
		return cveExit(status)
	}

	fmt.Printf("%s  %s\n", cve, cveTitle(advisory, findings))
	fmt.Printf("Target: %s\n", flags.url)
	if targetVersion != "" {
		fmt.Printf("Version: %s\n", targetVersion)
	} else {
		fmt.Println("Version: unknown")
	}
	if ranges := cveRanges(advisory); ranges != "" {
		fmt.Printf("Affected: %s\n", ranges)
	}
	if len(active) > 0 {
		fmt.Printf("Active check: %s\n", strings.Join(active, ", "))
	} else {
		fmt.Println("Active check: none (version-only)")
	}
	fmt.Printf("Result: %s\n", strings.ToUpper(status))
	for _, finding := range cveFindingSummaries(findings) {
		fmt.Printf("[%s] %s\n", strings.ToUpper(finding.Severity), finding.Name)
		if finding.Evidence != "" {
			fmt.Printf("  %s\n", truncateText(finding.Evidence, 700))
		}
	}
	if note := cveNote(active, advisory); note != "" {
		fmt.Printf("Note: %s\n", note)
	}
	return cveExit(status)
}

type cveFindingSummary struct {
	Severity string
	Name     string
	Module   string
	Evidence string
}

func containsCVE(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

func uniqueStrings(list []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func filterCVEFindings(report *model.Report, cve string) []*model.Finding {
	if report == nil {
		return nil
	}
	var out []*model.Finding
	for _, finding := range report.Findings {
		if containsCVE(finding.CVEs, cve) {
			out = append(out, finding)
		}
	}
	return out
}

func cveTitle(advisory *cvedb.Advisory, findings []*model.Finding) string {
	if advisory != nil && advisory.Summary != "" {
		return advisory.Summary
	}
	if len(findings) > 0 {
		return findings[0].Name
	}
	return "No title available"
}

func cveRanges(advisory *cvedb.Advisory) string {
	if advisory == nil {
		return ""
	}
	if len(advisory.Ranges) > 0 {
		return strings.Join(advisory.Ranges, "; ")
	}
	return "no Keycloak-server version range"
}

func cveFindingSummaries(findings []*model.Finding) []cveFindingSummary {
	out := make([]cveFindingSummary, 0, len(findings))
	for _, finding := range findings {
		out = append(out, cveFindingSummary{
			Severity: finding.Severity.String(),
			Name:     finding.Name,
			Module:   finding.Module,
			Evidence: truncateText(finding.Evidence, 700),
		})
	}
	return out
}

func cveFindingSummariesJSON(findings []*model.Finding) []map[string]any {
	out := make([]map[string]any, 0, len(findings))
	for _, finding := range cveFindingSummaries(findings) {
		out = append(out, map[string]any{
			"severity": finding.Severity,
			"name":     finding.Name,
			"module":   finding.Module,
			"evidence": finding.Evidence,
		})
	}
	return out
}

func cveNote(active []string, advisory *cvedb.Advisory) string {
	if len(active) == 0 {
		return "version-only check; no dedicated active PoC/exploit is integrated for this CVE"
	}
	if advisory == nil {
		return "dedicated active/config check; no embedded version range"
	}
	return "safe active/config check selected; no destructive exploit is performed"
}

func cveExit(status string) error {
	switch status {
	case "affected":
		return nil
	case "not_affected":
		exitCode = 2
		return nil
	default:
		exitCode = 3
		return nil
	}
}

func truncateText(value string, max int) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}
