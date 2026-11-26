package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"encoding/json"

	"github.com/hakanyavuz/keyclohack/internal/baseline"
	"github.com/hakanyavuz/keyclohack/internal/build"
	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/engine"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/progress"
	"github.com/hakanyavuz/keyclohack/internal/redact"
	"github.com/hakanyavuz/keyclohack/internal/report"
)

type scanFlagValues struct {
	url          string
	urls         []string
	list         string
	discoveryURL string
	realms       []string

	realmWordlist  string
	clientWordlist string
	clientIDs      []string

	modules           []string
	excludeModules    []string
	tags              []string
	excludeTags       []string
	severities        []string
	moduleDirs        []string
	noEmbeddedModules bool
	unsafe            bool

	concurrency      int
	timeout          int
	retries          int
	rateLimit        float64
	insecure         bool
	proxy            string
	scopeFile        string
	allowPrivate     bool
	headers          []string
	userAgent        string
	noFollowRedirect bool
	maxRedirects     int
	cacheTTL         int

	adminUser      string
	adminPassword  string
	adminToken     string
	adminClientID  string
	userToken      string
	userClientID   string
	userName       string
	userPassword   string
	kcwardenConfig string
	kcwardenIgnore bool
	oobURL         string

	brute                 bool
	bruteMode             string
	bruteUsers            []string
	brutePasswords        []string
	bruteUserWordlist     string
	brutePasswordWordlist string
	bruteClientIDs        []string
	bruteRealm            string
	bruteMaxAttempts      int
	bruteRate             float64
	bruteDelay            int
	bruteContinue         bool

	output        string
	formats       []string
	color         string
	progress      string
	showEvidence  bool
	showInfo      bool
	showSecrets   bool
	selfRegister  bool
	failOn        string
	baseline      string
	failOnNew     bool
	allowlistFile string
	noBanner      bool
	quiet         bool
}

func newScanCmd() *cobra.Command {
	flags := &scanFlagValues{}
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan a Keycloak deployment",
		Long:  "Scan one or more Keycloak URLs for known CVEs, misconfigurations, exposed administrative interfaces and weak credentials.",
		Example: `keyclohack scan -u https://sso.example.com
  keyclohack scan -u https://sso.example.com --brute --show-evidence
  keyclohack scan -u https://sso.example.com --modules cve --severity high,critical
  keyclohack scan -u https://sso.example.com --admin-user admin --admin-password admin`,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := buildScanOptions(cmd, flags)
			if err != nil {
				return err
			}
			if err := opts.Validate(); err != nil {
				return err
			}
			targets := opts.AllTargets()
			if len(targets) == 0 && strings.TrimSpace(opts.DiscoveryURL) != "" {
				targets = []string{opts.DiscoveryURL}
			}
			if len(targets) == 0 {
				return errors.New("no target provided (use --url, --urls, --list or --discovery-url)")
			}
			if opts.Quiet {
				rootLog = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
			}
			engineLog := rootLog
			if progress.Enabled(opts.Progress, os.Stderr) && !opts.Verbose && !opts.Debug {
				engineLog = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
			}
			if !opts.NoBanner && !opts.Quiet {
				printBanner()
			}
			eng, err := engine.New(opts, engineLog)
			if err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			var allReports []*model.Report
			for _, tgt := range targets {
				engineLog.Info("scanning target", "url", tgt)
				rep, scanErr := eng.Scan(ctx, tgt)
				if scanErr != nil {
					fmt.Fprintln(os.Stderr, "scan error:", scanErr)
					if exitCode == 0 {
						exitCode = 1
					}
				}
				if rep != nil {
					allReports = append(allReports, rep)
					if err := outputReport(rep, opts); err != nil {
						fmt.Fprintln(os.Stderr, "report output error:", err)
						if exitCode == 0 {
							exitCode = 1
						}
					}
				}
			}
			if len(allReports) == 0 {
				return errors.New("no scan could be completed")
			}
			applyFailOn(opts.FailOn, allReports)
			applyBaseline(opts, allReports)
			return nil
		},
	}
	registerScanFlags(cmd, flags)
	return cmd
}

func registerScanFlags(cmd *cobra.Command, f *scanFlagValues) {
	fl := cmd.Flags()
	fl.StringVarP(&f.url, "url", "u", "", "target Keycloak URL")
	fl.StringVar(&f.discoveryURL, "discovery-url", "", "explicit Keycloak OIDC issuer or .well-known discovery URL (for fronted deployments)")
	fl.StringSliceVar(&f.urls, "urls", nil, "additional target URLs")
	fl.StringVarP(&f.list, "list", "l", "", "file with one target URL per line")
	fl.StringSliceVar(&f.realms, "realm", nil, "realm(s) to test (default: discovered, primary master)")
	fl.StringVar(&f.realmWordlist, "realm-wordlist", "", "file with additional realm names to enumerate")
	fl.StringVar(&f.clientWordlist, "client-wordlist", "", "file with additional OIDC client ids to enumerate")
	fl.StringSliceVar(&f.clientIDs, "client-id", nil, "additional OIDC client id to enumerate (repeatable)")

	fl.StringSliceVarP(&f.modules, "modules", "m", nil, "only run modules matching these ids/globs")
	fl.StringSliceVar(&f.excludeModules, "exclude-modules", nil, "exclude modules matching these ids/globs")
	fl.StringSliceVar(&f.tags, "tags", nil, "only run modules with these tags")
	fl.StringSliceVar(&f.excludeTags, "exclude-tags", nil, "exclude modules with these tags")
	fl.StringSliceVar(&f.severities, "severity", nil, "only run modules with these severities")
	fl.StringSliceVar(&f.moduleDirs, "modules-dir", nil, "additional YAML module directories")
	fl.BoolVar(&f.noEmbeddedModules, "no-embedded-modules", false, "do not load embedded YAML modules")
	fl.BoolVar(&f.unsafe, "unsafe", false, "allow modules marked unsafe (may change server state)")

	fl.IntVarP(&f.concurrency, "concurrency", "c", 0, "number of parallel module workers")
	fl.IntVar(&f.timeout, "timeout", 0, "per-request timeout in seconds")
	fl.IntVar(&f.retries, "retries", 0, "HTTP retries for transient failures")
	fl.Float64Var(&f.rateLimit, "rate-limit", 0, "max HTTP requests per second")
	fl.BoolVarP(&f.insecure, "insecure", "k", false, "skip TLS certificate verification")
	fl.StringVar(&f.proxy, "proxy", "", "HTTP(S) proxy URL")
	fl.StringVar(&f.scopeFile, "scope-file", "", "engagement scope YAML (allow/deny hosts/CIDRs); default is the exact target host")
	fl.BoolVar(&f.allowPrivate, "allow-private", false, "allow explicitly listed private/link-local addresses in the scope file")
	fl.StringSliceVarP(&f.headers, "header", "H", nil, "extra request header (name: value), repeatable")
	fl.StringVar(&f.userAgent, "user-agent", "", "custom User-Agent")
	fl.BoolVar(&f.noFollowRedirect, "no-follow-redirects", false, "do not follow HTTP redirects")
	fl.IntVar(&f.maxRedirects, "max-redirects", 0, "maximum redirects to follow")
	fl.IntVar(&f.cacheTTL, "cache-ttl", 0, "response cache TTL in seconds (0 disables)")

	fl.StringVar(&f.adminUser, "admin-user", "", "admin username for authenticated checks")
	fl.StringVar(&f.adminPassword, "admin-password", "", "admin password for authenticated checks")
	fl.StringVar(&f.adminToken, "admin-token", "", "admin bearer token for authenticated checks")
	fl.StringVar(&f.adminClientID, "admin-client-id", "", "client id used for admin login (default admin-cli)")
	fl.StringVar(&f.userToken, "user-token", "", "low-privilege user bearer token for authorization differential checks")
	fl.StringVar(&f.userClientID, "user-client-id", "", "client id associated with --user-token")
	fl.StringVar(&f.userName, "user", "", "low-privilege username (reserved for interactive flow checks)")
	fl.StringVar(&f.userPassword, "user-password", "", "low-privilege password (reserved; never logged)")
	fl.StringVar(&f.kcwardenConfig, "kcwarden-config", "", "kcwarden-compatible YAML config for live configuration audit")
	fl.BoolVar(&f.kcwardenIgnore, "kcwarden-ignore-disabled-clients", false, "skip disabled clients in the kcwarden live audit")
	fl.StringVar(&f.oobURL, "oob-url", "", "out-of-band interaction URL you control (SSRF confirmation)")

	fl.BoolVar(&f.brute, "brute", false, "enable the built-in credential brute forcer")
	fl.StringVar(&f.bruteMode, "brute-mode", "", "brute mode: combo, spray, user-enum or browser (form login flow)")
	fl.StringSliceVar(&f.bruteUsers, "brute-users", nil, "usernames for brute force")
	fl.StringSliceVar(&f.brutePasswords, "brute-passwords", nil, "passwords for brute force")
	fl.StringVar(&f.bruteUserWordlist, "brute-user-wordlist", "", "username wordlist file")
	fl.StringVar(&f.brutePasswordWordlist, "brute-password-wordlist", "", "password wordlist file")
	fl.StringSliceVar(&f.bruteClientIDs, "brute-client-ids", nil, "client ids to try for the password grant")
	fl.StringVar(&f.bruteRealm, "brute-realm", "", "realm for brute force (default: target realm)")
	fl.IntVar(&f.bruteMaxAttempts, "brute-max-attempts", 0, "maximum credential attempts per realm (0 = unlimited; built-in wordlist is finite)")
	fl.Float64Var(&f.bruteRate, "brute-rate", 0, "credential attempts per second")
	fl.IntVar(&f.bruteDelay, "brute-delay", 0, "delay between credential attempts in milliseconds")
	fl.BoolVar(&f.bruteContinue, "brute-continue", false, "keep going after valid credentials are found")

	fl.StringVarP(&f.output, "output", "o", "", "output directory (default: reports)")
	fl.StringSliceVar(&f.formats, "format", nil, "output formats: console,json,markdown,html,sarif")
	fl.StringVar(&f.color, "color", "", "console color: auto, always, never")
	fl.StringVar(&f.progress, "progress", "", "live progress output: auto, always, never")
	fl.BoolVar(&f.showEvidence, "show-evidence", false, "include HTTP evidence in console output")
	fl.BoolVar(&f.showInfo, "show-info", false, "include Info findings in console output (they always appear in report files)")
	fl.BoolVar(&f.showSecrets, "show-secrets", false, "do not redact Authorization/Cookie/password/token values from reports (sensitive)")
	fl.BoolVar(&f.selfRegister, "self", false, "register a temporary user if self-registration is enabled, then audit user-level access (state-changing; logs generated credentials and result)")
	fl.StringVar(&f.failOn, "fail-on", "", "exit with code 2 when findings at or above this severity exist")
	fl.StringVar(&f.baseline, "baseline", "", "baseline report JSON to compare against (writes NEW/FIXED/CHANGED diff)")
	fl.BoolVar(&f.failOnNew, "fail-on-new", false, "exit with code 2 when the current scan has findings absent from --baseline")
	fl.StringVar(&f.allowlistFile, "allowlist", "", "YAML allowlist of reviewed/suppressed findings")
	fl.BoolVar(&f.noBanner, "no-banner", false, "suppress the banner")
	fl.BoolVar(&f.quiet, "quiet", false, "suppress banner and informational messages")
}

func buildScanOptions(cmd *cobra.Command, f *scanFlagValues) (config.Options, error) {
	opts := config.Default()
	if cfgFile != "" {
		loaded, err := config.LoadFile(cfgFile)
		if err != nil {
			return opts, err
		}
		opts = loaded
	}
	changed := func(name string) bool { return cmd.Flags().Changed(name) }
	if changed("url") {
		opts.URL = f.url
	}
	if changed("discovery-url") {
		opts.DiscoveryURL = f.discoveryURL
	}
	if changed("urls") {
		opts.URLs = append(opts.URLs, f.urls...)
	}
	if changed("list") {
		lines, err := readLines(f.list)
		if err != nil {
			return opts, fmt.Errorf("read target list: %w", err)
		}
		opts.URLs = append(opts.URLs, lines...)
	}
	if changed("realm") {
		opts.Realms = f.realms
	}
	if changed("realm-wordlist") {
		opts.RealmWordlist = f.realmWordlist
	}
	if changed("client-wordlist") {
		opts.ClientWordlist = f.clientWordlist
	}
	if changed("client-id") {
		opts.ClientIDs = append(opts.ClientIDs, f.clientIDs...)
	}
	if changed("modules") {
		opts.Modules = f.modules
	}
	if changed("exclude-modules") {
		opts.ExcludeModules = f.excludeModules
	}
	if changed("tags") {
		opts.Tags = f.tags
	}
	if changed("exclude-tags") {
		opts.ExcludeTags = f.excludeTags
	}
	if changed("severity") {
		opts.Severities = f.severities
	}
	if changed("modules-dir") {
		opts.ModuleDirs = append(opts.ModuleDirs, f.moduleDirs...)
	}
	if changed("no-embedded-modules") {
		opts.NoEmbeddedModules = f.noEmbeddedModules
	}
	if changed("unsafe") {
		opts.Unsafe = f.unsafe
	}
	if changed("concurrency") {
		opts.Concurrency = f.concurrency
	}
	if changed("timeout") {
		opts.TimeoutSeconds = f.timeout
	}
	if changed("retries") {
		opts.Retries = f.retries
	}
	if changed("rate-limit") {
		opts.RateLimit = f.rateLimit
	}
	if changed("insecure") {
		opts.Insecure = f.insecure
	}
	if changed("proxy") {
		opts.Proxy = f.proxy
	}
	if changed("scope-file") {
		opts.ScopeFile = f.scopeFile
	}
	if changed("allow-private") {
		opts.AllowPrivate = f.allowPrivate
	}
	if changed("header") {
		opts.Headers = f.headers
	}
	if changed("user-agent") {
		opts.UserAgent = f.userAgent
	}
	if changed("no-follow-redirects") && f.noFollowRedirect {
		opts.FollowRedirects = false
	}
	if changed("max-redirects") {
		opts.MaxRedirects = f.maxRedirects
	}
	if changed("cache-ttl") {
		opts.CacheTTLSeconds = f.cacheTTL
	}
	if changed("admin-user") {
		opts.AdminUser = f.adminUser
	}
	if changed("admin-password") {
		opts.AdminPassword = f.adminPassword
	}
	if changed("admin-token") {
		opts.AdminToken = f.adminToken
	}
	if changed("admin-client-id") {
		opts.AdminClientID = f.adminClientID
	}
	if changed("user-token") {
		opts.UserToken = f.userToken
	}
	if changed("user-client-id") {
		opts.UserClientID = f.userClientID
	}
	if changed("user") {
		opts.User = f.userName
	}
	if changed("user-password") {
		opts.UserPassword = f.userPassword
	}
	if changed("kcwarden-config") {
		opts.KcwardenConfig = f.kcwardenConfig
	}
	if changed("kcwarden-ignore-disabled-clients") {
		opts.KcwardenIgnoreDisabledClients = f.kcwardenIgnore
	}
	if changed("oob-url") {
		opts.OOBURL = f.oobURL
	}
	if changed("brute") {
		opts.Brute.Enabled = f.brute
	}
	if changed("brute-mode") {
		opts.Brute.Mode = f.bruteMode
	}
	if changed("brute-users") {
		opts.Brute.Users = f.bruteUsers
	}
	if changed("brute-passwords") {
		opts.Brute.Passwords = f.brutePasswords
	}
	if changed("brute-user-wordlist") {
		opts.Brute.UserWordlist = f.bruteUserWordlist
	}
	if changed("brute-password-wordlist") {
		opts.Brute.PasswordWordlist = f.brutePasswordWordlist
	}
	if changed("brute-client-ids") {
		opts.Brute.ClientIDs = f.bruteClientIDs
	}
	if changed("brute-realm") {
		opts.Brute.Realm = f.bruteRealm
	}
	if changed("brute-max-attempts") {
		opts.Brute.MaxAttempts = f.bruteMaxAttempts
	}
	if changed("brute-rate") {
		opts.Brute.RatePerSecond = f.bruteRate
	}
	if changed("brute-delay") {
		opts.Brute.DelayMS = f.bruteDelay
	}
	if changed("brute-continue") {
		opts.Brute.ContinueOnSuccess = f.bruteContinue
	}
	if changed("output") {
		opts.Output = f.output
	}
	if changed("format") {
		opts.Formats = f.formats
	}
	if changed("color") {
		opts.Color = f.color
	}
	if changed("progress") {
		opts.Progress = f.progress
	}
	if opts.Quiet {
		opts.Progress = "never"
	}
	if changed("show-evidence") {
		opts.ShowEvidence = f.showEvidence
	}
	if changed("show-info") {
		opts.ShowInfo = f.showInfo
	}
	if changed("show-secrets") {
		opts.ShowSecrets = f.showSecrets
	}
	if changed("self") {
		opts.SelfRegister = f.selfRegister
	}
	if changed("fail-on") {
		opts.FailOn = f.failOn
	}
	if changed("baseline") {
		opts.Baseline = f.baseline
	}
	if changed("fail-on-new") {
		opts.FailOnNew = f.failOnNew
	}
	if changed("allowlist") {
		opts.AllowlistFile = f.allowlistFile
	}
	if changed("no-banner") {
		opts.NoBanner = f.noBanner
	}
	if changed("quiet") {
		opts.Quiet = f.quiet
	}
	opts.Verbose = opts.Verbose || verbose
	opts.Debug = opts.Debug || debugFlag
	opts.Normalize()
	return opts, nil
}

func outputReport(rep *model.Report, opts config.Options) error {
	if !opts.ShowSecrets {
		rep = redact.Report(rep)
	}
	showInfo := opts.ShowInfo
	for _, severity := range opts.Severities {
		if strings.EqualFold(strings.TrimSpace(severity), "info") {
			// An explicit --severity info request should not hide the only
			// severity the operator asked for.
			showInfo = true
			break
		}
	}
	renderOpts := report.Options{
		Color:        useColor(opts.Color),
		Verbose:      opts.Verbose,
		ShowEvidence: opts.ShowEvidence,
		ShowInfo:     showInfo,
		Title:        "keyclohack report",
	}
	for _, format := range opts.Formats {
		if strings.EqualFold(format, "console") {
			if err := report.Render(rep, "console", os.Stdout, renderOpts); err != nil {
				return err
			}
		}
	}
	var fileFormats []string
	for _, format := range opts.Formats {
		if !strings.EqualFold(format, "console") {
			fileFormats = append(fileFormats, format)
		}
	}
	if len(fileFormats) == 0 {
		return nil
	}
	dir := opts.Output
	if dir == "" {
		dir = "reports"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	host := reportHost(rep.Target.URL)
	stamp := rep.StartedAt.Format("20060102-150405")
	for _, format := range fileFormats {
		ext := report.Suffix(format)
		name := fmt.Sprintf("keyclohack-%s-%s.%s", host, stamp, ext)
		full := filepath.Join(dir, name)
		f, err := os.Create(full)
		if err != nil {
			return fmt.Errorf("create %s: %w", full, err)
		}
		renderErr := report.Render(rep, format, f, renderOpts)
		closeErr := f.Close()
		if renderErr != nil {
			return fmt.Errorf("render %s: %w", format, renderErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s: %w", full, closeErr)
		}
		if !opts.Quiet {
			fmt.Printf("[+] report written: %s\n", full)
		}
	}
	return nil
}

func reportHost(raw string) string {
	u, err := url.Parse(raw)
	host := ""
	if err == nil && u.Host != "" {
		host = u.Hostname()
	}
	if host == "" {
		host = "target"
	}
	replacer := strings.NewReplacer(":", "_", "/", "_", "\\", "_", " ", "_")
	return replacer.Replace(host)
}

func useColor(mode string) bool {
	switch strings.ToLower(mode) {
	case "always":
		return true
	case "never":
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func applyBaseline(opts config.Options, reports []*model.Report) {
	if strings.TrimSpace(opts.Baseline) == "" {
		if opts.FailOnNew {
			fmt.Fprintln(os.Stderr, "--fail-on-new requires --baseline")
			if exitCode == 0 {
				exitCode = 1
			}
		}
		return
	}
	raw, err := os.ReadFile(opts.Baseline)
	if err != nil {
		fmt.Fprintln(os.Stderr, "baseline read error:", err)
		if exitCode == 0 {
			exitCode = 1
		}
		return
	}
	var base model.Report
	if err := json.Unmarshal(raw, &base); err != nil {
		fmt.Fprintln(os.Stderr, "baseline parse error:", err)
		if exitCode == 0 {
			exitCode = 1
		}
		return
	}
	if err := os.MkdirAll(opts.OutputOrReports(), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "baseline output directory:", err)
		return
	}
	for _, rep := range reports {
		diff, err := baseline.Compare(&base, rep)
		if err != nil {
			fmt.Fprintln(os.Stderr, "baseline compare error:", err)
			if exitCode == 0 {
				exitCode = 1
			}
			continue
		}
		if !opts.ShowSecrets {
			diff.New = redactFindings(diff.New)
			diff.Fixed = redactFindings(diff.Fixed)
			diff.Existing = redactFindings(diff.Existing)
			diff.Changed = redactFindings(diff.Changed)
		}
		host := reportHost(rep.Target.URL)
		stamp := rep.StartedAt.Format("20060102-150405")
		jsonPath := filepath.Join(opts.OutputOrReports(), fmt.Sprintf("keyclohack-%s-%s-diff.json", host, stamp))
		mdPath := filepath.Join(opts.OutputOrReports(), fmt.Sprintf("keyclohack-%s-%s-diff.md", host, stamp))
		if data, err := diff.JSON(); err == nil {
			_ = os.WriteFile(jsonPath, append(data, '\n'), 0o644)
		}
		_ = os.WriteFile(mdPath, []byte(diff.Markdown()), 0o644)
		s := diff.Summary()
		fmt.Printf("[+] baseline diff: NEW=%d FIXED=%d EXISTING=%d CHANGED=%d (%s)\n", s[baseline.New], s[baseline.Fixed], s[baseline.Existing], s[baseline.Changed], jsonPath)
		if opts.FailOnNew && diff.HasNew() && exitCode == 0 {
			exitCode = 2
		}
	}
}

func redactFindings(items []*model.Finding) []*model.Finding {
	out := make([]*model.Finding, 0, len(items))
	for _, f := range items {
		out = append(out, redact.Finding(f))
	}
	return out
}

func applyFailOn(value string, reports []*model.Report) {
	if strings.TrimSpace(value) == "" {
		return
	}
	sev, err := model.ParseSeverity(value)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid --fail-on severity:", err)
		if exitCode == 0 {
			exitCode = 1
		}
		return
	}
	for _, rep := range reports {
		if rep.HasFindingsAtOrAbove(sev) {
			exitCode = 2
			return
		}
	}
}

func readLines(path string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

func printBanner() {
	fmt.Println("+---------------------------------------------------------------+")
	fmt.Printf("|  keyclohack %-10s  modular Keycloak security scanner       |\n", "v"+build.Version)
	fmt.Println("|  use only against systems you are authorized to test          |")
	fmt.Println("+---------------------------------------------------------------+")
}
