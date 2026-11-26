package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/progress"
	"github.com/hakanyavuz/keyclohack/internal/recon"
	"github.com/hakanyavuz/keyclohack/internal/scope"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

type discoverFlagValues struct {
	url            string
	discoveryURL   string
	realms         []string
	clientWordlist string
	clientIDs      []string
	jsonOut        bool
	output         string
	insecure       bool
	proxy          string
	scopeFile      string
	allowPrivate   bool
	headers        []string
	timeout        int
	rateLimit      float64
	color          string
	progressMode   string
	maxClients     int
}

func newDiscoverCmd() *cobra.Command {
	flags := &discoverFlagValues{}
	cmd := &cobra.Command{
		Use:     "discover",
		Aliases: []string{"recon", "enum"},
		Short:   "Enumerate realms, clients, endpoints and version fingerprint",
		Long: "Perform a quick, non-destructive reconnaissance of a Keycloak deployment: " +
			"discovered realms, OIDC clients (existence and direct-grant capability), issuer " +
			"and endpoint URLs, version fingerprints/themes, login settings (registration, " +
			"password reset, account/admin console) and edge/WAF presence. " +
			"Unlike scan, no vulnerability modules are executed, so it is fast and easy to read. " +
			"Use --json for machine-readable output.",
		Example: "keyclohack discover -u https://sso.example.com\n" +
			"  keyclohack discover -u https://app.example.com --json\n" +
			"  keyclohack discover --discovery-url https://sso.example.com/realms/master\n" +
			"  keyclohack discover -u https://sso.example.com --output recon.json",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := config.Default()
			if cfgFile != "" {
				loaded, err := config.LoadFile(cfgFile)
				if err != nil {
					return err
				}
				opts = loaded
			}
			changed := func(name string) bool { return cmd.Flags().Changed(name) }
			if changed("url") {
				opts.URL = flags.url
			}
			if changed("discovery-url") {
				opts.DiscoveryURL = flags.discoveryURL
			}
			if changed("realm") {
				opts.Realms = flags.realms
			}
			if changed("client-wordlist") {
				opts.ClientWordlist = flags.clientWordlist
			}
			if changed("client-id") {
				opts.ClientIDs = append(opts.ClientIDs, flags.clientIDs...)
			}
			if changed("insecure") {
				opts.Insecure = flags.insecure
			}
			if changed("proxy") {
				opts.Proxy = flags.proxy
			}
			if changed("scope-file") {
				opts.ScopeFile = flags.scopeFile
			}
			if changed("allow-private") {
				opts.AllowPrivate = flags.allowPrivate
			}
			if changed("header") {
				opts.Headers = flags.headers
			}
			if changed("timeout") {
				opts.TimeoutSeconds = flags.timeout
			}
			if changed("rate-limit") {
				opts.RateLimit = flags.rateLimit
			}
			if changed("color") {
				opts.Color = flags.color
			}
			if changed("progress") {
				opts.Progress = flags.progressMode
			}
			opts.Normalize()

			seed := opts.URL
			if seed == "" && len(opts.URLs) > 0 {
				seed = opts.URLs[0]
			}
			if seed == "" {
				seed = opts.DiscoveryURL
			}
			if strings.TrimSpace(seed) == "" {
				return errors.New("no target provided (use --url or --discovery-url)")
			}

			var sc *scope.Scope
			var err error
			if strings.TrimSpace(opts.ScopeFile) != "" {
				sc, err = scope.LoadFile(opts.ScopeFile, opts.AllowPrivate)
				if err != nil {
					return fmt.Errorf("load engagement scope: %w", err)
				}
			} else {
				sc, err = scope.FromTargets([]string{seed})
				if err != nil {
					return err
				}
			}
			if err := sc.Check(seed); err != nil {
				return err
			}
			client, err := httpclient.New(httpclient.Options{
				Timeout:         opts.Timeout(),
				Retries:         opts.Retries,
				Insecure:        opts.Insecure,
				Proxy:           opts.Proxy,
				Headers:         opts.Headers,
				UserAgent:       opts.UserAgent,
				FollowRedirects: opts.FollowRedirects,
				MaxRedirects:    opts.MaxRedirects,
				RateLimit:       opts.RateLimit,
				MaxBodyBytes:    opts.MaxBodyBytes,
				ValidateURL:     sc.Check,
				Log:             rootLog,
			})
			if err != nil {
				return fmt.Errorf("create http client: %w", err)
			}
			defer client.CloseIdleConnections()

			reconLog := rootLog
			if progress.Enabled(opts.Progress, os.Stderr) && !verbose && !debugFlag {
				reconLog = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
			}
			tgt, err := target.New(seed, client, reconLog)
			if err != nil {
				return err
			}
			tracker := progress.New(os.Stderr, opts.Progress)
			tgt.SetProgress(tracker)
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			if err := target.Discover(ctx, tgt, &opts); err != nil {
				tracker.Close()
				return err
			}
			report, err := recon.Gather(ctx, tgt, &opts)
			if err != nil {
				tracker.Close()
				return err
			}
			tracker.Logf("Recon: %d realm(s), %d client(s), version=%s",
				len(report.Realms), totalReconClients(report), displayVersionForLog(report.Version))
			tracker.Close()

			if strings.TrimSpace(flags.output) != "" {
				if err := writeReconJSON(flags.output, report); err != nil {
					return err
				}
				if !flags.jsonOut {
					fmt.Fprintf(os.Stderr, "[+] recon JSON written: %s\n", flags.output)
				}
			}
			if flags.jsonOut {
				return recon.RenderJSON(os.Stdout, report)
			}
			renderOpts := recon.RenderOptions{
				Color:      useColor(opts.Color),
				MaxClients: flags.maxClients,
			}
			if err := recon.RenderConsole(os.Stdout, report, renderOpts); err != nil {
				return err
			}
			if rootLog.Enabled(context.Background(), slog.LevelDebug) {
				rootLog.Debug("recon complete", "realms", len(report.Realms))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&flags.url, "url", "u", "", "target Keycloak URL")
	cmd.Flags().StringVar(&flags.discoveryURL, "discovery-url", "", "explicit Keycloak OIDC issuer or .well-known discovery URL")
	cmd.Flags().StringSliceVar(&flags.realms, "realm", nil, "additional realms to include in the enumeration")
	cmd.Flags().StringVar(&flags.clientWordlist, "client-wordlist", "", "file with additional OIDC client ids to probe")
	cmd.Flags().StringSliceVar(&flags.clientIDs, "client-id", nil, "additional OIDC client id to probe (repeatable)")
	cmd.Flags().BoolVar(&flags.jsonOut, "json", false, "write the recon report as JSON to stdout")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "write the recon report as JSON to this file")
	cmd.Flags().BoolVarP(&flags.insecure, "insecure", "k", false, "skip TLS certificate verification")
	cmd.Flags().StringVar(&flags.proxy, "proxy", "", "HTTP(S) proxy URL")
	cmd.Flags().StringVar(&flags.scopeFile, "scope-file", "", "engagement scope YAML (allow/deny hosts/CIDRs)")
	cmd.Flags().BoolVar(&flags.allowPrivate, "allow-private", false, "allow explicitly listed private/link-local addresses")
	cmd.Flags().StringSliceVarP(&flags.headers, "header", "H", nil, "extra request header (name: value), repeatable")
	cmd.Flags().IntVar(&flags.timeout, "timeout", 0, "per-request timeout in seconds")
	cmd.Flags().Float64Var(&flags.rateLimit, "rate-limit", 0, "max HTTP requests per second")
	cmd.Flags().StringVar(&flags.color, "color", "", "console color: auto, always, never")
	cmd.Flags().StringVar(&flags.progressMode, "progress", "", "live progress output: auto, always, never")
	cmd.Flags().IntVar(&flags.maxClients, "max-clients", 0, "maximum clients to print in the console table (0 = all)")
	return cmd
}

func totalReconClients(report *recon.Report) int {
	total := 0
	for _, realm := range report.Realms {
		total += len(realm.Clients)
	}
	return total
}

func displayVersionForLog(version string) string {
	if version == "" {
		return "unknown"
	}
	return version
}

func writeReconJSON(path string, report *recon.Report) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal recon report: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write recon report: %w", err)
	}
	return nil
}
