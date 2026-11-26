// Package config defines runtime options for keyclohack.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// CVEDBOptions configures the version-based CVE correlation module.
type CVEDBOptions struct {
	Disabled    bool   `yaml:"disabled"`
	MinSeverity string `yaml:"min_severity"`
	MaxFindings int    `yaml:"max_findings"`
}

// BruteOptions configures the built-in credential brute forcer.
type BruteOptions struct {
	Enabled           bool     `yaml:"enabled"`
	Mode              string   `yaml:"mode"` // combo | spray | user-enum
	Users             []string `yaml:"users"`
	Passwords         []string `yaml:"passwords"`
	UserWordlist      string   `yaml:"user_wordlist"`
	PasswordWordlist  string   `yaml:"password_wordlist"`
	ClientIDs         []string `yaml:"client_ids"`
	Realm             string   `yaml:"realm"`
	MaxAttempts       int      `yaml:"max_attempts"`
	RatePerSecond     float64  `yaml:"rate_per_second"`
	DelayMS           int      `yaml:"delay_ms"`
	StopOnLockout     bool     `yaml:"stop_on_lockout"`
	ContinueOnSuccess bool     `yaml:"continue_on_success"`
}

// Options are all scan options. They can be supplied on the command line, in a
// YAML config file, or both (flags win).
type Options struct {
	// Target
	URL  string   `yaml:"url"`
	URLs []string `yaml:"urls"`
	// DiscoveryURL is an explicit OIDC issuer or discovery document URL. Use it
	// when the application URL in front of Keycloak does not expose discovery.
	DiscoveryURL   string   `yaml:"discovery_url"`
	Realms         []string `yaml:"realms"`
	RealmWordlist  string   `yaml:"realm_wordlist"`
	ClientWordlist string   `yaml:"client_wordlist"`
	// ClientIDs are explicit OIDC client ids to probe (in addition to
	// discovered and built-in candidates).
	ClientIDs []string `yaml:"client_ids"`

	// Module selection
	Modules           []string `yaml:"modules"`
	ExcludeModules    []string `yaml:"exclude_modules"`
	Tags              []string `yaml:"tags"`
	ExcludeTags       []string `yaml:"exclude_tags"`
	Severities        []string `yaml:"severities"`
	ModuleDirs        []string `yaml:"module_dirs"`
	NoEmbeddedModules bool     `yaml:"no_embedded_modules"`
	Unsafe            bool     `yaml:"unsafe"` // allow modules that may change state

	// Networking
	Concurrency     int      `yaml:"concurrency"`
	TimeoutSeconds  int      `yaml:"timeout_seconds"`
	Retries         int      `yaml:"retries"`
	RateLimit       float64  `yaml:"rate_limit"`
	Insecure        bool     `yaml:"insecure"`
	Proxy           string   `yaml:"proxy"`
	Headers         []string `yaml:"headers"`
	UserAgent       string   `yaml:"user_agent"`
	FollowRedirects bool     `yaml:"follow_redirects"`
	MaxRedirects    int      `yaml:"max_redirects"`
	CacheTTLSeconds int      `yaml:"cache_ttl_seconds"`
	MaxBodyBytes    int64    `yaml:"max_body_bytes"`

	// Engagement scope. Empty ScopeFile means the exact target host only.
	ScopeFile    string `yaml:"scope_file"`
	AllowPrivate bool   `yaml:"allow_private"`

	// Authenticated scanning
	AdminUser                     string `yaml:"admin_user"`
	AdminPassword                 string `yaml:"admin_password"`
	AdminToken                    string `yaml:"admin_token"`
	AdminClientID                 string `yaml:"admin_client_id"`
	UserToken                     string `yaml:"user_token"`
	UserClientID                  string `yaml:"user_client_id"`
	User                          string `yaml:"user"`
	UserPassword                  string `yaml:"user_password"`
	KcwardenConfig                string `yaml:"kcwarden_config"`
	KcwardenIgnoreDisabledClients bool   `yaml:"kcwarden_ignore_disabled_clients"`

	// Out-of-band interaction helper (interactsh/collaborator URL you own)
	OOBURL string `yaml:"oob_url"`

	// Version-based CVE correlation database.
	CVEDB CVEDBOptions `yaml:"cve_database"`

	// Brute force
	Brute BruteOptions `yaml:"brute"`

	// Output
	Progress      string   `yaml:"progress"` // auto | always | never
	Output        string   `yaml:"output"`
	Formats       []string `yaml:"formats"`
	Color         string   `yaml:"color"`
	Verbose       bool     `yaml:"verbose"`
	Debug         bool     `yaml:"debug"`
	Quiet         bool     `yaml:"quiet"`
	NoBanner      bool     `yaml:"no_banner"`
	FailOn        string   `yaml:"fail_on"`
	Baseline      string   `yaml:"baseline"`
	FailOnNew     bool     `yaml:"fail_on_new"`
	AllowlistFile string   `yaml:"allowlist_file"`
	ShowEvidence  bool     `yaml:"show_evidence"`
	ShowInfo      bool     `yaml:"show_info"`
	ShowSecrets   bool     `yaml:"show_secrets"`
	SelfRegister  bool     `yaml:"self_register"`

	// ConfigFile is the path the options were loaded from (not serialized).
	ConfigFile string `yaml:"-"`
}

// Default returns the default scan options.
func Default() Options {
	return Options{
		Realms:          nil,
		Concurrency:     8,
		TimeoutSeconds:  15,
		Retries:         2,
		RateLimit:       20,
		FollowRedirects: true,
		MaxRedirects:    5,
		CacheTTLSeconds: 0,
		MaxBodyBytes:    2 * 1024 * 1024,
		UserAgent:       "keyclohack/1.0 (+https://github.com/hakanyavuz/keyclohack)",
		AdminClientID:   "admin-cli",
		Formats:         []string{"console", "json", "markdown", "html"},
		Color:           "auto",
		Progress:        "auto",
		ModuleDirs:      nil,
		CVEDB: CVEDBOptions{
			Disabled: false,
		},
		Brute: BruteOptions{
			Enabled:       false,
			Mode:          "combo",
			ClientIDs:     []string{"admin-cli", "account", "security-admin-console"},
			MaxAttempts:   0, // 0 = no cap; the built-in wordlist is finite
			RatePerSecond: 5,
			StopOnLockout: true,
		},
	}
}

// LoadFile overlays YAML config file values on top of defaults.
func LoadFile(path string) (Options, error) {
	opts := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return opts, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, &opts); err != nil {
		return opts, fmt.Errorf("parse config %s: %w", path, err)
	}
	opts.ConfigFile = path
	opts.Normalize()
	return opts, nil
}

// Normalize applies defaults to zero values and cleans lists.
func (o *Options) Normalize() {
	d := Default()
	if o.Concurrency <= 0 {
		o.Concurrency = d.Concurrency
	}
	if o.TimeoutSeconds <= 0 {
		o.TimeoutSeconds = d.TimeoutSeconds
	}
	if o.Retries < 0 {
		o.Retries = d.Retries
	}
	if o.RateLimit <= 0 {
		o.RateLimit = d.RateLimit
	}
	if o.MaxRedirects <= 0 {
		o.MaxRedirects = d.MaxRedirects
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = d.MaxBodyBytes
	}
	if o.UserAgent == "" {
		o.UserAgent = d.UserAgent
	}
	if o.AdminClientID == "" {
		o.AdminClientID = d.AdminClientID
	}
	if o.Color == "" {
		o.Color = d.Color
	}
	if o.Progress == "" {
		o.Progress = d.Progress
	}
	if len(o.Formats) == 0 {
		o.Formats = d.Formats
	}
	o.URL = strings.TrimSpace(o.URL)
	if o.Brute.Mode == "" {
		o.Brute.Mode = "combo"
	}
	if o.Brute.MaxAttempts <= 0 {
		o.Brute.MaxAttempts = d.Brute.MaxAttempts
	}
	if o.Brute.RatePerSecond <= 0 {
		o.Brute.RatePerSecond = d.Brute.RatePerSecond
	}
	if len(o.Brute.ClientIDs) == 0 {
		o.Brute.ClientIDs = d.Brute.ClientIDs
	}
	o.Realms = cleanList(o.Realms)
	o.ClientIDs = cleanList(o.ClientIDs)
	o.Modules = cleanList(o.Modules)
	o.ExcludeModules = cleanList(o.ExcludeModules)
	o.Tags = cleanList(o.Tags)
	o.ExcludeTags = cleanList(o.ExcludeTags)
	o.Severities = cleanList(o.Severities)
	o.ModuleDirs = cleanList(o.ModuleDirs)
	o.Formats = cleanList(o.Formats)
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

// Timeout returns the request timeout.
func (o Options) Timeout() time.Duration { return time.Duration(o.TimeoutSeconds) * time.Second }

// CacheTTL returns the response cache TTL.
func (o Options) CacheTTL() time.Duration {
	return time.Duration(o.CacheTTLSeconds) * time.Second
}

// OutputOrReports returns the configured output directory or the standard default.
func (o Options) OutputOrReports() string {
	if strings.TrimSpace(o.Output) != "" {
		return o.Output
	}
	return "reports"
}

// AllTargets merges URL and URLs while preserving order and removing duplicates.
func (o Options) AllTargets() []string {
	var out []string
	seen := map[string]struct{}{}
	for _, u := range append([]string{o.URL}, o.URLs...) {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

// Validate checks option consistency.
func (o Options) Validate() error {
	if len(o.AllTargets()) == 0 && strings.TrimSpace(o.DiscoveryURL) == "" {
		return fmt.Errorf("no target URL provided (use --url, --urls or --discovery-url)")
	}
	if o.Concurrency < 1 || o.Concurrency > 128 {
		return fmt.Errorf("concurrency must be between 1 and 128")
	}
	if o.TimeoutSeconds < 1 {
		return fmt.Errorf("timeout_seconds must be positive")
	}
	if o.FailOnNew && strings.TrimSpace(o.Baseline) == "" {
		return fmt.Errorf("fail_on_new requires baseline (set --baseline)")
	}
	validFormats := map[string]bool{"console": true, "json": true, "markdown": true, "md": true, "html": true, "sarif": true, "csv": true}
	for _, f := range o.Formats {
		if !validFormats[strings.ToLower(f)] {
			return fmt.Errorf("unknown output format %q (valid: console, json, markdown, html, sarif, csv)", f)
		}
	}
	switch strings.ToLower(o.Color) {
	case "auto", "always", "never":
	default:
		return fmt.Errorf("color must be auto, always or never")
	}
	switch strings.ToLower(o.Progress) {
	case "auto", "always", "never":
	default:
		return fmt.Errorf("progress must be auto, always or never")
	}
	return nil
}
