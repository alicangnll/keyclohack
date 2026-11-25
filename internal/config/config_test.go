package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultNormalizeValidate(t *testing.T) {
	opts := Default()
	opts.Normalize()
	if opts.Concurrency != 8 || opts.TimeoutSeconds != 15 || opts.Timeout() != 15*time.Second {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
	if err := opts.Validate(); err == nil {
		t.Fatal("expected validation error without targets")
	}
	opts.URL = "https://sso.example.com"
	opts.URLs = []string{"https://sso2.example.com", "https://sso.example.com"}
	opts.Normalize()
	targets := opts.AllTargets()
	if len(targets) != 2 || targets[0] != opts.URL || targets[1] != "https://sso2.example.com" {
		t.Fatalf("unexpected targets: %v", targets)
	}
	if err := opts.Validate(); err != nil {
		t.Fatalf("expected valid options: %v", err)
	}
}

func TestLoadFileOverridesDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `url: https://sso.example.com
concurrency: 3
rate_limit: 7.5
cve_database:
  min_severity: medium
  max_findings: 10
brute:
  enabled: true
  max_attempts: 12
formats: [json, sarif]
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	opts, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if opts.URL != "https://sso.example.com" || opts.Concurrency != 3 || opts.RateLimit != 7.5 {
		t.Fatalf("file values not applied: %+v", opts)
	}
	if !opts.Brute.Enabled || opts.Brute.MaxAttempts != 12 {
		t.Fatalf("brute values not applied: %+v", opts.Brute)
	}
	if opts.CVEDB.MinSeverity != "medium" || opts.CVEDB.MaxFindings != 10 {
		t.Fatalf("cve database values not applied: %+v", opts.CVEDB)
	}
	if len(opts.Formats) != 2 || opts.Formats[0] != "json" || opts.Formats[1] != "sarif" {
		t.Fatalf("formats not applied: %v", opts.Formats)
	}
	if err := opts.Validate(); err != nil {
		t.Fatalf("loaded options should be valid: %v", err)
	}
}

func TestDiscoveryURLOnlyIsValid(t *testing.T) {
	opts := Default()
	opts.DiscoveryURL = "https://sso.example.com/realms/master/.well-known/openid-configuration"
	opts.Normalize()
	if err := opts.Validate(); err != nil {
		t.Fatalf("discovery-url-only options should be valid: %v", err)
	}
}

func TestLoadFileMissing(t *testing.T) {
	if _, err := LoadFile(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}
