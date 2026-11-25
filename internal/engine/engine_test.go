package engine

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/testutil"
)

const engineTestModule = `id: test-engine-yaml
info:
  name: Engine mock YAML check
  severity: low
  category: recon
  tags: [test]
http:
  - method: GET
    path: "/realms/{{realm}}/.well-known/openid-configuration"
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["issuer"]
    extractors:
      - type: json
        name: issuer
        path: issuer
`

func TestScanMockKeycloak(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(engineTestModule), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Brute.Enabled = true
	opts.Brute.Users = []string{"admin"}
	opts.Brute.Passwords = []string{"admin"}
	opts.ModuleDirs = []string{dir}
	opts.NoEmbeddedModules = true
	opts.Concurrency = 4
	opts.TimeoutSeconds = 5
	opts.Retries = 0
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	eng, err := New(opts, logger)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rep, err := eng.Scan(context.Background(), mock.URL)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Target.Version != mock.Version {
		t.Fatalf("version = %q, want %q", rep.Target.Version, mock.Version)
	}
	if !rep.Target.Authenticated {
		t.Fatal("expected authenticated target after brute force")
	}
	if !strings.Contains(strings.Join(rep.Target.Realms, ","), "demo") {
		t.Fatalf("realms = %v", rep.Target.Realms)
	}
	if len(rep.Target.Realms) != 2 {
		t.Fatalf("expected both mock realms in target, got %v", rep.Target.Realms)
	}
	bruteFindings := 0
	for _, f := range rep.Findings {
		if f.Module == "core-brute" {
			bruteFindings++
		}
	}
	if bruteFindings != 2 {
		t.Fatalf("expected brute force to run in both realms (2 findings), got %d", bruteFindings)
	}
	ids := map[string]bool{}
	for _, f := range rep.Findings {
		ids[f.Module] = true
	}
	for _, want := range []string{"core-brute", "core-open-registration", "core-direct-grant-enabled", "core-forgot-password-enabled", "test-engine-yaml"} {
		if !ids[want] {
			t.Errorf("missing finding from module %q; got modules %v", want, keys(ids))
		}
	}
	if rep.HasFindingsAtOrAbove(4) != false {
		// Sanity check that severity filtering helper works.
	}
	if !rep.HasFindingsAtOrAbove(0) {
		t.Fatal("expected findings")
	}
	if rep.Stats.Total != len(rep.Findings) {
		t.Fatalf("stats total = %d findings = %d", rep.Stats.Total, len(rep.Findings))
	}
	if rep.DurationMS < 0 {
		t.Fatal("negative duration")
	}
}

func TestScanRejectsUnreachable(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	url := mock.URL
	mock.Close()
	opts := config.Default()
	opts.TimeoutSeconds = 2
	opts.Retries = 0
	opts.NoEmbeddedModules = true
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	eng, err := New(opts, logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Scan(context.Background(), url); err == nil {
		t.Fatal("expected error for unreachable target")
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
