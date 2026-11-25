package module

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

const testModuleYAML = `id: test-mock-check
info:
  name: Mock discovery check
  severity: low
  category: recon
  tags: [test, mock]
  description: |
    Test-only YAML check.
  remediation: none
  references:
    - https://example.com
http:
  - method: GET
    path: "/.well-known/mock-config"
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["version"]
      - type: regex
        part: header
        regex: ["(?i)content-type: application/json"]
    extractors:
      - type: regex
        name: extracted_version
        part: body
        group: 1
        regex: ["version.:.([0-9.]+)"]
`

func TestLoadYAMLFSAndRun(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(testModuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	count, err := reg.LoadYAMLDir(dir)
	if err != nil {
		t.Fatalf("LoadYAMLDir: %v", err)
	}
	if count != 1 || reg.Len() != 1 {
		t.Fatalf("loaded %d modules, registry %d", count, reg.Len())
	}
	m, ok := reg.Get("test-mock-check")
	if !ok {
		t.Fatal("module not registered")
	}
	info := m.Info()
	if info.Severity.Label() != "LOW" || info.Category != "recon" {
		t.Fatalf("unexpected info: %+v", info)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"version\":\"26.3.1\"}"))
	}))
	defer srv.Close()
	client, err := httpclient.New(httpclient.Options{Timeout: 5e9, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	tgt, err := target.New(srv.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	tc := &Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
	findings, err := m.Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].Extracted["extracted_version"] != "26.3.1" {
		t.Fatalf("extracted version = %q", findings[0].Extracted["extracted_version"])
	}
	if findings[0].Confidence != "firm" {
		t.Fatalf("confidence = %q", findings[0].Confidence)
	}
	if !strings.Contains(findings[0].Evidence, "status=200") {
		t.Fatalf("evidence missing status detail: %q", findings[0].Evidence)
	}
}

func TestLoadYAMLRejectsInvalid(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("id: broken\ninfo:\n  name: broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	if _, err := reg.LoadYAMLDir(dir); err == nil {
		t.Fatal("expected loader error for module without http checks")
	}
}
