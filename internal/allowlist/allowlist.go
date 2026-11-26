// Package allowlist suppresses reviewed findings from a scan report.
package allowlist

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

type Rule struct {
	ID          string `yaml:"id"`
	Module      string `yaml:"module"`
	CVE         string `yaml:"cve"`
	Realm       string `yaml:"realm"`
	Fingerprint string `yaml:"fingerprint"`
	Reason      string `yaml:"reason"`
}

type File struct {
	Suppress []Rule `yaml:"suppress"`
}

// Load reads a YAML allowlist. A missing path is an error.
func Load(path string) ([]Rule, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read allowlist: %w", err)
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse allowlist %s: %w", path, err)
	}
	return file.Suppress, nil
}

// Match reports whether finding f is suppressed by any rule.
func Match(rules []Rule, f *model.Finding) bool {
	if f == nil {
		return false
	}
	for _, r := range rules {
		if r.ID == "" && r.Module == "" && r.CVE == "" && r.Realm == "" && r.Fingerprint == "" {
			continue
		}
		if r.ID != "" && !strings.EqualFold(r.ID, f.ID) {
			continue
		}
		if r.Module != "" && !matchGlob(r.Module, f.Module) {
			continue
		}
		if r.CVE != "" && !hasCVE(f.CVEs, r.CVE) {
			continue
		}
		if r.Realm != "" && !strings.EqualFold(r.Realm, f.Realm) {
			continue
		}
		if r.Fingerprint != "" && r.Fingerprint != f.Fingerprint && r.Fingerprint != f.Key() {
			continue
		}
		return true
	}
	return false
}

func hasCVE(cves []string, want string) bool {
	for _, cve := range cves {
		if strings.EqualFold(cve, want) {
			return true
		}
	}
	return false
}

func matchGlob(pattern, value string) bool {
	if pattern == value {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return false
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	rest := value[len(parts[0]):]
	for i := 1; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	return true
}
