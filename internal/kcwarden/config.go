package kcwarden

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type rawAuditorConfig struct {
	Auditor string   `yaml:"auditor"`
	Allowed []string `yaml:"allowed"`
}

type rawMonitorConfig struct {
	Monitor string           `yaml:"monitor"`
	Config  []map[string]any `yaml:"config"`
}

type rawConfig struct {
	IgnoreDisabledClients *bool              `yaml:"ignore_disabled_clients"`
	Auditors              []rawAuditorConfig `yaml:"auditors"`
	Monitors              []rawMonitorConfig `yaml:"monitors"`
}

// LoadConfig loads a kcwarden-style YAML configuration.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw rawConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse kcwarden config: %w", err)
	}
	cfg := DefaultConfig()
	if raw.IgnoreDisabledClients != nil {
		cfg.IgnoreDisabledClients = *raw.IgnoreDisabledClients
	}
	for _, auditor := range raw.Auditors {
		name := strings.TrimSpace(auditor.Auditor)
		if name == "" {
			continue
		}
		cfg.Allowed[name] = append(cfg.Allowed[name], auditor.Allowed...)
	}
	for _, monitor := range raw.Monitors {
		name := strings.TrimSpace(monitor.Monitor)
		if name == "" {
			continue
		}
		cfg.Monitors = append(cfg.Monitors, MonitorSpec{Name: name, Config: monitor.Config})
	}
	return cfg, nil
}

// Ignored reports whether the named entity is allowlisted for this auditor.
//
// kcwarden semantics: an exact string match wins first; a pattern is treated
// as a regular expression only when it contains one of ? ! + * and is anchored
// at the start (Python re.match). A plain prefix like "spa" therefore does NOT
// match "spa-extra"; use "spa.*" for that.
func (c *Config) Ignored(auditor, entity string) bool {
	if c == nil {
		return false
	}
	for _, pattern := range c.Allowed[auditor] {
		if pattern == "" {
			continue
		}
		if pattern == entity {
			return true
		}
		if !strings.ContainsAny(pattern, "?!+*") {
			continue
		}
		if re, err := regexp.Compile("^(?:" + pattern + ")"); err == nil && re.MatchString(entity) {
			return true
		}
	}
	return false
}

// ConsiderClient applies the generic kcwarden ignore rules.
func ConsiderClient(export *Export, client map[string]any, cfg *Config, auditor string) bool {
	if IsInternalClient(client) {
		return false
	}
	if cfg != nil && cfg.IgnoreDisabledClients && !IsEnabled(client) {
		return false
	}
	if cfg != nil && cfg.Ignored(auditor, ClientID(client)) {
		return false
	}
	return true
}

// MonitorInstances returns configured instances for a monitor name.
func (c *Config) MonitorInstances(name string) []map[string]any {
	if c == nil {
		return nil
	}
	var out []map[string]any
	for _, monitor := range c.Monitors {
		if monitor.Name == name {
			out = append(out, monitor.Config...)
		}
	}
	return out
}
