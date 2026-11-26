// Package module defines the keyclohack check interface and registry.
package module

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/target"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// Info describes a module's metadata.
type Info struct {
	ID          string         `yaml:"id" json:"id"`
	Name        string         `yaml:"name" json:"name"`
	Description string         `yaml:"description,omitempty" json:"description,omitempty"`
	Severity    model.Severity `yaml:"severity" json:"severity"`
	Category    string         `yaml:"category,omitempty" json:"category,omitempty"` // recon, misconfig, cve, auth, brute
	CVEs        []string       `yaml:"cves,omitempty" json:"cves,omitempty"`
	CVSS        float64        `yaml:"cvss,omitempty" json:"cvss,omitempty"`
	Tags        []string       `yaml:"tags,omitempty" json:"tags,omitempty"`
	References  []string       `yaml:"references,omitempty" json:"references,omitempty"`
	Remediation string         `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	Impact      string         `yaml:"impact,omitempty" json:"impact,omitempty"`
	// Affected lists version range expressions such as ">=26.0.0 <26.4.15".
	Affected []string `yaml:"affected,omitempty" json:"affected,omitempty"`
	Authors  []string `yaml:"authors,omitempty" json:"authors,omitempty"`
	// Unsafe marks modules that can change server state (none are enabled
	// without --unsafe).
	Unsafe bool `yaml:"unsafe,omitempty" json:"unsafe,omitempty"`
	// Disabled modules only run when explicitly selected.
	Disabled bool `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	// Source records where the module came from ("native", "yaml", path).
	Source string `yaml:"-" json:"source,omitempty"`
}

// HasTag reports whether the module has the given tag.
func (i Info) HasTag(tag string) bool {
	for _, t := range i.Tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}

// HasAnyTag reports whether the module has any of the given tags.
func (i Info) HasAnyTag(tags []string) bool {
	for _, t := range tags {
		if i.HasTag(t) {
			return true
		}
	}
	return false
}

// Context is passed to every module run.
type Context struct {
	Target  *target.Target
	HTTP    *httpclient.Client
	Options *config.Options
	Log     *slog.Logger
}

// Realm returns the target realm.
func (c *Context) Realm() string {
	if c == nil || c.Target == nil {
		return "master"
	}
	return c.Target.Realm
}

// UserToken returns the supplied low-privilege bearer token, if any.
func (c *Context) UserToken() string {
	if c == nil || c.Target == nil {
		return ""
	}
	return c.Target.UserToken
}

// Version returns the detected Keycloak version (may be nil).
func (c *Context) Version() *version.Version {
	if c == nil || c.Target == nil {
		return nil
	}
	return c.Target.Version
}

// Affected evaluates a module's affected version ranges against the target.
// affected is false and known is false when the version could not be detected.
func (c *Context) Affected(info Info) (affected bool, known bool) {
	if len(info.Affected) == 0 {
		return false, false
	}
	v := c.Version()
	if v == nil {
		return false, false
	}
	ok, _, err := version.CheckAny(info.Affected, v)
	if err != nil {
		c.Log.Warn("invalid affected version range", "module", info.ID, "error", err)
		return false, true
	}
	return ok, true
}

// Fork returns an isolated HTTP client (fresh cookie jar) for multi-step flows.
func (c *Context) Fork() *httpclient.Client {
	if c == nil || c.HTTP == nil {
		return nil
	}
	return c.HTTP.Fork()
}

// NewFinding creates a finding prefilled from module metadata.
func NewFinding(info Info) *model.Finding {
	return &model.Finding{
		ID:          info.ID,
		Name:        info.Name,
		Severity:    info.Severity,
		Module:      info.ID,
		Category:    info.Category,
		CVEs:        append([]string(nil), info.CVEs...),
		CVSS:        info.CVSS,
		Description: info.Description,
		Impact:      info.Impact,
		Remediation: info.Remediation,
		References:  append([]string(nil), info.References...),
		Tags:        append([]string(nil), info.Tags...),
		Confidence:  model.Firm,
		Timestamp:   time.Now(),
	}
}

// New creates a finding for this module.
func (c *Context) NewFinding(info Info) *model.Finding { return NewFinding(info) }

// Module is a single security check.
type Module interface {
	// Info returns immutable module metadata.
	Info() Info
	// Run executes the check against one target.
	Run(ctx context.Context, tc *Context) ([]*model.Finding, error)
}

// Base provides the Info method for native modules.
type Base struct{ info Info }

// NewBase returns a Base with the given info.
func NewBase(info Info) Base { return Base{info: info} }

// Info implements Module.
func (b *Base) Info() Info { return b.info }

// SetInfo replaces the module metadata (used by the loader).
func (b *Base) SetInfo(info Info) { b.info = info }

// Registry holds all available modules.
type Registry struct {
	mu      sync.RWMutex
	modules []Module
	byID    map[string]Module
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{byID: map[string]Module{}}
}

// Register adds a module. Duplicate IDs are rejected.
func (r *Registry) Register(m Module) error {
	if m == nil {
		return fmt.Errorf("nil module")
	}
	info := m.Info()
	if strings.TrimSpace(info.ID) == "" {
		return fmt.Errorf("module has empty id")
	}
	if strings.TrimSpace(info.Name) == "" {
		return fmt.Errorf("module %s has empty name", info.ID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byID[info.ID]; exists {
		return fmt.Errorf("duplicate module id %q", info.ID)
	}
	r.modules = append(r.modules, m)
	r.byID[info.ID] = m
	return nil
}

// RegisterAll registers several modules.
func (r *Registry) RegisterAll(modules ...Module) error {
	for _, m := range modules {
		if err := r.Register(m); err != nil {
			return err
		}
	}
	return nil
}

// Modules returns all registered modules.
func (r *Registry) Modules() []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Module, len(r.modules))
	copy(out, r.modules)
	return out
}

// Get returns a module by ID.
func (r *Registry) Get(id string) (Module, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.byID[id]
	return m, ok
}

// Len returns the module count.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.modules)
}

// Selection filters modules.
type Selection struct {
	Include       []string
	Exclude       []string
	Tags          []string
	ExcludeTags   []string
	MinSeverity   model.Severity
	Unsafe        bool
	Authenticated bool
}

// Match reports whether the module info passes the selection.
func (s Selection) Match(info Info) bool {
	if info.Unsafe && !s.Unsafe {
		return false
	}
	if info.Disabled && len(s.Include) == 0 {
		return false
	}
	if len(s.Include) > 0 && !matchAnyPattern(s.Include, info.ID) {
		return false
	}
	if len(s.Exclude) > 0 && matchAnyPattern(s.Exclude, info.ID) {
		return false
	}
	if len(s.Tags) > 0 && !info.HasAnyTag(s.Tags) {
		return false
	}
	if len(s.ExcludeTags) > 0 && info.HasAnyTag(s.ExcludeTags) {
		return false
	}
	if info.Severity < s.MinSeverity {
		return false
	}
	return true
}

func matchAnyPattern(patterns []string, id string) bool {
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == id || p == "*" {
			return true
		}
		if strings.ContainsAny(p, "*?[") {
			if ok, err := path.Match(p, id); err == nil && ok {
				return true
			}
		}
		if strings.Contains(id, p) {
			return true
		}
	}
	return false
}

// Filter returns the modules matching sel.
func (r *Registry) Filter(sel Selection) []Module {
	var out []Module
	for _, m := range r.Modules() {
		if sel.Match(m.Info()) {
			out = append(out, m)
		}
	}
	return out
}
