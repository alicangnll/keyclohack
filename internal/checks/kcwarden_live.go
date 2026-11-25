package checks

import (
	"context"
	"strings"
	"sync"

	"github.com/hakanyavuz/keyclohack/internal/kcwarden"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

type kcwSnapshot struct {
	once     sync.Once
	export   *kcwarden.Export
	cfg      *kcwarden.Config
	findings []kcwarden.Finding
	err      error
}

var kcwSnapshots sync.Map

type kcwardenAuditorModule struct {
	spec kcwarden.AuditorSpec
}

func (m *kcwardenAuditorModule) Info() module.Info {
	return module.Info{
		ID:          m.spec.ID,
		Name:        "kcwarden: " + humanizeClass(m.spec.Class),
		Description: "kcwarden configuration auditor " + m.spec.Class + " (reimplemented from iteratec/kcwarden)",
		Severity:    m.spec.Severity,
		Category:    "misconfig",
		Tags:        []string{"kcwarden", "config", m.spec.Category},
		Source:      "native",
	}
}

func (m *kcwardenAuditorModule) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || strings.TrimSpace(tc.Target.AdminToken) == "" {
		return nil, nil
	}
	snapshot := kcwGetSnapshot(ctx, tc)
	if snapshot == nil || snapshot.err != nil {
		return nil, nil
	}
	filtered := make([]kcwarden.Finding, 0, 4)
	for _, finding := range snapshot.findings {
		if finding.Auditor == m.spec.Class {
			filtered = append(filtered, finding)
		}
	}
	return kcwarden.ToModelFindings(filtered), nil
}

func kcwGetSnapshot(ctx context.Context, tc *module.Context) *kcwSnapshot {
	key := tc.Target
	value, _ := kcwSnapshots.LoadOrStore(key, &kcwSnapshot{})
	snapshot := value.(*kcwSnapshot)
	snapshot.once.Do(func() {
		cfg := kcwarden.DefaultConfig()
		if tc.Options != nil {
			if path := strings.TrimSpace(tc.Options.KcwardenConfig); path != "" {
				loaded, err := kcwarden.LoadConfig(path)
				if err != nil {
					snapshot.err = err
					return
				}
				cfg = loaded
			}
			if tc.Options.KcwardenIgnoreDisabledClients {
				cfg.IgnoreDisabledClients = true
			}
		}
		export, err := kcwarden.Fetch(ctx, tc.HTTP, tc.Target.BaseURL, tc.Target.AdminToken, tc.Target.Realm)
		if err != nil {
			snapshot.err = err
			return
		}
		kcwarden.FetchUsers(ctx, tc.HTTP, tc.Target.BaseURL, tc.Target.AdminToken, tc.Target.Realm, export)
		snapshot.export = export
		snapshot.cfg = cfg
		snapshot.findings = kcwarden.Run(export, cfg)
	})
	return snapshot
}

// kcwardenHealthModule surfaces export/config errors that would otherwise be
// swallowed by the individual auditor modules (which must not emit 53 errors).
type kcwardenHealthModule struct{}

func (m *kcwardenHealthModule) Info() module.Info {
	return module.Info{
		ID:          "core-kcwarden-audit-health",
		Name:        "kcwarden live audit export health",
		Description: "Reports when the live kcwarden audit cannot fetch or parse the realm export/config.",
		Severity:    model.Info,
		Category:    "misconfig",
		Tags:        []string{"kcwarden", "config"},
		Source:      "native",
	}
}

func (m *kcwardenHealthModule) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || strings.TrimSpace(tc.Target.AdminToken) == "" {
		return nil, nil
	}
	snapshot := kcwGetSnapshot(ctx, tc)
	if snapshot == nil || snapshot.err == nil {
		return nil, nil
	}
	f := tc.NewFinding(m.Info())
	f.ID = "core-kcwarden-audit-health-export"
	f.Name = "kcwarden live audit could not load the realm export"
	f.Evidence = snapshot.err.Error()
	return []*model.Finding{f}, nil
}

func kcwardenModules() []module.Module {
	specs := kcwarden.AuditorSpecs()
	out := make([]module.Module, 0, len(specs))
	for _, spec := range specs {
		out = append(out, &kcwardenAuditorModule{spec: spec})
	}
	out = append(out, &kcwardenHealthModule{})
	return out
}

func humanizeClass(class string) string {
	var b strings.Builder
	for i, r := range class {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}
