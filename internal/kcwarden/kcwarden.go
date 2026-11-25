// Package kcwarden reimplements the configuration auditors and monitors of
// iteratec/kcwarden (Apache-2.0) in Go, operating on a Keycloak realm export
// (partial-export JSON) so they can run offline or against a live realm with an
// admin token.
package kcwarden

import (
	"sort"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// Export is a parsed Keycloak realm export (partial-export JSON).
type Export struct {
	Realm                   map[string]any
	Clients                 []map[string]any
	ClientScopes            []map[string]any
	IdentityProviders       []map[string]any
	IdentityProviderMappers []map[string]any
	Groups                  []map[string]any
	RealmRoles              []map[string]any
	ClientRoles             map[string][]map[string]any
	Users                   []map[string]any
	// Raw retains the complete JSON document for extensions.
	Raw map[string]any
}

// Finding is one kcwarden audit result.
type Finding struct {
	Auditor    string
	Severity   model.Severity
	EntityType string
	EntityName string
	Realm      string
	Short      string
	Long       string
	Reference  string
	Details    map[string]any
}

// Config is the kcwarden-compatible configuration: per-auditor allowlists,
// ignore-disabled-clients and custom monitors.
type Config struct {
	IgnoreDisabledClients bool
	Allowed               map[string][]string
	Monitors              []MonitorSpec
}

// MonitorSpec is one configured monitor instance.
type MonitorSpec struct {
	Name   string
	Config []map[string]any
}

// DefaultConfig returns an empty, permissive configuration.
func DefaultConfig() *Config {
	return &Config{Allowed: map[string][]string{}}
}

// Run executes all auditors and configured monitors on the export.
func Run(export *Export, cfg *Config) []Finding {
	if export == nil {
		return nil
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}
	var out []Finding
	out = append(out, clientAuditFindings(export, cfg)...)
	out = append(out, realmAuditFindings(export, cfg)...)
	out = append(out, idpAuditFindings(export, cfg)...)
	out = append(out, scopeAuditFindings(export, cfg)...)
	out = append(out, monitorAuditFindings(export, cfg)...)
	realm := RealmName(export)
	for i := range out {
		if out[i].Realm == "" {
			out[i].Realm = realm
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].Auditor != out[j].Auditor {
			return out[i].Auditor < out[j].Auditor
		}
		return out[i].EntityName < out[j].EntityName
	})
	return out
}

// FindingCount returns how many findings would remain after a minimum severity
// filter (Info means all).
func FindingCount(findings []Finding, min model.Severity) int {
	n := 0
	for _, f := range findings {
		if f.Severity >= min {
			n++
		}
	}
	return n
}

func newFinding(auditor string, severity model.Severity, entityType, entityName, short, long, reference string, details map[string]any) Finding {
	return Finding{
		Auditor:    auditor,
		Severity:   severity,
		EntityType: entityType,
		EntityName: entityName,
		Short:      short,
		Long:       long,
		Reference:  reference,
		Details:    details,
	}
}
