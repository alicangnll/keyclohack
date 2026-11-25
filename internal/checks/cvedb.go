package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/cvedb"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

type cveDatabase struct{ module.Base }

// Info implements module.Module.
func (m *cveDatabase) Info() module.Info {
	return module.Info{
		ID:          "core-cve-database",
		Name:        "Keycloak CVE correlation (version-based)",
		Description: "Correlates the detected Keycloak version with an embedded database of Keycloak security advisories and reports applicable CVEs. This is a version-based correlation, not an exploit: no vulnerable request is sent.",
		Severity:    model.High,
		Category:    "cve",
		Tags:        []string{"keycloak", "cve", "version", "cve-database"},
		References:  []string{"https://github.com/keycloak/keycloak/security/advisories"},
		Source:      "native",
	}
}

// Run implements module.Module.
func (m *cveDatabase) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	v := tc.Version()
	if v == nil {
		// Without an exact version (admin token, credentials or brute success)
		// correlation would be guesswork; skip instead of guessing.
		return nil, nil
	}
	if tc.Options != nil && tc.Options.CVEDB.Disabled {
		return nil, nil
	}
	minSeverity := model.Info
	maxFindings := 0
	if tc.Options != nil {
		if tc.Options.CVEDB.MinSeverity != "" {
			if parsed, perr := model.ParseSeverity(tc.Options.CVEDB.MinSeverity); perr == nil {
				minSeverity = parsed
			}
		}
		maxFindings = tc.Options.CVEDB.MaxFindings
	}
	advisories, err := cvedb.Load()
	if err != nil {
		return nil, fmt.Errorf("load CVE database: %w", err)
	}
	findings := make([]*model.Finding, 0, 16)
	for _, advisory := range advisories {
		if !advisory.Affected(v) {
			continue
		}
		severity := advisorySeverity(advisory)
		if severity < minSeverity {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.ID = "core-cve-" + strings.TrimPrefix(strings.ToLower(advisory.CVE), "cve-")
		f.Name = advisory.CVE + ": " + strings.TrimSpace(advisory.Summary)
		f.Severity = severity
		f.CVEs = []string{advisory.CVE}
		f.CVSS = advisory.Score
		f.Description = strings.TrimSpace(advisory.Description)
		if f.Description == "" {
			f.Description = "The detected Keycloak version is inside the affected range of " + advisory.CVE + "."
		}
		f.Remediation = "Upgrade Keycloak to a release that contains the fix for " + advisory.CVE + ". Review the linked advisory for the fixed versions of each maintained release line and for workarounds; upgrading is preferred over configuration workarounds."
		f.References = []string{advisory.URL}
		f.Endpoint = tc.Target.ServerInfoURL()
		f.Confidence = model.Firm
		f.Tags = []string{"keycloak", "cve", "version-match"}
		ranges := advisory.ParsedRanges()
		if len(ranges) == 0 {
			ranges = advisory.Ranges
		}
		f.Evidence = fmt.Sprintf("detected Keycloak %s matches advisory range(s): %s | version-based correlation only, no exploit was attempted",
			v.String(), strings.Join(ranges, " OR "))
		f.Extracted = map[string]string{
			"source": "cvedb",
			"cve":    advisory.CVE,
		}
		if advisory.GHSA != "" {
			f.Extracted["ghsa"] = advisory.GHSA
		}
		findings = append(findings, f)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity > findings[j].Severity
		}
		return findings[i].CVSS > findings[j].CVSS
	})
	if maxFindings > 0 && len(findings) > maxFindings {
		findings = findings[:maxFindings]
	}
	return findings, nil
}

func advisorySeverity(a *cvedb.Advisory) model.Severity {
	if a == nil {
		return model.Medium
	}
	if a.Score > 0 {
		return model.SeverityFromCVSS(a.Score)
	}
	if a.Severity != "" {
		if sev, err := model.ParseSeverity(a.Severity); err == nil {
			return sev
		}
	}
	return model.Medium
}
