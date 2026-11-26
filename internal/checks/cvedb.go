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
		f.Tags = []string{"keycloak", "cve", "version-match", "access:" + cveAccess(advisory), "exploit:" + cveExploit(advisory)}
		f.Impact = cveImpact(advisory)
		ranges := advisory.ParsedRanges()
		if len(ranges) == 0 {
			ranges = advisory.Ranges
		}
		access := cveAccess(advisory)
		exploit := cveExploit(advisory)
		active := cveActiveCheck(advisory)
		f.Evidence = fmt.Sprintf("detected Keycloak %s matches advisory range(s): %s | required_access=%s | exploitability=%s (%s) | active_check=%s | public_poc=%t | version-based correlation only, no exploit was attempted",
			v.String(), strings.Join(ranges, " OR "), access, exploit, cveExploitLabel(exploit), active, advisory.PublicPOC)
		f.Extracted = map[string]string{
			"source":          "cvedb",
			"cve":             advisory.CVE,
			"required_access": access,
			"exploitability":  exploit,
			"active_check":    active,
			"public_poc":      fmt.Sprintf("%t", advisory.PublicPOC),
			"poc":             advisory.POC,
		}
		if advisory.AuthNote != "" {
			f.Extracted["auth_note"] = advisory.AuthNote
		}
		if advisory.SSVCExploitation != "" {
			f.Extracted["ssvc_exploitation"] = advisory.SSVCExploitation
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

func cveAccess(a *cvedb.Advisory) string {
	if a == nil || strings.TrimSpace(a.Auth) == "" {
		return "unknown"
	}
	return strings.ToLower(strings.TrimSpace(a.Auth))
}

func cveExploit(a *cvedb.Advisory) string {
	if a == nil || strings.TrimSpace(a.Exploitability) == "" {
		return "version"
	}
	return strings.ToLower(strings.TrimSpace(a.Exploitability))
}

func cveActiveCheck(a *cvedb.Advisory) string {
	if a == nil {
		return "none (version-only)"
	}
	if strings.TrimSpace(a.ActiveCheck) != "" {
		return a.ActiveCheck
	}
	if len(a.ActiveModules) > 0 {
		return strings.Join(a.ActiveModules, ", ")
	}
	return "none (version-only)"
}

func cveExploitLabel(level string) string {
	switch level {
	case "ready":
		return "active check plus public/lab evidence; safe non-destructive verification"
	case "check":
		return "active safe check available; no exploit payload sent"
	case "poc":
		return "public PoC/SSVC evidence only; no integrated active check"
	case "version":
		return "version-only correlation; no exploit attempted"
	default:
		return "no exploit path integrated"
	}
}

func cveImpact(a *cvedb.Advisory) string {
	text := strings.ToLower("")
	if a != nil {
		text = strings.ToLower(a.Description)
	}
	switch {
	case strings.Contains(text, "horizontal privilege escalation"):
		return "An authenticated low-privileged user can modify authorization policies for resources owned by another user, escalating access horizontally."
	case strings.Contains(text, "privilege escalation"):
		return "An attacker may escalate privileges and perform actions beyond their intended role."
	case strings.Contains(text, "account takeover"):
		return "An attacker may take over affected accounts and access the victim's resources."
	case strings.Contains(text, "authentication bypass"):
		return "An attacker may bypass authentication and reach protected resources without valid credentials."
	case strings.Contains(text, "authorization bypass") || strings.Contains(text, "broken access control"):
		return "An attacker may bypass authorization checks and access or modify resources they should not reach."
	case strings.Contains(text, "information disclosure") || strings.Contains(text, "information exposure"):
		return "Sensitive information may be exposed to an unauthorized party."
	case strings.Contains(text, "denial of service") || strings.Contains(text, "resource exhaustion"):
		return "An attacker may cause a denial of service or exhaust server resources."
	case strings.Contains(text, "cross-site scripting"):
		return "An attacker may execute script in a victim's authenticated browser session."
	default:
		return "The vulnerability may allow an attacker to compromise the affected Keycloak deployment."
	}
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
