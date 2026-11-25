package engine

import (
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

var cvePattern = regexp.MustCompile("CVE-[0-9]{4}-[0-9]{4,}")

// applyFindingDefaults makes the two result fields that must never be empty
// (CVE when the finding is CVE-scoped, and Impact) deterministic before
// validation/rendering. It also drops malformed duplicate CVE identifiers.
func applyFindingDefaults(f *model.Finding) {
	if f == nil {
		return
	}
	if strings.TrimSpace(f.Impact) == "" {
		f.Impact = defaultImpact(f)
	}
	if len(f.CVEs) == 0 {
		// Dedicated CVE modules sometimes put the identifier in the finding ID
		// while leaving the CVEs slice empty; recover it rather than dropping a
		// valid finding.
		if cve := cvePattern.FindString(strings.ToUpper(f.ID + " " + f.Name)); cve != "" {
			f.CVEs = []string{cve}
		}
	}
	f.CVEs = cleanCVEs(f.CVEs)
	if f.Category == "cve" && len(f.CVEs) == 0 {
		// Validation will drop this; leave it explicit in the error path.
	}
}

func cleanCVEs(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		cve := cvePattern.FindString(strings.ToUpper(strings.TrimSpace(value)))
		if cve == "" {
			continue
		}
		if _, ok := seen[cve]; ok {
			continue
		}
		seen[cve] = struct{}{}
		out = append(out, cve)
	}
	return out
}

func defaultImpact(f *model.Finding) string {
	switch strings.ToLower(strings.TrimSpace(f.Category)) {
	case "takeover":
		return "An attacker may take over affected user accounts or sessions and access the victim's resources."
	case "auth-bypass":
		return "An attacker may bypass authentication or authorization controls and reach protected resources."
	case "xss":
		return "An attacker may execute script in a victim's authenticated browser session, enabling data theft or account actions."
	case "ssrf":
		return "The server may issue attacker-controlled requests to internal services and expose data or reach restricted networks."
	case "open-redirect":
		return "A victim can be redirected to an attacker-controlled destination through a trusted Keycloak URL."
	case "rce":
		return "An attacker may execute arbitrary code or commands in the Keycloak runtime and compromise the identity provider."
	case "path-traversal":
		return "An attacker may read or write files outside the intended path and expose or corrupt server data."
	case "saml":
		return "An attacker may forge or replay SAML assertions and gain unauthorized access to protected resources."
	case "jwt":
		return "An attacker may forge, downgrade or replay tokens and impersonate users or clients."
	case "dos":
		return "An attacker may exhaust server resources or crash the affected component, causing an availability loss."
	case "info-disclosure":
		return "Sensitive configuration, token or user information may be exposed to an unauthorized party."
	case "dependency":
		return "A vulnerable bundled component may be exploited through Keycloak, depending on the affected runtime path."
	case "recon":
		return "The exposed surface helps an attacker map the deployment; by itself it does not grant access."
	case "misconfig":
		return "The configuration weakens the authentication or transport security posture and may enable follow-on attacks."
	case "cve":
		return "The vulnerability may allow an attacker to compromise the affected Keycloak deployment."
	default:
		return "The finding may weaken the security posture of the Keycloak deployment and enable follow-on attacks."
	}
}
