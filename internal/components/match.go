package components

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/cvedb"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// candidate is one advisory/component pair that matches a discovered
// component's coordinate (exact) or artifact name (fuzzy).
type candidate struct {
	advisory  *cvedb.Advisory
	component string
	exact     bool
}

// advisoryIndex indexes advisory Components by Maven coordinate and by artifact
// name so component matching is a map lookup instead of a full scan.
type advisoryIndex struct {
	byCoordinate map[string][]candidate
	byArtifact   map[string][]candidate
}

// newAdvisoryIndex builds the component index from the advisory database.
// Advisories without any Components entry cannot be correlated with a local
// component and are therefore not indexed.
func newAdvisoryIndex(advisories []*cvedb.Advisory) *advisoryIndex {
	index := &advisoryIndex{
		byCoordinate: make(map[string][]candidate),
		byArtifact:   make(map[string][]candidate),
	}
	seen := make(map[string]map[string]bool)
	for _, advisory := range advisories {
		if advisory == nil {
			continue
		}
		cveKey := strings.ToUpper(strings.TrimSpace(advisory.CVE))
		if cveKey == "" {
			continue
		}
		for _, rawComponent := range advisory.Components {
			component := strings.TrimSpace(rawComponent)
			if component == "" {
				continue
			}
			lowered := strings.ToLower(component)
			if strings.Contains(lowered, ":") {
				parts := strings.SplitN(lowered, ":", 2)
				group := strings.TrimSpace(parts[0])
				artifact := normalizeComponentName(parts[1])
				if group == "" || artifact == "" {
					continue
				}
				coordinateKey := group + ":" + artifact
				appendCandidate(index.byCoordinate, coordinateKey, cveKey, seen, candidate{advisory: advisory, component: component, exact: true})
				appendCandidate(index.byArtifact, artifact, cveKey, seen, candidate{advisory: advisory, component: component, exact: false})
				continue
			}
			artifact := normalizeComponentName(lowered)
			if artifact == "" {
				continue
			}
			appendCandidate(index.byArtifact, artifact, cveKey, seen, candidate{advisory: advisory, component: component, exact: false})
		}
	}
	return index
}

func appendCandidate(index map[string][]candidate, key string, cveKey string, seen map[string]map[string]bool, value candidate) {
	if key == "" {
		return
	}
	if seen[key] == nil {
		seen[key] = make(map[string]bool)
	}
	if seen[key][cveKey] {
		return
	}
	seen[key][cveKey] = true
	index[key] = append(index[key], value)
}

// candidates returns every advisory that mentions the component, with exact
// coordinate matches first.
func (i *advisoryIndex) candidates(component Component) []candidate {
	if i == nil {
		return nil
	}
	artifact := normalizeComponentName(component.Artifact)
	if artifact == "" {
		return nil
	}
	var out []candidate
	seen := make(map[string]bool)
	add := func(list []candidate) {
		for _, candidate := range list {
			key := strings.ToUpper(candidate.advisory.CVE)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, candidate)
		}
	}
	group := strings.ToLower(strings.TrimSpace(component.Group))
	if group != "" {
		add(i.byCoordinate[group+":"+artifact])
	}
	add(i.byArtifact[artifact])
	return out
}

// ecosystemAllowsMavenMatch reports whether a discovered component can be
// correlated with the Maven-coordinate advisories. Non-Maven SBOM ecosystems
// are not matched by artifact name to avoid cross-ecosystem false positives.
func ecosystemAllowsMavenMatch(ecosystem string) bool {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "", "maven", "jar", "keycloak", "cyclonedx":
		return true
	}
	return false
}

// matchComponents correlates discovered components with advisory Components and
// Ranges. Every returned finding carries a dependency/component surface,
// confidence and an explicit matching reason.
func (s *Scanner) matchComponents(components []Component) ([]Finding, []string) {
	findings := make([]Finding, 0)
	var warnings []string
	for _, component := range components {
		if strings.TrimSpace(component.Version) == "" {
			continue
		}
		if !ecosystemAllowsMavenMatch(component.Ecosystem) {
			continue
		}
		parsedVersion, err := version.Parse(component.Version)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: unparsable version %q; not matched", component.Coordinate(), component.Version))
			continue
		}
		for _, candidate := range s.index.candidates(component) {
			if candidate.advisory == nil {
				continue
			}
			for _, expression := range candidate.advisory.Ranges {
				parsedRange := s.parsedRange(expression)
				if parsedRange == nil || !parsedRange.Contains(parsedVersion) {
					continue
				}
				findings = append(findings, buildFinding(component, candidate, expression))
				break
			}
		}
	}
	return findings, warnings
}

// parsedRange parses and caches one advisory range expression.
func (s *Scanner) parsedRange(expression string) *cvedb.Range {
	expression = strings.TrimSpace(expression)
	if expression == "" {
		return nil
	}
	if cached, ok := s.rangeCache[expression]; ok {
		return cached
	}
	parsed, err := cvedb.ParseRange(expression)
	if err != nil {
		s.rangeCache[expression] = nil
		return nil
	}
	s.rangeCache[expression] = parsed
	return parsed
}

// buildFinding assembles one finding from a matched component and advisory.
func buildFinding(component Component, matched candidate, matchedRange string) Finding {
	confidence := component.Confidence
	if confidence == "" {
		confidence = model.Firm
	}
	if !matched.exact {
		confidence = model.Tentative
	}
	reason := ""
	if matched.exact {
		reason = fmt.Sprintf("exact Maven coordinate %s matches advisory component %q; version %s satisfies range %q",
			component.Coordinate(), matched.component, component.Version, matchedRange)
	} else {
		reason = fmt.Sprintf("artifact name %q matches advisory component %q by name only (no exact group match); version %s satisfies range %q",
			component.Artifact, matched.component, component.Version, matchedRange)
	}
	references := make([]string, 0, 1)
	if url := strings.TrimSpace(matched.advisory.URL); url != "" {
		references = append(references, url)
	}
	return Finding{
		CVE:          strings.ToUpper(strings.TrimSpace(matched.advisory.CVE)),
		GHSA:         strings.TrimSpace(matched.advisory.GHSA),
		Severity:     severityFromAdvisory(matched.advisory),
		Score:        matched.advisory.Score,
		Summary:      matched.advisory.Summary,
		Component:    component,
		Surface:      surfaceForOrigin(component.Origin),
		Confidence:   confidence,
		MatchReason:  reason,
		MatchedRange: strings.TrimSpace(matchedRange),
		Ranges:       append([]string(nil), matched.advisory.Ranges...),
		UpgradeHint:  upgradeHint(matched.advisory),
		References:   references,
	}
}

// severityFromAdvisory maps an advisory severity string (falling back to the
// CVSS score) to the scanner severity scale.
func severityFromAdvisory(advisory *cvedb.Advisory) model.Severity {
	if advisory == nil {
		return model.Info
	}
	if severity, err := model.ParseSeverity(advisory.Severity); err == nil {
		return severity
	}
	if advisory.Score > 0 {
		return model.SeverityFromCVSS(advisory.Score)
	}
	return model.Info
}

var rangeUpperBoundRe = regexp.MustCompile(`(<=|<)\s*v?(\d+(?:\.\d+){0,3}(?:[-._a-zA-Z0-9+]*)?)`)

// upgradeHint derives a simple "upgrade to at least X" hint from the upper
// bounds of an advisory's ranges. It never claims a patched version that the
// advisory does not imply.
func upgradeHint(advisory *cvedb.Advisory) string {
	if advisory == nil {
		return ""
	}
	if len(advisory.Patched) > 0 {
		return "upgrade to a patched release: " + strings.Join(advisory.Patched, ", ")
	}
	var hints []string
	seen := make(map[string]bool)
	for _, expression := range advisory.Ranges {
		for _, match := range rangeUpperBoundRe.FindAllStringSubmatch(expression, -1) {
			operator := match[1]
			bound := strings.TrimSpace(match[2])
			if bound == "" {
				continue
			}
			hint := ">= " + bound
			if operator == "<=" {
				hint = "> " + bound
			}
			if seen[hint] {
				continue
			}
			seen[hint] = true
			hints = append(hints, hint)
		}
	}
	if len(hints) == 0 {
		return ""
	}
	return "upgrade to a release matching " + strings.Join(hints, " or ")
}
