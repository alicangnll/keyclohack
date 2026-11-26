// Package components implements an offline component/SBOM vulnerability scanner
// for local build artifacts.
//
// The scanner reads files from disk only: it never opens a network connection.
// Supported inputs are Maven dependency:tree/list output, Maven pom.xml files,
// Gradle dependency lockfiles, JAR/WAR archives (META-INF/MANIFEST.MF and
// META-INF/maven/**/pom.properties), CycloneDX JSON SBOMs and, optionally, a
// Keycloak Operator manifest whose server image tag identifies the deployed
// Keycloak release.
//
// Discovered Maven coordinates are correlated with the Components and Ranges of
// the embedded cvedb advisories. Every finding records a surface of either
// SurfaceDependency or SurfaceComponent, never a Keycloak-server active finding:
// the scanner sends no requests, so it can only observe what a local artifact
// declares, not what a running server exposes.
package components

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// Surface values attached to every finding. The scanner deliberately defines no
// "server" or "active" surface: findings are local artifact observations.
const (
	// SurfaceDependency marks a finding on a dependency declared by a build
	// file (Maven dependency tree, pom.xml, Gradle lockfile).
	SurfaceDependency = "dependency"
	// SurfaceComponent marks a finding on a shipped component (JAR manifest,
	// CycloneDX SBOM, inferred operator image release).
	SurfaceComponent = "component"
)

// Origin values describe how a component was discovered.
const (
	OriginMavenDependencyTree = "maven-dependency-tree"
	OriginMavenPOM            = "maven-pom"
	OriginGradleLockfile      = "gradle-lockfile"
	OriginJarPomProperties    = "jar-pom-properties"
	OriginJarManifest         = "jar-manifest"
	OriginJarName             = "jar-name"
	OriginCycloneDX           = "cyclonedx"
	OriginCycloneDXRoot       = "cyclonedx-root"
	OriginOperatorManifest    = "keycloak-operator-manifest"
)

// NoteSurface is repeated in every report so consumers cannot mistake component
// evidence for an active Keycloak-server finding.
const NoteSurface = "All findings are offline dependency/component surface observations. No request was sent to a Keycloak server, so they are never active server findings and do not by themselves prove exploitability."

// Component is one library/artifact observed in a local input file.
type Component struct {
	// Group is the Maven groupId when known ("org.keycloak"); it is empty for
	// name-only observations such as a bare JAR manifest.
	Group string `json:"group,omitempty"`
	// Artifact is the Maven artifactId or, for non-Maven inputs, the component
	// name.
	Artifact string `json:"artifact"`
	// Version is the observed version string; it may be empty when the input
	// does not declare one.
	Version string `json:"version,omitempty"`
	// Ecosystem is "maven", "jar", "cyclonedx", "npm", ... depending on input.
	Ecosystem string `json:"ecosystem"`
	// Origin is the parser that produced the observation.
	Origin string `json:"origin"`
	// Sources lists the local files that declared this component.
	Sources []string `json:"sources"`
	// Scope is the dependency scope/configuration when known (compile, runtime,
	// test, ...).
	Scope string `json:"scope,omitempty"`
	// Confidence reflects how reliable the extracted coordinate is.
	Confidence model.Confidence `json:"confidence"`
	// Note optionally explains the extraction heuristic.
	Note string `json:"note,omitempty"`
}

// Coordinate returns "group:artifact" when the group is known, else artifact.
func (c Component) Coordinate() string {
	group := strings.TrimSpace(c.Group)
	artifact := strings.TrimSpace(c.Artifact)
	if group == "" {
		return artifact
	}
	if artifact == "" {
		return group
	}
	return group + ":" + artifact
}

// String renders "coordinate@version" for logs and error messages.
func (c Component) String() string {
	coord := c.Coordinate()
	if strings.TrimSpace(c.Version) == "" {
		return coord
	}
	return coord + "@" + c.Version
}

// key is the deduplication key: coordinate and version, case-insensitive.
func (c Component) key() string {
	return strings.ToLower(c.Coordinate()) + "@" + strings.TrimSpace(c.Version)
}

// Finding is one advisory that applies to one discovered component.
type Finding struct {
	// CVE is the advisory identifier from the embedded database.
	CVE string `json:"cve"`
	// GHSA is the GitHub advisory id when the database knows it.
	GHSA string `json:"ghsa,omitempty"`
	// Severity is the advisory severity.
	Severity model.Severity `json:"severity"`
	// Score is the CVSS base score when available.
	Score float64 `json:"cvss,omitempty"`
	// Summary is the advisory summary.
	Summary string `json:"summary,omitempty"`
	// Component is the observed component the advisory matched.
	Component Component `json:"component"`
	// Surface is SurfaceDependency or SurfaceComponent. It is never a
	// Keycloak-server active surface.
	Surface string `json:"surface"`
	// Confidence is the confidence of the coordinate+range match.
	Confidence model.Confidence `json:"confidence"`
	// MatchReason explains exactly why the advisory was matched.
	MatchReason string `json:"match_reason"`
	// MatchedRange is the advisory range expression the version satisfied.
	MatchedRange string `json:"matched_range,omitempty"`
	// Ranges lists every range expression of the advisory.
	Ranges []string `json:"ranges,omitempty"`
	// UpgradeHint suggests a version boundary outside the advisory range.
	UpgradeHint string `json:"upgrade_hint,omitempty"`
	// References lists advisory URLs.
	References []string `json:"references,omitempty"`
}

// Key is the deduplication key for one advisory/component/version combination.
func (f Finding) Key() string {
	return strings.ToUpper(strings.TrimSpace(f.CVE)) + "|" + strings.ToLower(f.Component.Coordinate()) + "|" + strings.TrimSpace(f.Component.Version)
}

// Input records one local file that the scanner classified.
type Input struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"`
	Status     string `json:"status"` // scanned, skipped, error
	Components int    `json:"components"`
	Detail     string `json:"detail,omitempty"`
}

// Input status values.
const (
	InputScanned = "scanned"
	InputSkipped = "skipped"
	InputError   = "error"
)

// Stats aggregates report counters.
type Stats struct {
	Components   int `json:"components"`
	Findings     int `json:"findings"`
	Critical     int `json:"critical"`
	High         int `json:"high"`
	Medium       int `json:"medium"`
	Low          int `json:"low"`
	Info         int `json:"info"`
	FilesScanned int `json:"files_scanned"`
	FilesSkipped int `json:"files_skipped"`
}

// Report is the complete result of one component scan.
type Report struct {
	Tool            string      `json:"tool"`
	Command         string      `json:"command"`
	GeneratedAt     time.Time   `json:"generated_at"`
	SurfaceNote     string      `json:"surface_note"`
	Inputs          []Input     `json:"inputs"`
	Components      []Component `json:"components"`
	Findings        []Finding   `json:"findings"`
	KeycloakVersion string      `json:"keycloak_operator_version,omitempty"`
	Stats           Stats       `json:"stats"`
	Warnings        []string    `json:"warnings,omitempty"`
}

func (r *Report) warnf(format string, args ...any) {
	if r == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	r.Warnings = append(r.Warnings, msg)
}

// finalize deduplicates and sorts components and findings, then recomputes stats.
func (r *Report) finalize() {
	if r == nil {
		return
	}
	r.Components = mergeComponents(r.Components)
	r.Findings = dedupeFindings(r.Findings)
	sort.SliceStable(r.Findings, func(i, j int) bool {
		if r.Findings[i].Severity != r.Findings[j].Severity {
			return r.Findings[i].Severity > r.Findings[j].Severity
		}
		if r.Findings[i].CVE != r.Findings[j].CVE {
			return r.Findings[i].CVE < r.Findings[j].CVE
		}
		return r.Findings[i].Component.Coordinate() < r.Findings[j].Component.Coordinate()
	})
	stats := Stats{}
	stats.Components = len(r.Components)
	stats.Findings = len(r.Findings)
	for _, finding := range r.Findings {
		switch finding.Severity {
		case model.Critical:
			stats.Critical++
		case model.High:
			stats.High++
		case model.Medium:
			stats.Medium++
		case model.Low:
			stats.Low++
		default:
			stats.Info++
		}
	}
	stats.FilesScanned = r.Stats.FilesScanned
	stats.FilesSkipped = r.Stats.FilesSkipped
	r.Stats = stats
}

// surfaceForOrigin maps an origin to its finding surface. Dependency-declaration
// parsers produce SurfaceDependency; shipped-artifact parsers produce
// SurfaceComponent. Neither is ever a Keycloak-server active finding.
func surfaceForOrigin(origin string) string {
	switch origin {
	case OriginMavenDependencyTree, OriginMavenPOM, OriginGradleLockfile:
		return SurfaceDependency
	default:
		return SurfaceComponent
	}
}

// confidenceRank orders discovery/match confidence for de-duplication.
func confidenceRank(c model.Confidence) int {
	switch c {
	case model.Certain:
		return 3
	case model.Firm:
		return 2
	case model.Tentative:
		return 1
	default:
		return 0
	}
}

func strongerConfidence(a, b model.Confidence) model.Confidence {
	if confidenceRank(a) >= confidenceRank(b) {
		return a
	}
	return b
}

func mergeComponents(in []Component) []Component {
	out := make([]Component, 0, len(in))
	index := make(map[string]int, len(in))
	for _, component := range in {
		component.Group = strings.TrimSpace(component.Group)
		component.Artifact = strings.TrimSpace(component.Artifact)
		component.Version = strings.TrimSpace(component.Version)
		if component.Artifact == "" && component.Group == "" {
			continue
		}
		if component.Confidence == "" {
			component.Confidence = model.Firm
		}
		key := component.key()
		if pos, ok := index[key]; ok {
			existing := &out[pos]
			existing.Sources = appendUniqueStrings(existing.Sources, component.Sources...)
			if confidenceRank(component.Confidence) > confidenceRank(existing.Confidence) {
				existing.Confidence = component.Confidence
				existing.Origin = component.Origin
				existing.Note = component.Note
				existing.Scope = component.Scope
				existing.Ecosystem = component.Ecosystem
			}
			continue
		}
		index[key] = len(out)
		out = append(out, component)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ci, cj := strings.ToLower(out[i].Coordinate()), strings.ToLower(out[j].Coordinate())
		if ci != cj {
			return ci < cj
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func dedupeFindings(in []Finding) []Finding {
	out := make([]Finding, 0, len(in))
	index := make(map[string]int, len(in))
	for _, finding := range in {
		key := finding.Key()
		if pos, ok := index[key]; ok {
			if confidenceRank(finding.Confidence) > confidenceRank(out[pos].Confidence) {
				out[pos] = finding
			}
			continue
		}
		index[key] = len(out)
		out = append(out, finding)
	}
	return out
}

func appendUniqueStrings(dst []string, values ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, value := range dst {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		dst = append(dst, value)
	}
	return dst
}

func normalizeComponentName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, "_", "-")
	value = strings.ReplaceAll(value, " ", "-")
	return value
}
