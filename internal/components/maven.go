package components

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

var (
	mavenTokenRe   = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)
	mavenVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+\-]*$`)
)

// knownMavenScopes lists dependency scopes that appear in dependency:tree /
// dependency:list output.
var knownMavenScopes = map[string]bool{
	"compile":  true,
	"runtime":  true,
	"provided": true,
	"test":     true,
	"system":   true,
	"import":   true,
}

// knownMavenPackagings lists packaging types that can appear between the
// artifactId and the version in dependency:tree output.
var knownMavenPackagings = map[string]bool{
	"jar":          true,
	"pom":          true,
	"war":          true,
	"ear":          true,
	"aar":          true,
	"zip":          true,
	"bundle":       true,
	"maven-plugin": true,
	"ejb":          true,
	"rar":          true,
	"test-jar":     true,
	"java-source":  true,
	"javadoc":      true,
}

// parseMavenDependencyTree parses "mvn dependency:tree" / "dependency:list"
// console output. Malformed or non-coordinate lines are ignored; only lines that
// look like a coordinate but cannot be parsed produce a warning.
func parseMavenDependencyTree(r io.Reader, source string, includeTests bool) ([]Component, []string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var components []Component
	var warnings []string
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		cleaned := cleanMavenTreeLine(scanner.Text())
		if cleaned == "" {
			continue
		}
		component, ok, warning := parseMavenTreeCoordinate(cleaned, source)
		if !ok {
			if warning != "" {
				warnings = append(warnings, fmt.Sprintf("%s:%d: %s", source, lineNumber, warning))
			}
			continue
		}
		if component.Scope == "test" && !includeTests {
			continue
		}
		components = append(components, component)
	}
	if err := scanner.Err(); err != nil {
		return components, warnings, err
	}
	return components, warnings, nil
}

// cleanMavenTreeLine strips Maven logging prefixes and tree glyphs so that the
// remaining text is "group:artifact:type:version:scope".
func cleanMavenTreeLine(raw string) string {
	line := strings.TrimSpace(raw)
	if line == "" {
		return ""
	}
	for {
		changed := false
		if strings.HasPrefix(line, "[") {
			if end := strings.Index(line, "]"); end > 0 {
				line = strings.TrimSpace(line[end+1:])
				changed = true
			}
		} else {
			lowered := strings.ToLower(line)
			for _, prefix := range []string{"info ", "debug ", "warning ", "error "} {
				if strings.HasPrefix(lowered, prefix) {
					line = strings.TrimSpace(line[len(prefix):])
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	// Drop tree drawing characters and indentation.
	line = strings.TrimLeft(line, `|+-\\ `)
	return strings.TrimSpace(line)
}

// parseMavenTreeCoordinate parses one cleaned dependency line. Recognised
// shapes: "g:a:type:version:scope", "g:a:type:classifier:version:scope",
// "g:a:type:version", "g:a:version".
func parseMavenTreeCoordinate(line string, source string) (Component, bool, string) {
	// Trailing annotations such as " -- module org.keycloak.core" are not part
	// of the coordinate.
	for _, cut := range []string{" -- module ", " -- automatic"} {
		if idx := strings.Index(line, cut); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
	}
	if idx := strings.Index(line, " (optional)"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	if line == "" {
		return Component{}, false, ""
	}

	fields := strings.Split(line, ":")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	if len(fields) < 3 {
		return Component{}, false, ""
	}

	group, artifact := fields[0], fields[1]
	if !validMavenToken(group) || !validMavenToken(artifact) {
		return Component{}, false, ""
	}

	version := ""
	scope := ""
	packagingIndex := -1
	for i, field := range fields {
		if knownMavenPackagings[strings.ToLower(field)] {
			packagingIndex = i
			break
		}
	}
	switch {
	case packagingIndex >= 2:
		rest := fields[packagingIndex+1:]
		switch len(rest) {
		case 1:
			version = rest[0]
		case 2:
			if knownMavenScopes[strings.ToLower(rest[1])] || rest[1] == "" {
				version, scope = rest[0], strings.ToLower(rest[1])
			} else {
				version = rest[1]
			}
		default:
			last := strings.ToLower(rest[len(rest)-1])
			if knownMavenScopes[last] {
				scope = last
				version = rest[len(rest)-2]
			} else {
				version = rest[len(rest)-2]
			}
		}
	case len(fields) == 3:
		version = fields[2]
	default:
		return Component{}, false, "unrecognised dependency coordinate"
	}

	version = strings.TrimSpace(version)
	if version == "" {
		return Component{}, false, "empty version"
	}
	if strings.ContainsAny(version, " \t") {
		return Component{}, false, ""
	}
	if !validMavenVersion(version) {
		return Component{}, false, fmt.Sprintf("invalid version %q", version)
	}
	if knownMavenScopes[strings.ToLower(version)] {
		return Component{}, false, fmt.Sprintf("version %q is a dependency scope", version)
	}
	return Component{
		Group:      group,
		Artifact:   artifact,
		Version:    version,
		Ecosystem:  "maven",
		Origin:     OriginMavenDependencyTree,
		Sources:    []string{source},
		Scope:      scope,
		Confidence: model.Certain,
	}, true, ""
}

func validMavenToken(value string) bool {
	return value != "" && mavenTokenRe.MatchString(value)
}

// validMavenVersion reports whether value is a concrete Maven version; values
// with unresolved property placeholders are rejected.
func validMavenVersion(value string) bool {
	if value == "" || !mavenVersionRe.MatchString(value) {
		return false
	}
	return !strings.Contains(value, propertyOpen)
}

// pomProperty is one entry of a <properties> block.
type pomProperty struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

// pomProperties is the XML shape of a <properties> block.
type pomProperties struct {
	Values []pomProperty `xml:",any"`
}

// pomParent is the <parent> block of a POM.
type pomParent struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

// pomDependency is one <dependency> entry.
type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
	Classifier string `xml:"classifier"`
}

// pomProject is the subset of a Maven POM the scanner needs.
type pomProject struct {
	XMLName              xml.Name        `xml:"project"`
	GroupID              string          `xml:"groupId"`
	ArtifactID           string          `xml:"artifactId"`
	Version              string          `xml:"version"`
	Parent               pomParent       `xml:"parent"`
	Properties           pomProperties   `xml:"properties"`
	Dependencies         []pomDependency `xml:"dependencies>dependency"`
	DependencyManagement []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
}

// propertyOpen is the opening token of a Maven property placeholder. It is
// composed at compile time to keep this source free of literal markers.
const propertyOpen = "${"

// parseMavenPOM extracts direct dependencies from a pom.xml, resolving
// property placeholders from the POM properties, parent coordinates and
// project.* pseudo-properties. Unresolvable dependencies are skipped with a
// warning instead of producing bogus coordinates.
func parseMavenPOM(data []byte, source string, includeTests bool) ([]Component, []string, error) {
	var project pomProject
	if err := xml.Unmarshal(data, &project); err != nil {
		return nil, nil, fmt.Errorf("parse pom.xml: %w", err)
	}
	if project.XMLName.Local != "project" {
		return nil, nil, fmt.Errorf("parse pom.xml: root element is %q, want project", project.XMLName.Local)
	}

	props := make(map[string]string)
	for _, entry := range project.Properties.Values {
		name := strings.TrimSpace(entry.XMLName.Local)
		if name == "" {
			continue
		}
		props[name] = strings.TrimSpace(entry.Value)
	}
	group := firstNonEmptyString(strings.TrimSpace(project.GroupID), strings.TrimSpace(project.Parent.GroupID))
	version := firstNonEmptyString(strings.TrimSpace(project.Version), strings.TrimSpace(project.Parent.Version))
	artifact := strings.TrimSpace(project.ArtifactID)
	props["project.groupId"] = group
	props["project.version"] = version
	props["project.artifactId"] = artifact
	props["project.parent.groupId"] = strings.TrimSpace(project.Parent.GroupID)
	props["project.parent.version"] = strings.TrimSpace(project.Parent.Version)
	props["pom.groupId"] = group
	props["pom.version"] = version
	props["pom.artifactId"] = artifact
	props["groupId"] = group
	props["version"] = version

	managed := make(map[string]string)
	for _, dependency := range project.DependencyManagement {
		managedGroup := resolveMavenValue(dependency.GroupID, props)
		managedArtifact := resolveMavenValue(dependency.ArtifactID, props)
		managedVersion := resolveMavenValue(dependency.Version, props)
		if managedGroup == "" || managedArtifact == "" || managedVersion == "" {
			continue
		}
		managed[strings.ToLower(managedGroup+":"+managedArtifact)] = managedVersion
	}

	var components []Component
	var warnings []string
	for _, dependency := range project.Dependencies {
		depGroup := resolveMavenValue(dependency.GroupID, props)
		depArtifact := resolveMavenValue(dependency.ArtifactID, props)
		depVersion := resolveMavenValue(dependency.Version, props)
		depScope := strings.ToLower(resolveMavenValue(dependency.Scope, props))
		if depVersion == "" {
			if managedVersion, ok := managed[strings.ToLower(depGroup+":"+depArtifact)]; ok {
				depVersion = managedVersion
			}
		}
		if depGroup == "" || depArtifact == "" {
			warnings = append(warnings, fmt.Sprintf("%s: dependency entry without a resolvable groupId/artifactId; skipped", source))
			continue
		}
		if depVersion == "" {
			warnings = append(warnings, fmt.Sprintf("%s: dependency %s:%s has no resolvable version; skipped", source, depGroup, depArtifact))
			continue
		}
		if !validMavenToken(depGroup) || !validMavenToken(depArtifact) || !validMavenVersion(depVersion) {
			warnings = append(warnings, fmt.Sprintf("%s: dependency %s:%s:%s is not a valid Maven coordinate; skipped", source, depGroup, depArtifact, depVersion))
			continue
		}
		if depScope == "test" && !includeTests {
			continue
		}
		components = append(components, Component{
			Group:      depGroup,
			Artifact:   depArtifact,
			Version:    depVersion,
			Ecosystem:  "maven",
			Origin:     OriginMavenPOM,
			Sources:    []string{source},
			Scope:      depScope,
			Confidence: model.Firm,
			Note:       "declared dependency in pom.xml",
		})
	}
	return components, warnings, nil
}

// resolveMavenValue expands property placeholders in value up to a bounded
// depth. It returns "" when a placeholder cannot be resolved, so callers skip
// the dependency rather than emitting the raw placeholder as a version.
func resolveMavenValue(value string, props map[string]string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	for depth := 0; depth < 12; depth++ {
		start := strings.Index(value, propertyOpen)
		if start < 0 {
			return value
		}
		rest := value[start+len(propertyOpen):]
		end := strings.Index(rest, "}")
		if end < 0 {
			return ""
		}
		name := strings.TrimSpace(rest[:end])
		resolved, ok := props[name]
		if !ok || strings.TrimSpace(resolved) == "" {
			return ""
		}
		value = value[:start] + strings.TrimSpace(resolved) + rest[end+1:]
	}
	return ""
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
