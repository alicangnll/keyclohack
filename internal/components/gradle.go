package components

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// parseGradleLockfile parses a Gradle dependency lockfile. Lockfiles contain
// "group:artifact:version=configuration,..." lines; comments and "empty=..."
// lines are skipped.
func parseGradleLockfile(r io.Reader, source string, includeTests bool) ([]Component, []string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	var components []Component
	var warnings []string
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "empty=") {
			continue
		}
		gav := line
		configurations := ""
		if idx := strings.Index(line, "="); idx >= 0 {
			gav = strings.TrimSpace(line[:idx])
			configurations = strings.TrimSpace(line[idx+1:])
		}
		fields := strings.Split(gav, ":")
		if len(fields) < 3 {
			warnings = append(warnings, fmt.Sprintf("%s:%d: unrecognised Gradle lock entry %q; skipped", source, lineNumber, line))
			continue
		}
		group := strings.TrimSpace(fields[0])
		artifact := strings.TrimSpace(fields[1])
		version := strings.TrimSpace(fields[2])
		if len(fields) > 3 {
			// Gradle can lock classifier-bearing coordinates as g:a:version:classifier.
			// The first three fields still identify the module version.
			warnings = append(warnings, fmt.Sprintf("%s:%d: lock entry %q has extra coordinate fields; using %s:%s:%s", source, lineNumber, line, group, artifact, version))
		}
		if !validMavenToken(group) || !validMavenToken(artifact) || !validMavenVersion(version) {
			warnings = append(warnings, fmt.Sprintf("%s:%d: invalid Gradle lock coordinate %q; skipped", source, lineNumber, line))
			continue
		}
		if !includeTests && testOnlyConfigurations(configurations) {
			continue
		}
		components = append(components, Component{
			Group:      group,
			Artifact:   artifact,
			Version:    version,
			Ecosystem:  "maven",
			Origin:     OriginGradleLockfile,
			Sources:    []string{source},
			Scope:      configurations,
			Confidence: model.Certain,
			Note:       "locked dependency in Gradle lockfile",
		})
	}
	if err := scanner.Err(); err != nil {
		return components, warnings, err
	}
	return components, warnings, nil
}

// testOnlyConfigurations reports whether every configuration of a lock entry is
// test-only (testCompileClasspath, testRuntimeClasspath, ...). Entries without
// configurations are not considered test-only.
func testOnlyConfigurations(configurations string) bool {
	if strings.TrimSpace(configurations) == "" {
		return false
	}
	found := false
	for _, part := range strings.Split(configurations, ",") {
		configuration := strings.ToLower(strings.TrimSpace(part))
		if configuration == "" {
			continue
		}
		found = true
		if !strings.Contains(configuration, "test") {
			return false
		}
	}
	return found
}
