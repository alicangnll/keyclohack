package components

import (
	"archive/zip"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

const maxJarEntryBytes = 8 << 20

var (
	jarNameRe = regexp.MustCompile(`^(?i)(.+?)-(\d[A-Za-z0-9_.+\-]*)\.(?:jar|war|ear)$`)
)

// parseJar extracts Maven coordinates from a JAR/WAR/EAR archive. Precedence:
// META-INF/maven/**/pom.properties (authoritative), then META-INF/MANIFEST.MF
// heuristics, then a file-name heuristic.
func parseJar(path string, includeTests bool) ([]Component, []string, error) {
	archive, err := zip.OpenReader(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open archive: %w", err)
	}
	defer archive.Close()

	var pomComponents []Component
	var manifestComponentsFound []Component
	var warnings []string
	for _, entry := range archive.File {
		name := entry.Name
		lower := strings.ToLower(name)
		switch {
		case strings.HasPrefix(lower, "meta-inf/maven/") && strings.HasSuffix(lower, "/pom.properties"):
			component, warning := jarPomPropertiesComponent(entry, path)
			if warning != "" {
				warnings = append(warnings, warning)
			}
			if component != nil {
				pomComponents = append(pomComponents, *component)
			}
		case lower == "meta-inf/manifest.mf":
			data, readErr := readZipEntry(entry, maxJarEntryBytes)
			if readErr != nil {
				warnings = append(warnings, fmt.Sprintf("%s: read %s: %v; skipped", path, name, readErr))
				continue
			}
			components, manifestWarnings := manifestComponentsFromData(data, path)
			warnings = append(warnings, manifestWarnings...)
			manifestComponentsFound = append(manifestComponentsFound, components...)
		}
	}
	if len(pomComponents) > 0 {
		return pomComponents, warnings, nil
	}
	if len(manifestComponentsFound) > 0 {
		return manifestComponentsFound, warnings, nil
	}
	if component := jarNameComponent(path); component != nil {
		return []Component{*component}, warnings, nil
	}
	return nil, warnings, nil
}

// jarPomPropertiesComponent reads one META-INF/maven pom.properties entry.
func jarPomPropertiesComponent(entry *zip.File, source string) (*Component, string) {
	data, err := readZipEntry(entry, maxJarEntryBytes)
	if err != nil {
		return nil, fmt.Sprintf("%s: read %s: %v; skipped", source, entry.Name, err)
	}
	props := parseJavaProperties(data)
	group := strings.TrimSpace(props["groupId"])
	artifact := strings.TrimSpace(props["artifactId"])
	version := strings.TrimSpace(props["version"])
	if group == "" || artifact == "" || version == "" {
		return nil, fmt.Sprintf("%s: %s is missing groupId/artifactId/version; skipped", source, entry.Name)
	}
	if !validMavenToken(group) || !validMavenToken(artifact) || !validMavenVersion(version) {
		return nil, fmt.Sprintf("%s: %s has an invalid Maven coordinate; skipped", source, entry.Name)
	}
	return &Component{
		Group:      group,
		Artifact:   artifact,
		Version:    version,
		Ecosystem:  "maven",
		Origin:     OriginJarPomProperties,
		Sources:    []string{source},
		Confidence: model.Certain,
		Note:       "META-INF/maven pom.properties",
	}, ""
}

// parseJavaProperties parses a Java .properties file (simple key=value or
// key:value entries, comments with # or !).
func parseJavaProperties(data []byte) map[string]string {
	props := make(map[string]string)
	for _, line := range splitTextLines(data) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		idx := strings.IndexAny(line, "=:")
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])
		if key == "" {
			continue
		}
		props[key] = value
	}
	return props
}

// parseManifestAttributes parses a JAR manifest into lower-cased attributes,
// honouring continuation lines that start with a space.
func parseManifestAttributes(data []byte) (map[string]string, []string) {
	attrs := make(map[string]string)
	var warnings []string
	lines := splitTextLines(data)
	currentKey := ""
	for i, line := range lines {
		if line == "" {
			currentKey = ""
			continue
		}
		if strings.HasPrefix(line, " ") {
			if currentKey == "" {
				warnings = append(warnings, fmt.Sprintf("manifest line %d: continuation without a previous attribute; skipped", i+1))
				continue
			}
			continuation := strings.TrimRight(line[1:], " ")
			attrs[currentKey] = attrs[currentKey] + continuation
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			warnings = append(warnings, fmt.Sprintf("manifest line %d is not a header; skipped", i+1))
			currentKey = ""
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		value := strings.TrimSpace(line[idx+1:])
		currentKey = key
		if _, exists := attrs[key]; !exists {
			attrs[key] = value
		}
	}
	return attrs, warnings
}

// manifestComponentsFromData turns manifest attributes into a component.
func manifestComponentsFromData(data []byte, source string) ([]Component, []string) {
	attrs, warnings := parseManifestAttributes(data)
	components, componentWarnings := manifestComponents(attrs, source)
	warnings = append(warnings, componentWarnings...)
	return components, warnings
}

// manifestComponents derives a coordinate from manifest attributes. Maven-built
// jars normally also carry pom.properties; this is the fallback heuristic.
func manifestComponents(attrs map[string]string, source string) ([]Component, []string) {
	var warnings []string
	version := firstNonEmptyString(
		attrs["implementation-version"],
		attrs["bundle-version"],
		attrs["specification-version"],
	)
	title := strings.TrimSpace(attrs["implementation-title"])
	symbolicName := stripManifestAttributes(firstNonEmptyString(attrs["bundle-symbolicname"], attrs["automatic-module-name"]))
	if version == "" {
		if title != "" || symbolicName != "" {
			warnings = append(warnings, fmt.Sprintf("%s: manifest declares %q without a version; skipped", source, firstNonEmptyString(title, symbolicName)))
		}
		return nil, warnings
	}
	if strings.Contains(version, propertyOpen) || !validMavenVersion(version) {
		warnings = append(warnings, fmt.Sprintf("%s: manifest version %q is not concrete; skipped", source, version))
		return nil, warnings
	}
	if symbolicName != "" {
		group, artifact := splitSymbolicName(symbolicName)
		if artifact == "" {
			warnings = append(warnings, fmt.Sprintf("%s: cannot derive an artifact from Bundle-SymbolicName %q; skipped", source, symbolicName))
			return nil, warnings
		}
		return []Component{{
			Group:      group,
			Artifact:   artifact,
			Version:    version,
			Ecosystem:  "jar",
			Origin:     OriginJarManifest,
			Sources:    []string{source},
			Confidence: model.Firm,
			Note:       "JAR manifest Bundle-SymbolicName " + symbolicName,
		}}, warnings
	}
	if title != "" {
		group := manifestGroup(attrs)
		confidence := model.Firm
		note := "JAR manifest Implementation-Title"
		if group == "" {
			confidence = model.Tentative
			note = "JAR manifest Implementation-Title (no groupId)"
		}
		return []Component{{
			Group:      group,
			Artifact:   normalizeComponentName(title),
			Version:    version,
			Ecosystem:  "jar",
			Origin:     OriginJarManifest,
			Sources:    []string{source},
			Confidence: confidence,
			Note:       note,
		}}, warnings
	}
	return nil, warnings
}

// stripManifestAttributes removes the OSGi ";attr=value" suffix from a header.
func stripManifestAttributes(value string) string {
	value = strings.TrimSpace(value)
	if idx := strings.Index(value, ";"); idx >= 0 {
		value = strings.TrimSpace(value[:idx])
	}
	return value
}

// splitSymbolicName splits a Bundle-SymbolicName such as
// "org.keycloak.keycloak-core" into group "org.keycloak" and artifact
// "keycloak-core".
func splitSymbolicName(symbolicName string) (string, string) {
	name := strings.TrimSpace(symbolicName)
	name = strings.ReplaceAll(name, "_", "-")
	if name == "" {
		return "", ""
	}
	if lastDot := strings.LastIndex(name, "."); lastDot > 0 {
		group := strings.TrimSpace(name[:lastDot])
		artifact := strings.TrimSpace(name[lastDot+1:])
		if group != "" && artifact != "" {
			return group, artifact
		}
	}
	return "", name
}

// manifestGroup returns a reverse-DNS group id from vendor headers when present.
func manifestGroup(attrs map[string]string) string {
	for _, key := range []string{"implementation-vendor-id", "bundle-vendor", "implementation-vendor"} {
		value := normalizeComponentName(attrs[key])
		if value == "" {
			continue
		}
		if strings.Contains(value, ".") && validMavenToken(value) {
			return value
		}
	}
	return ""
}

// jarNameComponent derives a tentative coordinate from a jar file name.
func jarNameComponent(path string) *Component {
	base := filepath.Base(path)
	matches := jarNameRe.FindStringSubmatch(base)
	if matches == nil {
		return nil
	}
	artifact := strings.TrimSpace(matches[1])
	version := strings.TrimSpace(matches[2])
	if !validMavenToken(artifact) || !validMavenVersion(version) {
		return nil
	}
	return &Component{
		Artifact:   artifact,
		Version:    version,
		Ecosystem:  "jar",
		Origin:     OriginJarName,
		Sources:    []string{path},
		Confidence: model.Tentative,
		Note:       "file name heuristic; no manifest coordinates",
	}
}

// readZipEntry reads one archive entry up to limit bytes.
func readZipEntry(entry *zip.File, limit int64) ([]byte, error) {
	if entry == nil {
		return nil, fmt.Errorf("nil archive entry")
	}
	if int64(entry.UncompressedSize64) > limit {
		return nil, fmt.Errorf("entry is %d bytes, above the %d byte limit", entry.UncompressedSize64, limit)
	}
	reader, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(io.LimitReader(reader, limit+1))
}

// splitTextLines splits CRLF/CR/LF separated text into lines.
func splitTextLines(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}
