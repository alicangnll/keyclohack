package components

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// cycloneBOM is the subset of a CycloneDX JSON BOM the scanner reads.
type cycloneBOM struct {
	BOMFormat   string             `json:"bomFormat"`
	SpecVersion string             `json:"specVersion"`
	Metadata    *cycloneMetadata   `json:"metadata"`
	Components  []cycloneComponent `json:"components"`
}

// cycloneMetadata holds the subject/root component of a BOM.
type cycloneMetadata struct {
	Component *cycloneComponent `json:"component"`
}

// cycloneComponent is one CycloneDX component (components can nest).
type cycloneComponent struct {
	Type       string             `json:"type"`
	Group      string             `json:"group"`
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	Purl       string             `json:"purl"`
	Components []cycloneComponent `json:"components"`
}

// parseCycloneDX parses a CycloneDX JSON SBOM. Malformed JSON and non-CycloneDX
// documents are rejected; individual malformed components are skipped with a
// warning.
func parseCycloneDX(data []byte, source string) ([]Component, []string, error) {
	var bom cycloneBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, nil, fmt.Errorf("parse CycloneDX JSON: %w", err)
	}
	format := strings.TrimSpace(bom.BOMFormat)
	if !strings.EqualFold(format, "CycloneDX") {
		return nil, nil, fmt.Errorf("not a CycloneDX BOM (bomFormat %q)", format)
	}
	var components []Component
	var warnings []string
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		rootComponents, rootWarnings := cycloneComponents(*bom.Metadata.Component, source, OriginCycloneDXRoot)
		components = append(components, rootComponents...)
		warnings = append(warnings, rootWarnings...)
	}
	for _, component := range bom.Components {
		parsed, componentWarnings := cycloneComponents(component, source, OriginCycloneDX)
		components = append(components, parsed...)
		warnings = append(warnings, componentWarnings...)
	}
	return components, warnings, nil
}

// cycloneComponents converts one CycloneDX component (and nested components)
// into scanner components.
func cycloneComponents(component cycloneComponent, source string, origin string) ([]Component, []string) {
	var out []Component
	var warnings []string
	name := strings.TrimSpace(component.Name)
	group := strings.TrimSpace(component.Group)
	version := strings.TrimSpace(component.Version)
	ecosystem := "cyclonedx"
	if purl := strings.TrimSpace(component.Purl); purl != "" {
		parsed, ok := parsePurl(purl)
		if ok {
			if parsed.Type != "" {
				ecosystem = parsed.Type
			}
			if group == "" {
				group = parsed.Namespace
			}
			if name == "" {
				name = parsed.Name
			}
			if version == "" {
				version = parsed.Version
			}
		} else {
			warnings = append(warnings, fmt.Sprintf("%s: unparsable purl %q; using name/version fields", source, purl))
		}
	}
	if name != "" {
		out = append(out, Component{
			Group:      group,
			Artifact:   name,
			Version:    version,
			Ecosystem:  ecosystem,
			Origin:     origin,
			Sources:    []string{source},
			Confidence: model.Certain,
			Note:       "CycloneDX component",
		})
	} else if strings.TrimSpace(component.Purl) != "" {
		warnings = append(warnings, fmt.Sprintf("%s: CycloneDX component has no name; skipped", source))
	}
	for _, nested := range component.Components {
		parsed, nestedWarnings := cycloneComponents(nested, source, origin)
		out = append(out, parsed...)
		warnings = append(warnings, nestedWarnings...)
	}
	return out, warnings
}

// purl is a parsed package URL.
type purl struct {
	Type      string
	Namespace string
	Name      string
	Version   string
}

// parsePurl parses a package-url such as
// "pkg:maven/org.keycloak/keycloak-core@26.0.0?type=jar".
func parsePurl(raw string) (purl, bool) {
	value := strings.TrimSpace(raw)
	if !strings.HasPrefix(value, "pkg:") {
		return purl{}, false
	}
	rest := strings.TrimPrefix(value, "pkg:")
	if idx := strings.Index(rest, "#"); idx >= 0 {
		rest = rest[:idx]
	}
	if idx := strings.Index(rest, "?"); idx >= 0 {
		rest = rest[:idx]
	}
	slash := strings.Index(rest, "/")
	if slash <= 0 {
		return purl{}, false
	}
	packageType := unescapePurlPart(rest[:slash])
	path := rest[slash+1:]
	version := ""
	if at := strings.LastIndex(path, "@"); at >= 0 {
		version = unescapePurlPart(path[at+1:])
		path = path[:at]
	}
	if path == "" {
		return purl{}, false
	}
	segments := strings.Split(path, "/")
	name := unescapePurlPart(segments[len(segments)-1])
	if name == "" {
		return purl{}, false
	}
	namespace := ""
	if len(segments) > 1 {
		parts := make([]string, 0, len(segments)-1)
		for _, segment := range segments[:len(segments)-1] {
			parts = append(parts, unescapePurlPart(segment))
		}
		namespace = strings.Join(parts, "/")
	}
	return purl{
		Type:      strings.ToLower(packageType),
		Namespace: namespace,
		Name:      name,
		Version:   version,
	}, true
}

func unescapePurlPart(value string) string {
	if unescaped, err := url.PathUnescape(value); err == nil {
		return unescaped
	}
	return value
}
