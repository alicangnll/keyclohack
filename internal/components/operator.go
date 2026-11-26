package components

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// parseOperatorManifest extracts the Keycloak server release from a Keycloak
// Operator manifest (kind: Keycloak) or any Kubernetes manifest that references
// a keycloak/keycloak image. The image tag is the only evidence available, so
// the resulting components are the release-versioned distribution artifacts:
// org.keycloak:keycloak-quarkus-dist and org.keycloak:keycloak-quarkus-server.
// They are dependency/component surface observations, never active findings.
func parseOperatorManifest(data []byte, source string) ([]Component, string, []string, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var documents []any
	for {
		var document any
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", nil, fmt.Errorf("parse manifest: %w", err)
		}
		if document == nil {
			continue
		}
		documents = append(documents, document)
	}
	if len(documents) == 0 {
		return nil, "", nil, fmt.Errorf("manifest is empty")
	}

	var images []string
	for _, document := range documents {
		collectImages(document, &images)
	}
	var serverImages []string
	seenImages := make(map[string]bool)
	for _, image := range images {
		image = strings.TrimSpace(image)
		if image == "" || seenImages[image] {
			continue
		}
		seenImages[image] = true
		if isKeycloakServerImage(image) {
			serverImages = append(serverImages, image)
		}
	}
	if len(serverImages) == 0 {
		return nil, "", []string{fmt.Sprintf("%s: no Keycloak server image found (expected an image such as quay.io/keycloak/keycloak:<tag>)", source)}, nil
	}

	image := serverImages[0]
	var warnings []string
	if len(serverImages) > 1 {
		warnings = append(warnings, fmt.Sprintf("%s: multiple Keycloak server images found (%s); using %s", source, strings.Join(serverImages, ", "), image))
	}
	keycloakVersion, err := keycloakVersionFromImage(image)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("%s: %v", source, err))
		return nil, "", warnings, nil
	}

	note := fmt.Sprintf("inferred from Keycloak Operator image %s", image)
	components := make([]Component, 0, 2)
	for _, artifact := range []string{"keycloak-quarkus-dist", "keycloak-quarkus-server"} {
		components = append(components, Component{
			Group:      "org.keycloak",
			Artifact:   artifact,
			Version:    keycloakVersion,
			Ecosystem:  "keycloak",
			Origin:     OriginOperatorManifest,
			Sources:    []string{source},
			Confidence: model.Firm,
			Note:       note,
		})
	}
	return components, keycloakVersion, warnings, nil
}

// collectImages recursively collects every "image" scalar from a decoded
// manifest document.
func collectImages(value any, images *[]string) {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if strings.EqualFold(key, "image") {
				if image, ok := child.(string); ok && strings.TrimSpace(image) != "" {
					*images = append(*images, image)
				}
			}
			collectImages(child, images)
		}
	case map[any]any:
		for key, child := range node {
			if keyString, ok := key.(string); ok && strings.EqualFold(keyString, "image") {
				if image, ok := child.(string); ok && strings.TrimSpace(image) != "" {
					*images = append(*images, image)
				}
			}
			collectImages(child, images)
		}
	case []any:
		for _, item := range node {
			collectImages(item, images)
		}
	}
}

// isKeycloakServerImage reports whether an image reference denotes the Keycloak
// server (and not the Keycloak Operator itself).
func isKeycloakServerImage(image string) bool {
	image = strings.TrimSpace(image)
	if image == "" {
		return false
	}
	repository := image
	if at := strings.Index(repository, "@"); at >= 0 {
		repository = repository[:at]
	}
	slash := strings.LastIndex(repository, "/")
	if colon := strings.LastIndex(repository, ":"); colon > slash {
		repository = repository[:colon]
	}
	repository = strings.ToLower(strings.TrimSpace(repository))
	if repository == "" || strings.Contains(repository, "keycloak-operator") {
		return false
	}
	base := repository
	if idx := strings.LastIndex(repository, "/"); idx >= 0 {
		base = repository[idx+1:]
	}
	return base == "keycloak"
}

// keycloakVersionFromImage extracts the version tag from a Keycloak server image
// reference such as "quay.io/keycloak/keycloak:26.0.5".
func keycloakVersionFromImage(image string) (string, error) {
	image = strings.TrimSpace(image)
	if image == "" {
		return "", errors.New("empty image reference")
	}
	if at := strings.Index(image, "@"); at >= 0 {
		return "", fmt.Errorf("image %q is pinned by digest; cannot infer a Keycloak version", image)
	}
	slash := strings.LastIndex(image, "/")
	colon := strings.LastIndex(image, ":")
	if colon <= slash {
		return "", fmt.Errorf("image %q has no tag; cannot infer a Keycloak version", image)
	}
	tag := strings.TrimSpace(image[colon+1:])
	tag = strings.TrimPrefix(tag, "v")
	if tag == "" || strings.EqualFold(tag, "latest") {
		return "", fmt.Errorf("image %q has no explicit version tag", image)
	}
	parsed, err := version.Parse(tag)
	if err != nil {
		return "", fmt.Errorf("image %q tag %q is not a version: %w", image, tag, err)
	}
	if parsed.Major == 0 {
		return "", fmt.Errorf("image %q tag %q is not a usable Keycloak version", image, tag)
	}
	return tag, nil
}
