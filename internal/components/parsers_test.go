package components

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func mustReadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

func TestParseMavenDependencyTreeFixture(t *testing.T) {
	data := mustReadFixture(t, filepath.Join("maven", "dependency-tree.txt"))
	components, warnings, err := parseMavenDependencyTree(bytes.NewReader(data), "dependency-tree.txt", false)
	if err != nil {
		t.Fatalf("parseMavenDependencyTree: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	for _, coordinate := range []string{
		"org.keycloak:keycloak-services",
		"org.keycloak:keycloak-core",
		"org.keycloak:keycloak-common",
		"org.keycloak:keycloak-saml-core",
		"org.keycloak:keycloak-saml-adapter-core",
		"org.keycloak:keycloak-ldap-federation",
		"com.fasterxml.jackson.core:jackson-databind",
	} {
		component := findComponent(t, components, coordinate)
		if component.Origin != OriginMavenDependencyTree {
			t.Fatalf("%s origin = %q, want %q", coordinate, component.Origin, OriginMavenDependencyTree)
		}
		if component.Confidence != model.Certain {
			t.Fatalf("%s confidence = %q, want certain", coordinate, component.Confidence)
		}
	}
	services := findComponent(t, components, "org.keycloak:keycloak-services")
	if services.Version != "26.0.0" {
		t.Fatalf("keycloak-services version = %q, want 26.0.0", services.Version)
	}
	if services.Scope != "compile" {
		t.Fatalf("keycloak-services scope = %q, want compile", services.Scope)
	}
	jackson := findComponent(t, components, "com.fasterxml.jackson.core:jackson-databind")
	if jackson.Scope != "runtime" {
		t.Fatalf("jackson scope = %q, want runtime", jackson.Scope)
	}
	if hasComponent(components, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-scoped dependency must be excluded by default")
	}

	withTests, _, err := parseMavenDependencyTree(bytes.NewReader(data), "dependency-tree.txt", true)
	if err != nil {
		t.Fatalf("parseMavenDependencyTree(includeTests): %v", err)
	}
	if !hasComponent(withTests, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-scoped dependency must be included with includeTests")
	}
}

func TestParseMavenDependencyTreeMalformed(t *testing.T) {
	input := strings.Join([]string{
		"[INFO] Scanning for projects...",
		"[INFO] +- org.keycloak:keycloak-core:jar:26.0.0:compile",
		"[INFO] +- org.keycloak:keycloak-core:jar::compile",
		"[INFO] Some log line: with colons:",
		"[INFO] +- org.keycloak:keycloak-common:jar:26.0.0:compile",
		"BUILD SUCCESS",
		"[INFO] +- org.keycloak:keycloak-saml-core:jar:26.0.SNAPSHOT:test",
		"",
	}, "\n")
	components, warnings, err := parseMavenDependencyTree(strings.NewReader(input), "inline.txt", false)
	if err != nil {
		t.Fatalf("parseMavenDependencyTree: %v", err)
	}
	if len(components) != 2 {
		t.Fatalf("got %d components (%v), want 2", len(components), componentCoordinates(components))
	}
	if len(warnings) == 0 {
		t.Fatal("expected at least one warning for the malformed coordinate")
	}
	if !hasComponent(components, "org.keycloak:keycloak-core") {
		t.Fatal("valid coordinate before the malformed line was not parsed")
	}
	if !hasComponent(components, "org.keycloak:keycloak-common") {
		t.Fatal("valid coordinate after the malformed line was not parsed")
	}
}

func TestParseMavenDependencyTreePlainList(t *testing.T) {
	input := strings.Join([]string{
		"org.keycloak:keycloak-services:26.0.0",
		"org.keycloak:keycloak-core:26.0.0",
		"this is not a coordinate",
	}, "\n")
	components, _, err := parseMavenDependencyTree(strings.NewReader(input), "list.txt", false)
	if err != nil {
		t.Fatalf("parseMavenDependencyTree: %v", err)
	}
	if len(components) != 2 {
		t.Fatalf("got %d components, want 2: %v", len(components), componentCoordinates(components))
	}
}

func TestParseMavenPOMFixture(t *testing.T) {
	data := mustReadFixture(t, filepath.Join("maven", "pom.xml"))
	components, warnings, err := parseMavenPOM(data, "pom.xml", false)
	if err != nil {
		t.Fatalf("parseMavenPOM: %v", err)
	}
	keycloakCore := findComponent(t, components, "org.keycloak:keycloak-core")
	if keycloakCore.Version != "26.0.5" {
		t.Fatalf("keycloak-core version = %q, want resolved property 26.0.5", keycloakCore.Version)
	}
	if keycloakCore.Origin != OriginMavenPOM || keycloakCore.Confidence != model.Firm {
		t.Fatalf("keycloak-core origin/confidence = %q/%q", keycloakCore.Origin, keycloakCore.Confidence)
	}
	saml := findComponent(t, components, "org.keycloak:keycloak-saml-core")
	if saml.Version != "26.0.5" {
		t.Fatalf("keycloak-saml-core version = %q, want managed version 26.0.5", saml.Version)
	}
	jackson := findComponent(t, components, "com.fasterxml.jackson.core:jackson-databind")
	if jackson.Version != "2.15.2" {
		t.Fatalf("jackson version = %q, want 2.15.2", jackson.Version)
	}
	if hasComponent(components, "org.example:unresolved-artifact") {
		t.Fatal("dependency with an unresolvable property must be skipped")
	}
	if hasComponent(components, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-scoped dependency must be excluded by default")
	}
	if len(warnings) == 0 {
		t.Fatal("expected a warning for the unresolvable dependency property")
	}

	withTests, _, err := parseMavenPOM(data, "pom.xml", true)
	if err != nil {
		t.Fatalf("parseMavenPOM(includeTests): %v", err)
	}
	if !hasComponent(withTests, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-scoped dependency must be included with includeTests")
	}
}

func TestParseMavenPOMErrors(t *testing.T) {
	if _, _, err := parseMavenPOM([]byte(`<project><dependencies>`), "pom.xml", false); err == nil {
		t.Fatal("malformed XML must return an error")
	}
	if _, _, err := parseMavenPOM([]byte(`<foo><bar/></foo>`), "pom.xml", false); err == nil {
		t.Fatal("non-project XML must return an error")
	}
	components, warnings, err := parseMavenPOM([]byte(`<project><dependencies><dependency/></dependencies></project>`), "pom.xml", false)
	if err != nil {
		t.Fatalf("empty dependency must not be fatal: %v", err)
	}
	if len(components) != 0 || len(warnings) == 0 {
		t.Fatalf("got %d components and %d warnings, want 0 components and a warning", len(components), len(warnings))
	}
}

func TestParseGradleLockfileFixture(t *testing.T) {
	data := mustReadFixture(t, filepath.Join("gradle", "gradle.lockfile"))
	components, warnings, err := parseGradleLockfile(bytes.NewReader(data), "gradle.lockfile", false)
	if err != nil {
		t.Fatalf("parseGradleLockfile: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	services := findComponent(t, components, "org.keycloak:keycloak-services")
	if services.Version != "26.1.0" {
		t.Fatalf("keycloak-services version = %q, want 26.1.0", services.Version)
	}
	if services.Scope != "runtimeClasspath" {
		t.Fatalf("keycloak-services scope = %q", services.Scope)
	}
	if services.Origin != OriginGradleLockfile || services.Confidence != model.Certain {
		t.Fatalf("keycloak-services origin/confidence = %q/%q", services.Origin, services.Confidence)
	}
	if hasComponent(components, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-only lock configuration must be excluded by default")
	}
	withTests, _, err := parseGradleLockfile(bytes.NewReader(data), "gradle.lockfile", true)
	if err != nil {
		t.Fatalf("parseGradleLockfile(includeTests): %v", err)
	}
	if !hasComponent(withTests, "org.junit.jupiter:junit-jupiter") {
		t.Fatal("test-only lock configuration must be included with includeTests")
	}
}

func TestParseGradleLockfileMalformed(t *testing.T) {
	data := mustReadFixture(t, filepath.Join("gradle", "broken.lockfile"))
	components, warnings, err := parseGradleLockfile(bytes.NewReader(data), "broken.lockfile", false)
	if err != nil {
		t.Fatalf("parseGradleLockfile: %v", err)
	}
	if len(components) != 0 {
		t.Fatalf("got %d components, want 0: %v", len(components), componentCoordinates(components))
	}
	if len(warnings) < 3 {
		t.Fatalf("got %d warnings, want at least 3: %v", len(warnings), warnings)
	}
}

func TestParseCycloneDXFixture(t *testing.T) {
	data := mustReadFixture(t, filepath.Join("sbom", "bom.cdx.json"))
	components, warnings, err := parseCycloneDX(data, "bom.cdx.json")
	if err != nil {
		t.Fatalf("parseCycloneDX: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(components) != 6 {
		t.Fatalf("got %d components, want 6: %v", len(components), componentCoordinates(components))
	}
	services := findComponent(t, components, "org.keycloak:keycloak-services")
	if services.Version != "26.2.0" || services.Origin != OriginCycloneDX {
		t.Fatalf("keycloak-services = %+v", services)
	}
	if services.Ecosystem != "maven" {
		t.Fatalf("keycloak-services ecosystem = %q, want maven", services.Ecosystem)
	}
	core := findComponent(t, components, "org.keycloak:keycloak-core")
	if core.Group != "org.keycloak" || core.Version != "26.2.0" {
		t.Fatalf("purl-only component = %+v", core)
	}
	if !hasComponent(components, "org.example:demo-app") {
		t.Fatal("root metadata component missing")
	}
	leftPad := findComponent(t, components, "left-pad")
	if leftPad.Ecosystem != "npm" {
		t.Fatalf("left-pad ecosystem = %q, want npm", leftPad.Ecosystem)
	}
}

func TestParseCycloneDXMalformed(t *testing.T) {
	if _, _, err := parseCycloneDX(mustReadFixture(t, filepath.Join("sbom", "broken.json")), "broken.json"); err == nil {
		t.Fatal("malformed JSON must return an error")
	}
	if _, _, err := parseCycloneDX([]byte(`{"components": []}`), "plain.json"); err == nil {
		t.Fatal("non-CycloneDX JSON must return an error")
	}
	components, warnings, err := parseCycloneDX([]byte(`{"bomFormat": "CycloneDX", "components": []}`), "empty.json")
	if err != nil {
		t.Fatalf("empty BOM must not be fatal: %v", err)
	}
	if len(components) != 0 || len(warnings) != 0 {
		t.Fatalf("got %d components, %d warnings", len(components), len(warnings))
	}
}

func TestParseJarPomProperties(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keycloak-core-26.0.5.jar")
	writeTestJar(t, path, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Title: keycloak-core\nImplementation-Version: 99.9.9\n",
		"META-INF/maven/org.keycloak/keycloak-core/pom.properties": "artifactId=keycloak-core\ngroupId=org.keycloak\nversion=26.0.5\n",
	})
	components, _, err := parseJar(path, false)
	if err != nil {
		t.Fatalf("parseJar: %v", err)
	}
	if len(components) != 1 {
		t.Fatalf("got %d components, want 1: %v", len(components), componentCoordinates(components))
	}
	component := components[0]
	if component.Coordinate() != "org.keycloak:keycloak-core" || component.Version != "26.0.5" {
		t.Fatalf("component = %+v", component)
	}
	if component.Origin != OriginJarPomProperties || component.Confidence != model.Certain {
		t.Fatalf("origin/confidence = %q/%q", component.Origin, component.Confidence)
	}
}

func TestParseJarManifestOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "services.jar")
	writeTestJar(t, path, map[string]string{
		"META-INF/MANIFEST.MF": strings.Join([]string{
			"Manifest-Version: 1.0",
			"Bundle-SymbolicName: org.keycloak.keycloak-services;singleton:=true",
			"Bundle-Version: 26.0.0",
			"Implementation-Title: Keycloak Services",
			"Implementation-Version: 26.0.0",
			"Implementation-Vendor-Id: org.keycloak",
			"",
		}, "\n"),
	})
	components, _, err := parseJar(path, false)
	if err != nil {
		t.Fatalf("parseJar: %v", err)
	}
	if len(components) != 1 {
		t.Fatalf("got %d components, want 1: %v", len(components), componentCoordinates(components))
	}
	component := components[0]
	if component.Coordinate() != "org.keycloak:keycloak-services" || component.Version != "26.0.0" {
		t.Fatalf("component = %+v", component)
	}
	if component.Origin != OriginJarManifest || component.Confidence != model.Firm {
		t.Fatalf("origin/confidence = %q/%q", component.Origin, component.Confidence)
	}
}

func TestParseJarNameHeuristic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keycloak-core-26.0.5.jar")
	writeTestJar(t, path, map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
	})
	components, _, err := parseJar(path, false)
	if err != nil {
		t.Fatalf("parseJar: %v", err)
	}
	if len(components) != 1 {
		t.Fatalf("got %d components, want 1: %v", len(components), componentCoordinates(components))
	}
	component := components[0]
	if component.Coordinate() != "keycloak-core" || component.Version != "26.0.5" {
		t.Fatalf("component = %+v", component)
	}
	if component.Origin != OriginJarName || component.Confidence != model.Tentative {
		t.Fatalf("origin/confidence = %q/%q", component.Origin, component.Confidence)
	}
}

func TestParseJarNotAnArchive(t *testing.T) {
	dir := t.TempDir()
	path := writeTestFile(t, dir, "broken.jar", "this is not a zip archive")
	if _, _, err := parseJar(path, false); err == nil {
		t.Fatal("non-archive jar must return an error")
	}
}

func TestParseManifestContinuation(t *testing.T) {
	data := []byte(strings.Join([]string{
		"Manifest-Version: 1.0",
		"Implementation-Title: keycloak-",
		" core",
		"Implementation-Version: 26.0.0",
		"Implementation-Vendor-Id: org.keycloak",
		"",
	}, "\n"))
	attrs, warnings := parseManifestAttributes(data)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if got := attrs["implementation-title"]; got != "keycloak-core" {
		t.Fatalf("implementation-title = %q, want keycloak-core", got)
	}
	components, componentWarnings := manifestComponents(attrs, "MANIFEST.MF")
	if len(componentWarnings) != 0 {
		t.Fatalf("unexpected component warnings: %v", componentWarnings)
	}
	if len(components) != 1 {
		t.Fatalf("got %d components, want 1", len(components))
	}
	if components[0].Coordinate() != "org.keycloak:keycloak-core" {
		t.Fatalf("coordinate = %q", components[0].Coordinate())
	}
}

func TestParseOperatorManifest(t *testing.T) {
	data := mustReadFixture(t, filepath.Join("operator", "keycloak.yaml"))
	components, keycloakVersion, warnings, err := parseOperatorManifest(data, "keycloak.yaml")
	if err != nil {
		t.Fatalf("parseOperatorManifest: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if keycloakVersion != "26.2.0" {
		t.Fatalf("keycloak version = %q, want 26.2.0", keycloakVersion)
	}
	if len(components) != 2 {
		t.Fatalf("got %d components, want 2: %v", len(components), componentCoordinates(components))
	}
	for _, component := range components {
		if component.Version != "26.2.0" || component.Origin != OriginOperatorManifest {
			t.Fatalf("component = %+v", component)
		}
		if component.Group != "org.keycloak" || component.Confidence != model.Firm {
			t.Fatalf("component group/confidence = %q/%q", component.Group, component.Confidence)
		}
		if !strings.Contains(component.Note, "quay.io/keycloak/keycloak:26.2.0") {
			t.Fatalf("component note = %q", component.Note)
		}
	}
	if !hasComponent(components, "org.keycloak:keycloak-quarkus-dist") {
		t.Fatal("keycloak-quarkus-dist component missing")
	}
	if !hasComponent(components, "org.keycloak:keycloak-quarkus-server") {
		t.Fatal("keycloak-quarkus-server component missing")
	}
}

func TestParseOperatorManifestVariants(t *testing.T) {
	deployment := mustReadFixture(t, filepath.Join("operator", "deployment.yaml"))
	components, keycloakVersion, _, err := parseOperatorManifest(deployment, "deployment.yaml")
	if err != nil {
		t.Fatalf("parseOperatorManifest(deployment): %v", err)
	}
	if keycloakVersion != "26.0.5" || len(components) != 2 {
		t.Fatalf("deployment version/components = %q/%d", keycloakVersion, len(components))
	}

	digest := mustReadFixture(t, filepath.Join("operator", "digest.yaml"))
	components, keycloakVersion, warnings, err := parseOperatorManifest(digest, "digest.yaml")
	if err != nil {
		t.Fatalf("parseOperatorManifest(digest): %v", err)
	}
	if len(components) != 0 || keycloakVersion != "" {
		t.Fatalf("digest manifest produced %d components, version %q", len(components), keycloakVersion)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "digest") {
		t.Fatalf("digest warnings = %v", warnings)
	}

	noImage := mustReadFixture(t, filepath.Join("operator", "no-image.yaml"))
	components, keycloakVersion, warnings, err = parseOperatorManifest(noImage, "no-image.yaml")
	if err != nil {
		t.Fatalf("parseOperatorManifest(no-image): %v", err)
	}
	if len(components) != 0 || keycloakVersion != "" {
		t.Fatalf("no-image manifest produced %d components, version %q", len(components), keycloakVersion)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "no Keycloak server image") {
		t.Fatalf("no-image warnings = %v", warnings)
	}

	multiDocument := []byte(strings.Join([]string{
		"apiVersion: v1",
		"kind: ConfigMap",
		"metadata:",
		"  name: config",
		"---",
		"apiVersion: k8s.keycloak.org/v2alpha1",
		"kind: Keycloak",
		"spec:",
		"  image: quay.io/keycloak/keycloak:26.1.0",
		"",
	}, "\n"))
	components, keycloakVersion, _, err = parseOperatorManifest(multiDocument, "multi.yaml")
	if err != nil {
		t.Fatalf("parseOperatorManifest(multi-doc): %v", err)
	}
	if keycloakVersion != "26.1.0" || len(components) != 2 {
		t.Fatalf("multi-doc version/components = %q/%d", keycloakVersion, len(components))
	}

	if _, _, _, err := parseOperatorManifest([]byte("kind: [unclosed"), "broken.yaml"); err == nil {
		t.Fatal("malformed YAML must return an error")
	}
}

func TestParsePurl(t *testing.T) {
	cases := []struct {
		raw       string
		namespace string
		name      string
		version   string
		kind      string
		ok        bool
	}{
		{"pkg:maven/org.keycloak/keycloak-core@26.0.0", "org.keycloak", "keycloak-core", "26.0.0", "maven", true},
		{"pkg:maven/org.keycloak/keycloak-core@26.0.0?type=jar", "org.keycloak", "keycloak-core", "26.0.0", "maven", true},
		{"pkg:npm/left-pad@1.3.0", "", "left-pad", "1.3.0", "npm", true},
		{"pkg:npm/%40scope/pkg@2.0.0", "@scope", "pkg", "2.0.0", "npm", true},
		{"not-a-purl", "", "", "", "", false},
		{"pkg:", "", "", "", "", false},
	}
	for _, testCase := range cases {
		parsed, ok := parsePurl(testCase.raw)
		if ok != testCase.ok {
			t.Fatalf("parsePurl(%q) ok = %v, want %v", testCase.raw, ok, testCase.ok)
		}
		if !ok {
			continue
		}
		if parsed.Type != testCase.kind || parsed.Namespace != testCase.namespace || parsed.Name != testCase.name || parsed.Version != testCase.version {
			t.Fatalf("parsePurl(%q) = %+v", testCase.raw, parsed)
		}
	}
}
