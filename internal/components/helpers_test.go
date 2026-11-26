package components

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// writeTestJar creates a JAR archive with the given entries.
func writeTestJar(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := entry.Write([]byte(entries[name])); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(path, buffer.Bytes(), 0o644); err != nil {
		t.Fatalf("write jar %s: %v", path, err)
	}
}

// writeTestFile writes content to dir/name and returns the path.
func writeTestFile(t *testing.T, dir string, name string, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// findComponent returns the component with the given coordinate, failing the
// test when it is absent.
func findComponent(t *testing.T, components []Component, coordinate string) Component {
	t.Helper()
	for _, component := range components {
		if component.Coordinate() == coordinate {
			return component
		}
	}
	t.Fatalf("component %q not found in %v", coordinate, componentCoordinates(components))
	return Component{}
}

// componentCoordinates lists component coordinates for failure messages.
func componentCoordinates(components []Component) []string {
	out := make([]string, 0, len(components))
	for _, component := range components {
		out = append(out, component.String())
	}
	return out
}

// hasComponent reports whether components contains coordinate.
func hasComponent(components []Component, coordinate string) bool {
	for _, component := range components {
		if component.Coordinate() == coordinate {
			return true
		}
	}
	return false
}
