package scope

import (
	"os"
	"testing"
)

func writeScopeFile(t *testing.T, content string) string {
	t.Helper()
	path := t.TempDir() + "/scope.yaml"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFromTargetsBlocksOtherHosts(t *testing.T) {
	s, err := FromTargets([]string{"https://sso.example.com/auth"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Check("https://sso.example.com/realms/master"); err != nil {
		t.Fatalf("same host denied: %v", err)
	}
	if err := s.Check("https://evil.example.net/"); err == nil {
		t.Fatal("foreign host allowed")
	}
	if err := s.Check("https://127.0.0.1/"); err == nil {
		t.Fatal("unlisted loopback allowed")
	}
}

func TestScopeFileWildcardsDenyAndPrivate(t *testing.T) {
	path := writeScopeFile(t, "allow:\n  - '*.example.com'\n  - 10.0.0.0/8\ndeny:\n  - denied.example.com\nallow_private: false\n")
	s, err := LoadFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []string{"https://app.example.com/cb", "http://10.2.3.4/"} {
		if err := s.Check(allowed); err != nil {
			t.Fatalf("%s denied: %v", allowed, err)
		}
	}
	for _, denied := range []string{"https://example.com/", "https://denied.example.com/", "http://192.168.1.1/"} {
		if err := s.Check(denied); err == nil {
			t.Fatalf("%s should be denied", denied)
		}
	}
}

func TestGlobalWildcardRejected(t *testing.T) {
	path := writeScopeFile(t, "allow: ['*']\n")
	if _, err := LoadFile(path, false); err == nil {
		t.Fatal("global wildcard must be rejected")
	}
}
