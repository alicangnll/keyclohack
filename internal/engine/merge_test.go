package engine

import (
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func TestMergeRealmFindings(t *testing.T) {
	base := "https://sso.example.test:8443/realms/%s/.well-known/openid-configuration"
	makeFinding := func(realm string) *model.Finding {
		return &model.Finding{
			ID:          "core-oidc-discovery-audit-" + realm + "-pkce-plain",
			Name:        "PKCE plain code-challenge method is advertised",
			Severity:    model.Low,
			Module:      "core-oidc-discovery-audit",
			Category:    "jwt",
			Confidence:  model.Certain,
			Realm:       realm,
			Endpoint:    sprintf(base, realm),
			Evidence:    "code_challenge_methods_supported=plain,S256",
			Remediation: "Prefer S256 PKCE.",
		}
	}
	merged := mergeRealmFindings([]*model.Finding{
		makeFinding("dokuzeylul"),
		makeFinding("master"),
	})
	if len(merged) != 1 {
		t.Fatalf("merged findings = %d, want 1", len(merged))
	}
	if merged[0].Realm != "dokuzeylul,master" {
		t.Fatalf("realm = %q, want dokuzeylul,master", merged[0].Realm)
	}
	wantEndpoint := "https://sso.example.test:8443/realms/<REALM>/.well-known/openid-configuration"
	if merged[0].Endpoint != wantEndpoint {
		t.Fatalf("endpoint = %q, want %q", merged[0].Endpoint, wantEndpoint)
	}
}

func TestMergeRealmFindingsKeepsDistinctEvidence(t *testing.T) {
	f1 := &model.Finding{
		ID: "x-1", Name: "same", Module: "mod", Severity: model.Low,
		Confidence: model.Certain, Realm: "one", Endpoint: "https://x/realms/one/path",
		Evidence: "evidence-a",
	}
	f2 := &model.Finding{
		ID: "x-2", Name: "same", Module: "mod", Severity: model.Low,
		Confidence: model.Certain, Realm: "two", Endpoint: "https://x/realms/two/path",
		Evidence: "evidence-b",
	}
	merged := mergeRealmFindings([]*model.Finding{f1, f2})
	if len(merged) != 2 {
		t.Fatalf("distinct evidence findings = %d, want 2", len(merged))
	}
}

func TestMergeRealmFindingsAlreadyMergedRealms(t *testing.T) {
	f1 := &model.Finding{
		ID: "x-1", Name: "same", Module: "mod", Severity: model.Low,
		Confidence: model.Certain, Realm: "one", Endpoint: "https://x/realms/one/path",
		Evidence: "same",
	}
	f2 := &model.Finding{
		ID: "x-2", Name: "same", Module: "mod", Severity: model.Low,
		Confidence: model.Certain, Realm: "two,three", Endpoint: "https://x/realms/two/path",
		Evidence: "same",
	}
	merged := mergeRealmFindings([]*model.Finding{f1, f2})
	if len(merged) != 1 || merged[0].Realm != "one,two,three" {
		t.Fatalf("merged = %+v", merged)
	}
}

func sprintf(format, value string) string {
	return strings.Replace(format, "%s", value, 1)
}
