package kcwarden

import (
	"path/filepath"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func loadFixture(t *testing.T) *Export {
	t.Helper()
	export, err := LoadFile(filepath.Join("testdata", "export.json"))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	return export
}

func auditors(findings []Finding) map[string]int {
	out := map[string]int{}
	for _, finding := range findings {
		out[finding.Auditor]++
	}
	return out
}

func TestAuditorRegistry(t *testing.T) {
	specs := AuditorSpecs()
	if len(specs) != 53 {
		t.Fatalf("auditor count = %d, want 53", len(specs))
	}
	ids := map[string]bool{}
	categories := map[string]int{}
	for _, spec := range specs {
		if ids[spec.ID] {
			t.Fatalf("duplicate module ID %q", spec.ID)
		}
		ids[spec.ID] = true
		categories[spec.Category]++
	}
	if categories["client"] != 30 || categories["realm"] != 13 || categories["idp"] != 9 || categories["scope"] != 1 {
		t.Fatalf("unexpected category split: %v", categories)
	}
	if len(MonitorNames()) != 8 {
		t.Fatalf("monitor count = %d, want 8", len(MonitorNames()))
	}
}

func TestLoadExport(t *testing.T) {
	export := loadFixture(t)
	if RealmName(export) != "test" {
		t.Fatalf("realm = %q", RealmName(export))
	}
	if len(export.Clients) != 2 || len(export.ClientScopes) != 1 {
		t.Fatalf("clients/scopes = %d/%d", len(export.Clients), len(export.ClientScopes))
	}
	if len(export.Users) != 1 || len(export.Groups) != 1 {
		t.Fatalf("users/groups = %d/%d", len(export.Users), len(export.Groups))
	}
}

func TestAuditorsProduceExpectedFindings(t *testing.T) {
	export := loadFixture(t)
	findings := Run(export, DefaultConfig())
	if len(findings) == 0 {
		t.Fatal("no findings")
	}
	seen := auditors(findings)
	for _, want := range []string{
		"PublicClientsMustEnforcePKCE",
		"PublicClientShouldDisableDirectAccessGrants",
		"ClientShouldDisableImplicitGrantFlow",
		"ClientMustNotUseGlobalWildcardURI",
		"ClientWebOriginsMustNotUseWildcard",
		"ClientWithFullScopeAllowed",
		"ClientWithDefaultOfflineAccessScope",
		"ClientAccessTokenLifespanTooLong",
		"ClientMustNotUseUnencryptedNonlocalRedirectUri",
		"PasswordPolicyMissing",
		"RealmBruteForceProtectionDisabled",
		"RefreshTokensShouldBeRevokedAfterUse",
		"AccessTokenLifespanTooLong",
		"RealmSelfRegistrationEnabled",
		"RealmEmailVerificationDisabled",
		"UserEventsStoredWithoutExpiration",
		"AdminEventsStoredWithoutExpiration",
		"OfflineSessionMaxLifespanDisabled",
		"IdentityProviderWithSignatureVerificationDisabled",
		"OIDCIdentityProviderWithoutPKCE",
		"IdentityProviderWithOneTimeSync",
		"IdentityProviderWithMappersWithoutForceSyncMode",
		"UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous",
	} {
		if seen[want] == 0 {
			t.Fatalf("missing auditor %q; saw %v", want, seen)
		}
	}
}

func TestErroneousWildcardRedirectIsCombinedPerClient(t *testing.T) {
	export := loadFixture(t)
	if len(export.Clients) == 0 {
		t.Fatal("fixture has no clients")
	}
	client := export.Clients[0]
	client["redirectUris"] = []any{"https://localhost:8081*", "http://localhost:8081*"}
	findings := kcAuditClientHasErroneouslyConfiguredWildcardURI(export, DefaultConfig())
	if len(findings) != 1 {
		t.Fatalf("wildcard redirect findings = %d, want one per client: %+v", len(findings), findings)
	}
	uris, _ := findings[0].Details["redirect_uris"].([]string)
	if len(uris) != 2 {
		t.Fatalf("combined redirect_uris = %#v, want 2", findings[0].Details["redirect_uris"])
	}
}

func TestAllowlistSemantics(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Allowed["X"] = []string{"spa"}
	if cfg.Ignored("X", "spa-extra") {
		t.Fatal("plain prefix must not match a longer entity name")
	}
	if !cfg.Ignored("X", "spa") {
		t.Fatal("exact name should match")
	}
	cfg.Allowed["X"] = []string{"spa.*"}
	if !cfg.Ignored("X", "spa-extra") {
		t.Fatal("regex pattern should match")
	}
}

func TestUsersCanEditAttributesModernDefault(t *testing.T) {
	export := loadFixture(t)
	export.Realm["components"] = map[string]any{
		"org.keycloak.userprofile.UserProfileProvider": []any{
			map[string]any{"config": map[string]any{"kc.user.profile.config": []any{`{"unmanagedAttributePolicy":"DISABLED"}`}}},
		},
	}
	if UsersCanEditAttributes(export) {
		t.Fatal("DISABLED user profile policy must not be editable")
	}
}

func TestConfigAllowlistAndMonitor(t *testing.T) {
	export := loadFixture(t)
	cfg, err := LoadConfig(filepath.Join("testdata", "config.yaml"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	findings := Run(export, cfg)
	seen := auditors(findings)
	if seen["PublicClientsMustEnforcePKCE"] != 0 {
		t.Fatalf("allowlisted public client was still reported: %v", seen)
	}
	if seen["GroupWithSensitiveRole"] == 0 {
		t.Fatalf("configured monitor produced no finding: %v", seen)
	}
	for _, finding := range findings {
		if finding.Auditor == "GroupWithSensitiveRole" && finding.Severity != model.High {
			t.Fatalf("monitor severity = %s, want high", finding.Severity)
		}
	}
}

func TestReportConversion(t *testing.T) {
	export := loadFixture(t)
	findings := Run(export, DefaultConfig())
	rep := BuildOfflineReport(export, findings, "", "test")
	if len(rep.Findings) == 0 {
		t.Fatal("report has no findings")
	}
	ids := map[string]bool{}
	for _, finding := range rep.Findings {
		if finding.ID == "" || ids[finding.ID] {
			t.Fatalf("empty/duplicate finding ID %q", finding.ID)
		}
		ids[finding.ID] = true
		if finding.Module == "" {
			t.Fatalf("empty module on %s", finding.Name)
		}
		if finding.Realm != "test" {
			t.Fatalf("finding realm = %q, want test", finding.Realm)
		}
	}
}
