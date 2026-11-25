package kcwarden

import (
	"sort"
	"strings"
	"unicode"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// AuditorSpec describes one kcwarden auditor for module registration and
// configuration templates.
type AuditorSpec struct {
	Class    string
	ID       string
	Category string
	Severity model.Severity
}

// AuditorSpecs returns all 53 kcwarden auditors in registration order.
func AuditorSpecs() []AuditorSpec {
	specs := []AuditorSpec{
		{"PublicClientsMustEnforcePKCE", "", "client", model.High},
		{"ConfidentialClientShouldEnforcePKCE", "", "client", model.Medium},
		{"ClientShouldDisableImplicitGrantFlow", "", "client", model.Medium},
		{"PublicClientShouldDisableDirectAccessGrants", "", "client", model.High},
		{"ConfidentialClientShouldDisableDirectAccessGrants", "", "client", model.Medium},
		{"ClientAuthenticationViaMTLSOrJWTRecommended", "", "client", model.Info},
		{"ClientMustNotUseUnencryptedNonlocalRedirectUri", "", "client", model.Medium},
		{"ClientUsesCustomRedirectUriScheme", "", "client", model.Info},
		{"ClientHasUndefinedBaseDomainAndSchema", "", "client", model.Info},
		{"ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri", "", "client", model.Info},
		{"ClientShouldNotUseWildcardRedirectURI", "", "client", model.Info},
		{"ClientHasErroneouslyConfiguredWildcardURI", "", "client", model.Critical},
		{"ClientMustNotUseGlobalWildcardURI", "", "client", model.Critical},
		{"ClientWithServiceAccountAndOtherFlowEnabled", "", "client", model.Info},
		{"UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous", "", "client", model.High},
		{"ClientWithDefaultOfflineAccessScope", "", "client", model.Medium},
		{"ClientWithOptionalOfflineAccessScope", "", "client", model.Medium},
		{"ClientWithFullScopeAllowed", "", "client", model.Info},
		{"ClientHasNoRedirectUris", "", "client", model.Medium},
		{"ClientAccessTokenLifespanTooLong", "", "client", model.High},
		{"ClientWebOriginsMustNotUseWildcard", "", "client", model.Medium},
		{"ClientWebOriginsMustBeValid", "", "client", model.Info},
		{"ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong", "", "client", model.Medium},
		{"SamlClientWithAssertionSignatureDisabled", "", "client", model.High},
		{"SamlClientWithEncryptionDisabled", "", "client", model.Medium},
		{"SamlClientWithoutOneTimeUseCondition", "", "client", model.Medium},
		{"SamlClientWithClientSignatureDisabled", "", "client", model.High},
		{"SamlClientWithWeakSignatureAlgorithm", "", "client", model.Medium},
		{"SamlClientShouldNotUseWildcardRedirectURI", "", "client", model.Medium},
		{"SamlClientHasErroneouslyConfiguredWildcardURI", "", "client", model.Critical},
		{"IdentityProviderWithSignatureVerificationDisabled", "", "idp", model.Critical},
		{"OIDCIdentityProviderWithoutPKCE", "", "idp", model.Medium},
		{"IdentityProviderWithOneTimeSync", "", "idp", model.Info},
		{"IdentityProviderWithMappersWithoutForceSyncMode", "", "idp", model.Medium},
		{"SamlIdentityProviderWithoutPostBindingResponse", "", "idp", model.Medium},
		{"SamlIdentityProviderWithSignatureVerificationDisabled", "", "idp", model.Critical},
		{"SamlIdentityProviderWithoutEncryptedAssertions", "", "idp", model.Medium},
		{"SamlIdentityProviderWithoutSignedAssertions", "", "idp", model.High},
		{"SamlIdentityProviderWithoutSignedAuthnRequests", "", "idp", model.Medium},
		{"RefreshTokensShouldBeRevokedAfterUse", "", "realm", model.Medium},
		{"RefreshTokenReuseCountShouldBeZero", "", "realm", model.Medium},
		{"RealmSelfRegistrationEnabled", "", "realm", model.Info},
		{"RealmEmailVerificationDisabled", "", "realm", model.Info},
		{"RealmBruteForceProtectionDisabled", "", "realm", model.Info},
		{"KeycloakVersionShouldBeUpToDate", "", "realm", model.Medium},
		{"PasswordPolicyMissing", "", "realm", model.High},
		{"PasswordHashingIterationsTooLow", "", "realm", model.High},
		{"AccessTokenLifespanTooLong", "", "realm", model.High},
		{"SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout", "", "realm", model.Medium},
		{"OfflineSessionMaxLifespanDisabled", "", "realm", model.Info},
		{"UserEventsStoredWithoutExpiration", "", "realm", model.Low},
		{"AdminEventsStoredWithoutExpiration", "", "realm", model.Low},
		{"UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous", "", "scope", model.High},
	}
	for i := range specs {
		specs[i].ID = "kcw-" + kebab(specs[i].Class)
	}
	sort.SliceStable(specs, func(i, j int) bool { return specs[i].ID < specs[j].ID })
	return specs
}

// SpecForClass finds the registered spec for a kcwarden Python class name.
func SpecForClass(class string) (AuditorSpec, bool) {
	for _, spec := range AuditorSpecs() {
		if spec.Class == class {
			return spec, true
		}
	}
	return AuditorSpec{}, false
}

// SpecForID finds the registered spec for a keyclohack module ID.
func SpecForID(id string) (AuditorSpec, bool) {
	for _, spec := range AuditorSpecs() {
		if spec.ID == id {
			return spec, true
		}
	}
	return AuditorSpec{}, false
}

func kebab(value string) string {
	var b strings.Builder
	for i, r := range value {
		if unicode.IsUpper(r) {
			if i > 0 && (unicode.IsLower(rune(value[i-1])) || unicode.IsDigit(rune(value[i-1]))) {
				b.WriteByte('-')
			}
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		if r == '_' || r == ' ' {
			b.WriteByte('-')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// MonitorNames lists the supported kcwarden monitor class names.
func MonitorNames() []string {
	return []string{
		"ClientWithSensitiveRole",
		"ClientWithSensitiveScope",
		"GroupWithSensitiveRole",
		"ProtocolMapperWithConfig",
		"ProtocolMapperWithConfigOnClientScope",
		"RoleWithSensitiveAssociatedRole",
		"ServiceAccountWithGroup",
		"ServiceAccountWithSensitiveRole",
	}
}
