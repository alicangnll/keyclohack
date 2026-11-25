package kcwarden

// Realm auditors, reimplemented in Go from iteratec/kcwarden's
// kcwarden/auditors/realm package (Apache-2.0). They operate on a parsed realm
// export and reproduce the severity, descriptions, references and additional
// details of the Python implementation.

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

const (
	// kcRealmMaxAccessTokenLifespanSeconds mirrors MAX_ACCESS_TOKEN_LIFESPAN_SECONDS
	// from kcwarden's access_tokens subcheck (10 minutes).
	kcRealmMaxAccessTokenLifespanSeconds = 600
	// kcRealmMaxSsoSessionIdleTimeoutSeconds mirrors
	// MAX_SSO_SESSION_IDLE_TIMEOUT_SECONDS from kcwarden's session_timeouts
	// subcheck (1 hour).
	kcRealmMaxSsoSessionIdleTimeoutSeconds = 3600
	// kcRealmSsoSessionIdleTimeoutHighSeconds and
	// kcRealmSsoSessionIdleTimeoutCriticalSeconds escalate the severity of long
	// SSO session idle timeouts (8 hours and 24 hours).
	kcRealmSsoSessionIdleTimeoutHighSeconds     = 28800
	kcRealmSsoSessionIdleTimeoutCriticalSeconds = 86400
)

// kcRealmLatestKeycloakVersion is the upstream Keycloak release used by the
// offline "version is up to date" audit. kcwarden asks the GitHub releases API
// for the latest tag; audits of realm exports run offline here, so the most
// recent upstream release known at build time (26.8.2, 2026-11-05) is used
// instead. It is a variable so tests and embedders that ship a newer release
// can override it.
var kcRealmLatestKeycloakVersion = "26.8.2"

// BEGIN KCWARDEN MESSAGES (generated from kcwarden messages; keep verbatim)
const (
	// AccessTokenLifespanTooLong (High)
	kcRealmAccessTokenLifespanTooLongShort     = "Access token lifespan too long"
	kcRealmAccessTokenLifespanTooLongLong      = "Access tokens should have a short lifespan to minimize the impact of potential token compromise. The lifespan should be set to 10 minutes or less."
	kcRealmAccessTokenLifespanTooLongReference = ""

	// AdminEventsStoredWithoutExpiration (Low)
	kcRealmAdminEventsStoredWithoutExpirationShort     = "Admin events are stored without expiration"
	kcRealmAdminEventsStoredWithoutExpirationLong      = "The realm stores admin events, but no expiration is configured. Keycloak then keeps these events forever, which lets the admin event table grow indefinitely. This costs disk space, can degrade the performance of event queries, and slows down database dumps and restores. Additionally, admin events contain PII (such as IP addresses, user IDs and, if representations are included, user details) which is retained indefinitely and may violate data protection regulations like the GDPR. Configure an expiration for admin events. If events need to be retained permanently, e.g. for auditing or compliance reasons, they should be forwarded to and stored in an external third-party system (such as a SIEM or log management system) instead of the Keycloak database."
	kcRealmAdminEventsStoredWithoutExpirationReference = "https://www.keycloak.org/docs/latest/server_admin/#configuring-auditing-to-track-events"

	// KeycloakVersionShouldBeUpToDate (Medium)
	kcRealmKeycloakVersionShouldBeUpToDateShort     = "Keycloak version should be up-to-date"
	kcRealmKeycloakVersionShouldBeUpToDateLong      = "Only the latest version of Keycloak retrieves security fixes. The used version seems to be outdated and requires an update. Use a vulnerability scanner for a list of the actual vulnerabilities."
	kcRealmKeycloakVersionShouldBeUpToDateReference = ""

	// OfflineSessionMaxLifespanDisabled (Info)
	kcRealmOfflineSessionMaxLifespanDisabledShort     = "Offline session max lifespan disabled"
	kcRealmOfflineSessionMaxLifespanDisabledLong      = "The realm does not enforce a maximum lifespan for offline sessions. This means offline tokens can be renewed indefinitely as long as they are used within the idle timeout, effectively granting permanent access. In environments with upstream identity providers or strict session governance requirements, this undermines token revocation and session expiry controls."
	kcRealmOfflineSessionMaxLifespanDisabledReference = ""

	// PasswordHashingIterationsTooLow (High)
	kcRealmPasswordHashingIterationsTooLowShort     = "Password hashing iterations too low"
	kcRealmPasswordHashingIterationsTooLowLong      = "The number of iterations used for password hashing is too low, which makes password hashes more vulnerable to brute force attacks. The recommended minimum values are: pbkdf2-sha512: 210,000; pbkdf2-sha256: 600,000; pbkdf2: 1,300,000. This check is not applicable to argon2 algorithm."
	kcRealmPasswordHashingIterationsTooLowReference = "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"

	// PasswordPolicyMissing (High)
	kcRealmPasswordPolicyMissingShort     = "Password policy is missing"
	kcRealmPasswordPolicyMissingLong      = "No password policy has been defined. By default Keycloak does not enforce any password policy. This may lead to insecure passwords being used by users. Consider defining a password policy that enforces strong passwords."
	kcRealmPasswordPolicyMissingReference = "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls"

	// RealmBruteForceProtectionDisabled (Info)
	kcRealmBruteForceProtectionDisabledShort     = "Brute-force protection disabled"
	kcRealmBruteForceProtectionDisabledLong      = "The realm does not have brute-force protection enabled, meaning that is vulnerable to password guessing attacks."
	kcRealmBruteForceProtectionDisabledReference = ""

	// RealmEmailVerificationDisabled (Info)
	kcRealmEmailVerificationDisabledShort     = "Email verification disabled"
	kcRealmEmailVerificationDisabledLong      = "The realm does not have email verification enabled, meaning that email addresses of users haven't been verified using a double opt-in mechanism. Depending on the source of the addresses, they may not be trustworthy."
	kcRealmEmailVerificationDisabledReference = ""

	// RealmSelfRegistrationEnabled (Info)
	kcRealmSelfRegistrationEnabledShort     = "Self-Registration enabled"
	kcRealmSelfRegistrationEnabledLong      = "The realm supports self-registration, which means that anyone can register an account. In some cases, this may not be desired, hence kcwarden is flagging this behavior."
	kcRealmSelfRegistrationEnabledReference = ""

	// RefreshTokenReuseCountShouldBeZero (Medium)
	kcRealmRefreshTokenReuseCountShouldBeZeroShort     = "Refresh tokens MUST be invalidated after use"
	kcRealmRefreshTokenReuseCountShouldBeZeroLong      = "Refresh tokens allow a client to obtain a new access token. However, if they get leaked, it may allow an attacker to obtain a long-lived session. Thus, they MUST be rotated after use. In this case, the realm is configured to revoke refresh tokens after a set number of uses, but allows the token to be used more than once. This weakens the security of the setting. (Be advised that at the time of writing, revoking refresh tokens may have undesired results when more than one refresh token can be issued by the same client to the same user, for example in some methods of keeping keys in the frontend. Please consult the following Keycloak issue for more details: https://github.com/keycloak/keycloak/issues/14122)"
	kcRealmRefreshTokenReuseCountShouldBeZeroReference = "https://datatracker.ietf.org/doc/html/rfc9700#section-2.2.2"

	// RefreshTokensShouldBeRevokedAfterUse (Medium)
	kcRealmRefreshTokensShouldBeRevokedAfterUseShort     = "Refresh tokens MUST be invalidated after use"
	kcRealmRefreshTokensShouldBeRevokedAfterUseLong      = "Refresh tokens allow a client to obtain a new access token. However, if they get leaked, it may allow an attacker to obtain a long-lived session. Thus, they MUST be rotated after use. (Be advised that at the time of writing, revoking refresh tokens may have undesired results when more than one refresh token can be issued by the same client to the same user, for example in some methods of keeping keys in the frontend. Please consult the following Keycloak issue for more details: https://github.com/keycloak/keycloak/issues/14122)"
	kcRealmRefreshTokensShouldBeRevokedAfterUseReference = "https://datatracker.ietf.org/doc/html/rfc9700#section-2.2.2"

	// SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout (Medium)
	kcRealmSsoSessionIdleTimeoutExceedsClientSessionIdleTimeoutShort     = "SSO session idle timeout exceeds client session idle timeout"
	kcRealmSsoSessionIdleTimeoutExceedsClientSessionIdleTimeoutLong      = "The SSO session idle timeout is set to more than 60 minutes, but the client session idle timeout is either not configured (0) or is not shorter than the SSO session idle timeout, meaning clients inherit or exceed the long SSO session idle timeout. Setting a dedicated client session idle timeout that is shorter than the SSO session idle timeout limits how long individual client sessions remain valid, independently of the SSO session. Note that the effective idle timeout (client session idle timeout if set, otherwise SSO session idle timeout) also determines the lifetime of refresh tokens."
	kcRealmSsoSessionIdleTimeoutExceedsClientSessionIdleTimeoutReference = "https://www.keycloak.org/docs/latest/server_admin/#_timeouts"

	// UserEventsStoredWithoutExpiration (Low)
	kcRealmUserEventsStoredWithoutExpirationShort     = "User events are stored without expiration"
	kcRealmUserEventsStoredWithoutExpirationLong      = "The realm stores user events, but no expiration is configured. Keycloak then keeps these events forever, which lets the event table grow indefinitely. This costs disk space, can degrade the performance of event queries, and slows down database dumps and restores. Additionally, user events contain PII (such as IP addresses, user IDs, usernames or email addresses) which is retained indefinitely and may violate data protection regulations like the GDPR. Configure an expiration for user events. If events need to be retained permanently, e.g. for auditing or compliance reasons, they should be forwarded to and stored in an external third-party system (such as a SIEM or log management system) instead of the Keycloak database."
	kcRealmUserEventsStoredWithoutExpirationReference = "https://www.keycloak.org/docs/latest/server_admin/#configuring-auditing-to-track-events"
)

// END KCWARDEN MESSAGES

// realmAuditFindings runs every realm auditor. The order mirrors kcwarden's
// auditor collection order; Run() sorts the findings by severity afterwards.
func realmAuditFindings(export *Export, cfg *Config) []Finding {
	if export == nil || export.Realm == nil {
		return nil
	}
	realmName := RealmName(export)
	var out []Finding
	out = append(out, kcRealmAccessTokenLifespanFindings(export, cfg, realmName)...)
	out = append(out, kcRealmAdminEventsFindings(export, cfg, realmName)...)
	out = append(out, kcRealmKeycloakVersionFindings(export, cfg, realmName)...)
	out = append(out, kcRealmOfflineSessionFindings(export, cfg, realmName)...)
	out = append(out, kcRealmPasswordHashingIterationsFindings(export, cfg, realmName)...)
	out = append(out, kcRealmPasswordPolicyFindings(export, cfg, realmName)...)
	out = append(out, kcRealmBruteForceFindings(export, cfg, realmName)...)
	out = append(out, kcRealmEmailVerificationFindings(export, cfg, realmName)...)
	out = append(out, kcRealmSelfRegistrationFindings(export, cfg, realmName)...)
	out = append(out, kcRealmRefreshTokenReuseFindings(export, cfg, realmName)...)
	out = append(out, kcRealmRefreshTokenRevocationFindings(export, cfg, realmName)...)
	out = append(out, kcRealmSsoSessionIdleFindings(export, cfg, realmName)...)
	out = append(out, kcRealmUserEventsFindings(export, cfg, realmName)...)
	return out
}

// kcRealmAccessTokenLifespanFindings ports kcwarden's
// AccessTokenLifespanTooLong: access tokens should live at most 10 minutes.
// A lifespan of 0 means "unlimited" in Keycloak and is flagged as well.
func kcRealmAccessTokenLifespanFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "AccessTokenLifespanTooLong"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	lifespan := RealmInt(export, "accessTokenLifespan")
	if lifespan > 0 && lifespan <= kcRealmMaxAccessTokenLifespanSeconds {
		return nil
	}
	return []Finding{newFinding(auditor, model.High, "Realm", realmName,
		kcRealmAccessTokenLifespanTooLongShort,
		kcRealmAccessTokenLifespanTooLongLong,
		kcRealmAccessTokenLifespanTooLongReference,
		map[string]any{"realm_access_token_lifespan": lifespan})}
}

// kcRealmAdminEventsFindings ports kcwarden's
// AdminEventsStoredWithoutExpiration: admin events are enabled but never expire.
func kcRealmAdminEventsFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "AdminEventsStoredWithoutExpiration"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if !RealmBool(export, "adminEventsEnabled") {
		return nil
	}
	if kcRealmAttributeExpiration(export, "adminEventsExpiration") > 0 {
		return nil
	}
	return []Finding{newFinding(auditor, model.Low, "Realm", realmName,
		kcRealmAdminEventsStoredWithoutExpirationShort,
		kcRealmAdminEventsStoredWithoutExpirationLong,
		kcRealmAdminEventsStoredWithoutExpirationReference, nil)}
}

// kcRealmKeycloakVersionFindings ports kcwarden's
// KeycloakVersionShouldBeUpToDate. kcwarden compares the realm's
// keycloakVersion against the latest GitHub release; this offline port compares
// against kcRealmLatestKeycloakVersion (exact match, no semver comparison).
// RedHat builds are downgraded to Low because they usually receive backports.
func kcRealmKeycloakVersionFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "KeycloakVersionShouldBeUpToDate"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	current := RealmStr(export, "keycloakVersion")
	if current == "" {
		// Without version information the comparison would be meaningless.
		return nil
	}
	latest := kcRealmLatestKeycloakVersion
	if current == latest {
		return nil
	}
	severity := model.Medium
	long := kcRealmKeycloakVersionShouldBeUpToDateLong
	if strings.Contains(current, "redhat") {
		severity = model.Low
		long += " This might be false-positive since a RedHat version of Keycloak is used that might have received backports."
	}
	latestDetail := latest
	if latest == "" {
		latestDetail = "Could not be determined."
	}
	return []Finding{newFinding(auditor, severity, "Realm", realmName,
		kcRealmKeycloakVersionShouldBeUpToDateShort, long,
		kcRealmKeycloakVersionShouldBeUpToDateReference,
		map[string]any{
			"current_version": current,
			"latest_version":  latestDetail,
		})}
}

// kcRealmOfflineSessionFindings ports kcwarden's
// OfflineSessionMaxLifespanDisabled: offline sessions are not capped.
func kcRealmOfflineSessionFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "OfflineSessionMaxLifespanDisabled"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if RealmBool(export, "offlineSessionMaxLifespanEnabled") {
		return nil
	}
	return []Finding{newFinding(auditor, model.Info, "Realm", realmName,
		kcRealmOfflineSessionMaxLifespanDisabledShort,
		kcRealmOfflineSessionMaxLifespanDisabledLong,
		kcRealmOfflineSessionMaxLifespanDisabledReference, nil)}
}

// kcRealmPasswordHashingIterationsFindings ports kcwarden's
// PasswordHashingIterationsTooLow. Iterations are only flagged when the realm
// explicitly configures them; argon2 is exempt and unknown algorithms are
// ignored.
func kcRealmPasswordHashingIterationsFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "PasswordHashingIterationsTooLow"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	algorithm := kcRealmPasswordHashAlgorithm(export)
	if strings.Contains(strings.ToLower(algorithm), "argon2") {
		return nil
	}
	iterations, hasIterations := kcRealmPasswordHashIterations(export)
	if !hasIterations {
		return nil
	}
	minimum := kcRealmMinimumHashIterations(algorithm)
	if minimum == 0 || iterations >= minimum {
		return nil
	}
	return []Finding{newFinding(auditor, model.High, "Realm", realmName,
		kcRealmPasswordHashingIterationsTooLowShort,
		kcRealmPasswordHashingIterationsTooLowLong,
		kcRealmPasswordHashingIterationsTooLowReference,
		map[string]any{
			"algorithm":                      algorithm,
			"current_iterations":             iterations,
			"minimum_recommended_iterations": minimum,
		})}
}

// kcRealmPasswordPolicyFindings ports kcwarden's PasswordPolicyMissing.
func kcRealmPasswordPolicyFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "PasswordPolicyMissing"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if RealmStr(export, "passwordPolicy") != "" {
		return nil
	}
	return []Finding{newFinding(auditor, model.High, "Realm", realmName,
		kcRealmPasswordPolicyMissingShort,
		kcRealmPasswordPolicyMissingLong,
		kcRealmPasswordPolicyMissingReference, nil)}
}

// kcRealmBruteForceFindings ports kcwarden's
// RealmBruteForceProtectionDisabled.
func kcRealmBruteForceFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "RealmBruteForceProtectionDisabled"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if RealmBool(export, "bruteForceProtected") {
		return nil
	}
	return []Finding{newFinding(auditor, model.Info, "Realm", realmName,
		kcRealmBruteForceProtectionDisabledShort,
		kcRealmBruteForceProtectionDisabledLong,
		kcRealmBruteForceProtectionDisabledReference, nil)}
}

// kcRealmEmailVerificationFindings ports kcwarden's
// RealmEmailVerificationDisabled.
func kcRealmEmailVerificationFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "RealmEmailVerificationDisabled"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if RealmBool(export, "verifyEmail") {
		return nil
	}
	return []Finding{newFinding(auditor, model.Info, "Realm", realmName,
		kcRealmEmailVerificationDisabledShort,
		kcRealmEmailVerificationDisabledLong,
		kcRealmEmailVerificationDisabledReference, nil)}
}

// kcRealmSelfRegistrationFindings ports kcwarden's
// RealmSelfRegistrationEnabled.
func kcRealmSelfRegistrationFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "RealmSelfRegistrationEnabled"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if !RealmBool(export, "registrationAllowed") {
		return nil
	}
	return []Finding{newFinding(auditor, model.Info, "Realm", realmName,
		kcRealmSelfRegistrationEnabledShort,
		kcRealmSelfRegistrationEnabledLong,
		kcRealmSelfRegistrationEnabledReference, nil)}
}

// kcRealmRefreshTokenReuseFindings ports kcwarden's
// RefreshTokenReuseCountShouldBeZero: refresh token revocation is enabled, but a
// token may be reused before it is revoked.
func kcRealmRefreshTokenReuseFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "RefreshTokenReuseCountShouldBeZero"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if !RealmBool(export, "revokeRefreshToken") {
		return nil
	}
	if RealmInt(export, "refreshTokenMaxReuse") <= 0 {
		return nil
	}
	return []Finding{newFinding(auditor, model.Medium, "Realm", realmName,
		kcRealmRefreshTokenReuseCountShouldBeZeroShort,
		kcRealmRefreshTokenReuseCountShouldBeZeroLong,
		kcRealmRefreshTokenReuseCountShouldBeZeroReference, nil)}
}

// kcRealmRefreshTokenRevocationFindings ports kcwarden's
// RefreshTokensShouldBeRevokedAfterUse: token revocation after use is disabled.
func kcRealmRefreshTokenRevocationFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "RefreshTokensShouldBeRevokedAfterUse"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if RealmBool(export, "revokeRefreshToken") {
		return nil
	}
	return []Finding{newFinding(auditor, model.Medium, "Realm", realmName,
		kcRealmRefreshTokensShouldBeRevokedAfterUseShort,
		kcRealmRefreshTokensShouldBeRevokedAfterUseLong,
		kcRealmRefreshTokensShouldBeRevokedAfterUseReference, nil)}
}

// kcRealmSsoSessionIdleFindings ports kcwarden's
// SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout. A long SSO session idle
// timeout is only acceptable when a shorter client session idle timeout caps it.
// The severity escalates with the configured SSO idle timeout.
func kcRealmSsoSessionIdleFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	ssoIdle := RealmInt(export, "ssoSessionIdleTimeout")
	clientIdle := RealmInt(export, "clientSessionIdleTimeout")
	if ssoIdle <= kcRealmMaxSsoSessionIdleTimeoutSeconds {
		return nil
	}
	if clientIdle != 0 && clientIdle < ssoIdle {
		return nil
	}
	severity := model.Medium
	switch {
	case ssoIdle >= kcRealmSsoSessionIdleTimeoutCriticalSeconds:
		severity = model.Critical
	case ssoIdle >= kcRealmSsoSessionIdleTimeoutHighSeconds:
		severity = model.High
	}
	return []Finding{newFinding(auditor, severity, "Realm", realmName,
		kcRealmSsoSessionIdleTimeoutExceedsClientSessionIdleTimeoutShort,
		kcRealmSsoSessionIdleTimeoutExceedsClientSessionIdleTimeoutLong,
		kcRealmSsoSessionIdleTimeoutExceedsClientSessionIdleTimeoutReference,
		map[string]any{
			"sso_session_idle_timeout":    ssoIdle,
			"client_session_idle_timeout": clientIdle,
		})}
}

// kcRealmUserEventsFindings ports kcwarden's
// UserEventsStoredWithoutExpiration: user events are enabled but never expire.
func kcRealmUserEventsFindings(export *Export, cfg *Config, realmName string) []Finding {
	const auditor = "UserEventsStoredWithoutExpiration"
	if cfg.Ignored(auditor, realmName) {
		return nil
	}
	if !RealmBool(export, "eventsEnabled") {
		return nil
	}
	if kcRealmExpirationFromValue(export.Realm["eventsExpiration"]) > 0 {
		return nil
	}
	return []Finding{newFinding(auditor, model.Low, "Realm", realmName,
		kcRealmUserEventsStoredWithoutExpirationShort,
		kcRealmUserEventsStoredWithoutExpirationLong,
		kcRealmUserEventsStoredWithoutExpirationReference, nil)}
}

// kcRealmPasswordPolicy parses the realm password policy string into its
// options. Entries look like "length(12)", "hashIterations(600000)" or, in the
// alternative syntax, "hashAlgorithm:pbkdf2-sha256"; flags without a value are
// stored as "enabled". This mirrors Realm._interpret_password_policy.
func kcRealmPasswordPolicy(export *Export) map[string]string {
	policy := map[string]string{}
	if export == nil || export.Realm == nil {
		return policy
	}
	raw := RealmStr(export, "passwordPolicy")
	if raw == "" {
		return policy
	}
	for _, entry := range strings.Split(raw, " and ") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		switch {
		case strings.Contains(entry, "(") && strings.Contains(entry, ")"):
			open := strings.Index(entry, "(")
			key := strings.TrimSpace(entry[:open])
			value := strings.TrimRight(entry[open+1:], ")")
			policy[key] = strings.TrimSpace(value)
		case strings.Contains(entry, ":"):
			key, value, _ := strings.Cut(entry, ":")
			policy[strings.TrimSpace(key)] = strings.TrimSpace(value)
		default:
			policy[entry] = "enabled"
		}
	}
	return policy
}

// kcRealmPasswordHashAlgorithm returns the effective password hash algorithm:
// the password policy value, then the realm-level passwordHashAlgorithm, then
// Keycloak's default (pbkdf2).
func kcRealmPasswordHashAlgorithm(export *Export) string {
	policy := kcRealmPasswordPolicy(export)
	if algorithm, ok := policy["hashAlgorithm"]; ok {
		return algorithm
	}
	if algorithm := RealmStr(export, "passwordHashAlgorithm"); algorithm != "" {
		return algorithm
	}
	return "pbkdf2"
}

// kcRealmPasswordHashIterations returns the explicitly configured number of
// password hashing iterations, if any.
func kcRealmPasswordHashIterations(export *Export) (int, bool) {
	policy := kcRealmPasswordPolicy(export)
	if raw, ok := policy["hashIterations"]; ok {
		return kcRealmParseInt(raw)
	}
	if export == nil || export.Realm == nil {
		return 0, false
	}
	if _, ok := export.Realm["passwordHashIterations"]; ok {
		return kcRealmParseInt(export.Realm["passwordHashIterations"])
	}
	return 0, false
}

// kcRealmMinimumHashIterations returns the OWASP-recommended minimum iteration
// count for the given PBKDF2 variant, or 0 for algorithms that are not checked.
func kcRealmMinimumHashIterations(algorithm string) int {
	lower := strings.ToLower(algorithm)
	// Order matters: the SHA-specific variants also contain "pbkdf2".
	minimums := []struct {
		name string
		min  int
	}{
		{"pbkdf2-sha512", 210000},
		{"pbkdf2-sha256", 600000},
		{"pbkdf2", 1300000},
	}
	for _, candidate := range minimums {
		if strings.Contains(lower, candidate.name) {
			return candidate.min
		}
	}
	return 0
}

// kcRealmAttributeExpiration returns an integer realm attribute that stores a
// lifetime in seconds (for example adminEventsExpiration). The raw attribute
// value is parsed so that both string and numeric JSON representations work.
// Missing, empty or non-numeric attributes mean "no expiration" (0).
func kcRealmAttributeExpiration(export *Export, key string) int {
	if export == nil || export.Realm == nil {
		return 0
	}
	attributes := Obj(export.Realm, "attributes")
	if attributes == nil {
		return 0
	}
	return kcRealmExpirationFromValue(attributes[key])
}

// kcRealmExpirationFromValue parses an expiration value that may be an int or a
// string. Anything missing or non-numeric means "no expiration" (0).
func kcRealmExpirationFromValue(value any) int {
	n, ok := kcRealmParseInt(value)
	if !ok {
		return 0
	}
	return n
}

// kcRealmParseInt parses an integer from the dynamic JSON representation.
func kcRealmParseInt(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return int(n), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
