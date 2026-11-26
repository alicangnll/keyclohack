package kcwarden

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

type kcClientAuditorDef struct {
	Class     string
	Severity  model.Severity
	Short     string
	Long      string
	Reference string
}

func (d kcClientAuditorDef) finding(client map[string]any, details map[string]any) Finding {
	return newFinding(d.Class, d.Severity, "Client", ClientID(client), d.Short, d.Long, d.Reference, details)
}

var (
	kcClientAuditorClientAccessTokenLifespanTooLong = kcClientAuditorDef{
		Class:     "ClientAccessTokenLifespanTooLong",
		Severity:  model.High,
		Short:     "Access token lifespan override too long",
		Long:      "Client-specific token lifespan overrides should be short to minimize the potential impact of token compromise. Consider removing the client-specific override or reducing it to 10 minutes or less.",
		Reference: "",
	}
	kcClientAuditorClientAuthenticationViaMTLSOrJWTRecommended = kcClientAuditorDef{
		Class:     "ClientAuthenticationViaMTLSOrJWTRecommended",
		Severity:  model.Info,
		Short:     "Client Authentication via Federated JWT, mTLS, or Signed JWT is Recommended",
		Long:      "Confidential Clients need to authenticate to Keycloak to use its features. By default, it uses a shared client secret. It is RECOMMENDED to use Federated JWT, mTLS, or signed JWTs instead, if possible. For details, see the Keycloak documentation: https://www.keycloak.org/docs/latest/server_admin/#_client-credentials",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.5",
	}
	kcClientAuditorClientHasErroneouslyConfiguredWildcardURI = kcClientAuditorDef{
		Class:     "ClientHasErroneouslyConfiguredWildcardURI",
		Severity:  model.Critical,
		Short:     "Erroneously configured redirect URI allows arbitrary domains for redirects",
		Long:      "Authorization responses contain sensitive data, like the OAuth Response Code, which should not be exposed. Keycloak requires specifying an allowed set of redirect URIs. In this case, a redirect URI was specified that is almost certainly incorrect, as the domain name contains a wildcard in the domain name part (i.e., https://example.com*). This allows arbitrary domains to be specified as a redirect URI as long as they begin with the specified part of the redirect URI, e.g. example.com.attacker.tk. The wildcard should almost certainly be placed behind a slash to make it part of the Path (e.g., https://example.com/*).",
		Reference: "",
	}
	kcClientAuditorClientHasNoRedirectUris = kcClientAuditorDef{
		Class:     "ClientHasNoRedirectUris",
		Severity:  model.Medium,
		Short:     "Missing client redirect URIs can cause unexpected behavior",
		Long:      "The list of allowed redirect URIs is unexpectedly empty. Using Keycloak's administration UI, this is not even possible to set (only via direct admin API calls). Keycloak will throw an error when trying to authenticate with this client using the Standard or Implicit flows.",
		Reference: "",
	}
	kcClientAuditorClientHasUndefinedBaseDomainAndSchema = kcClientAuditorDef{
		Class:     "ClientHasUndefinedBaseDomainAndSchema",
		Severity:  model.Info,
		Short:     "Client redirect URL scheme undefined, cannot be audited",
		Long:      "Authorization responses contain sensitive data, like the OAuth Response Code, which should not be exposed. Therefore, the redirect_uri MUST be set to a HTTPS URI or (for native apps) a localhost address. For this client, this rule could not be validated, as the redirect URI combined with the root URL is insufficient to determine the used scheme. In most cases, this means that no clear redirect URI is defined. To remediate, define a fully qualified domain name including scheme (e.g. 'https://example.com/login') for either the client root URL or the redirect URI(s).",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.6",
	}
	kcClientAuditorClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri = kcClientAuditorDef{
		Class:     "ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri",
		Severity:  model.Info,
		Short:     "Client post-logout redirect URI scheme undefined, cannot be audited",
		Long:      "After an RP-initiated logout, the OpenID Provider redirects the user back to the Relying Party using a URI from the client's registered post_logout_redirect_uris. According to the OIDC RP-Initiated Logout specification, these URIs should use the HTTPS scheme and must not contain a fragment component. For this client, the scheme of a post-logout redirect URI could not be determined, because the URI combined with the client's root URL does not resolve to a fully qualified address. An unresolvable URI cannot be safely used for post-logout redirection and will silently fail. To remediate, define a fully qualified URI including scheme (e.g. 'https://example.com/logout') for the post_logout_redirect_uris or the client root URL.",
		Reference: "https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout",
	}
	kcClientAuditorClientMustNotUseGlobalWildcardURI = kcClientAuditorDef{
		Class:     "ClientMustNotUseGlobalWildcardURI",
		Severity:  model.Critical,
		Short:     "Erroneously configured redirect URI allows any URIs for redirects",
		Long:      "Authorization responses contain sensitive data, like the OAuth Response Code, which should not be exposed. Keycloak requires specifying an allowed set of redirect URIs. In this case, a redirect URI was set to a global wildcard (*). This allows arbitrary URIs to be specified as a redirect URI without any requirements. This should be set to a specific path or at least to a specific as possible wildcard URI.",
		Reference: "",
	}
	kcClientAuditorClientMustNotUseUnencryptedNonlocalRedirectUri = kcClientAuditorDef{
		Class:     "ClientMustNotUseUnencryptedNonlocalRedirectUri",
		Severity:  model.Medium,
		Short:     "Authorization Responses MUST NOT be transmitted via unencrypted connections",
		Long:      "Authorization responses contain sensitive data, like the OAuth Response Code, which should not be exposed. Therefore, the redirect_uri MUST be set to a HTTPS URI or (for native apps) a localhost address.",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.6",
	}
	kcClientAuditorClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong = kcClientAuditorDef{
		Class:     "ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong",
		Severity:  model.Medium,
		Short:     "Client inherits long SSO session idle timeout without a client-specific override",
		Long:      "The realm SSO session idle timeout exceeds 60 minutes and no realm-level client session idle timeout is configured, meaning all clients inherit the long SSO session idle timeout by default. This client does not define its own session idle timeout override, so its sessions \u2014 and the associated refresh tokens \u2014 remain valid for the full SSO session idle timeout duration. Consider setting a dedicated client session idle timeout on this client to limit session and refresh token validity independently of the SSO session.",
		Reference: "https://www.keycloak.org/docs/latest/server_admin/#_timeouts",
	}
	kcClientAuditorClientShouldDisableImplicitGrantFlow = kcClientAuditorDef{
		Class:     "ClientShouldDisableImplicitGrantFlow",
		Severity:  model.Medium,
		Short:     "The 'implicit grant' flow SHOULD NOT be used",
		Long:      "The implicit grant flow exposes the access token in the URL, which can lead to access token leakage or replay vulnerabilities. The 'Authorization Code' flow (called 'Standard Flow' in Keycloak) should be used, and the implicit flow disabled in Keycloak.",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.2",
	}
	kcClientAuditorClientShouldNotUseWildcardRedirectURI = kcClientAuditorDef{
		Class:     "ClientShouldNotUseWildcardRedirectURI",
		Severity:  model.Info,
		Short:     "Clients should not use wildcard redirect URIs",
		Long:      "Authorization responses contain sensitive data, like the OAuth Response Code, which should not be exposed. Therefore, the redirect_uri should not be set with a wildcard, if possible. If a wildcard is required, it should still be as specific as possible.",
		Reference: "",
	}
	kcClientAuditorClientUsesCustomRedirectUriScheme = kcClientAuditorDef{
		Class:     "ClientUsesCustomRedirectUriScheme",
		Severity:  model.Info,
		Short:     "Client redirect URL scheme uses custom protocol",
		Long:      "Authorization responses contain sensitive data, like the OAuth Response Code, which should not be exposed. This client uses a custom protocol (i.e., not http:// or https://), which should be closely inspected. Note that the use of custom protocols can pose a security risk when used to connect to a mobile app on a smartphone. See the online documentation for more information.",
		Reference: "",
	}
	kcClientAuditorClientWebOriginsMustBeValid = kcClientAuditorDef{
		Class:     "ClientWebOriginsMustBeValid",
		Severity:  model.Info,
		Short:     "Client has an invalid webOrigins entry",
		Long:      "The webOrigins setting controls which origins are allowed for CORS requests. Each entry must be a valid origin of the form scheme://host or scheme://host:port, without a path, query string, or fragment. Invalid entries are silently ignored by Keycloak, which may lead to unexpected CORS behaviour.",
		Reference: "https://datatracker.ietf.org/doc/html/rfc6454#section-3.2",
	}
	kcClientAuditorClientWebOriginsMustNotUseWildcard = kcClientAuditorDef{
		Class:     "ClientWebOriginsMustNotUseWildcard",
		Severity:  model.Medium,
		Short:     "Client allows all origins for CORS requests via wildcard",
		Long:      "The webOrigins setting controls which origins are permitted to make CORS requests to this client. Setting it to '*' allows any origin to send cross-origin requests, bypassing the browser's same-origin policy. This can expose the client's endpoints to cross-site request forgery and data exfiltration from malicious websites. Instead, explicitly list only the origins that are legitimately allowed to interact with this client.",
		Reference: "https://datatracker.ietf.org/doc/html/rfc6454#section-3.2",
	}
	kcClientAuditorClientWithDefaultOfflineAccessScope = kcClientAuditorDef{
		Class:     "ClientWithDefaultOfflineAccessScope",
		Severity:  model.Medium,
		Short:     "Client has offline_access scope by default",
		Long:      "The 'offline_access' scope of Keycloak enables the use of offline tokens, which are a more powerful and long-lives version of refresh tokens. Having an offline token allows a user to keep a login session for a long time (depending on the server configuration - often half a year or longer). They are generally used for native applications (e.g., mobile apps) or server-to-server connections that need to be able to access a users' account while the user is not present. Other clients should not use this feature, as it is unnecessary, and because leaking an offline token to an attacker can allow them to gain long-term access to a users' account. Please check if this client really requires the use of offline tokens, and remove the scope, disable refresh tokens for this client, or add the client to the list of allowed clients in the kcwarden configuration to silence this warning.",
		Reference: "",
	}
	kcClientAuditorClientWithFullScopeAllowed = kcClientAuditorDef{
		Class:     "ClientWithFullScopeAllowed",
		Severity:  model.Info,
		Short:     "Client has 'full scope allowed' set",
		Long:      "Keycloak scopes control what information and roles are added to an access token. Generally, access tokens should be 'least privilege', meaning that they only contain the roles and information that are actually required to achieve the task. If the 'Full scope allowed' option is set on a client, it ignores the configured scopes, and simply adds all roles that the user or service account has to the token, as if all scopes were selected. This leads to overprivileged tokens.",
		Reference: "",
	}
	kcClientAuditorClientWithOptionalOfflineAccessScope = kcClientAuditorDef{
		Class:     "ClientWithOptionalOfflineAccessScope",
		Severity:  model.Medium,
		Short:     "Client has offline_access scope as optional scope",
		Long:      "The 'offline_access' scope of Keycloak enables the use of offline tokens, which are a more powerful and long-lives version of refresh tokens. Having an offline token allows a user to keep a login session for a long time (depending on the server configuration - often half a year or longer). They are generally used for native applications (e.g., mobile apps) or server-to-server connections that need to be able to access a users' account while the user is not present. Other clients should not use this feature, as it is unnecessary, and because leaking an offline token to an attacker can allow them to gain long-term access to a users' account. Please check if this client really requires the use of offline tokens, and remove the scope, disable refresh tokens for this client, or add the client to the list of allowed clients in the kcwarden configuration to silence this warning.",
		Reference: "",
	}
	kcClientAuditorClientWithServiceAccountAndOtherFlowEnabled = kcClientAuditorDef{
		Class:     "ClientWithServiceAccountAndOtherFlowEnabled",
		Severity:  model.Info,
		Short:     "Confidential Client with Service Accounts and other flow enabled",
		Long:      "Often, confidential clients that have service accounts associated with them are exclusively used for their service account. In these cases, any additional methods (standard flow, implicit flow, ...) can be disabled as a matter of general hygiene. If you are using both features of the client, feel free to ignore this finding.",
		Reference: "",
	}
	kcClientAuditorConfidentialClientShouldDisableDirectAccessGrants = kcClientAuditorDef{
		Class:     "ConfidentialClientShouldDisableDirectAccessGrants",
		Severity:  model.Medium,
		Short:     "The 'direct access grant' flow MUST NOT be used",
		Long:      "The resource owner password credentials grant (called 'direct access grant' in Keycloak) requires the client to submit username and password of the authenticating user. This greatly increases the attack surface for the credentials, as they are exposed outside of Keycloak. Additionally, it is generally incompatible with two-factor-authentication methods like WebAuthN or SMS tokens. This flow MUST NOT be used, and should be disabled on all clients. While it is less dangerous in the case of confidential clients like this one, as using the client requires knowledge of the client secret, the same recommendation still applies. (Some systems use the direct access grant flow to obtain tokens for technical users. In this case, please note that using technical users is strongly discouraged in favor of the 'service accounts' feature of Keycloak.)",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.4",
	}
	kcClientAuditorConfidentialClientShouldEnforcePKCE = kcClientAuditorDef{
		Class:     "ConfidentialClientShouldEnforcePKCE",
		Severity:  model.Medium,
		Short:     "Confidential Clients should use and enforce PKCE",
		Long:      "It is RECOMMENDED that Confidential Clients using the Authorization Code Grant flow (called 'standard flow' in Keycloak) use PKCE when using the Authorization Code Flow. Otherwise, they may be vulnerable to authorization code injection, Cross-Site Request Forgery (CSRF), or other attacks. PKCE should also be enforced in the Keycloak client settings by setting the PKCE Code Challenge Method to 'S256'. Other methods are less secure. Alternatively, the client MAY use the nonce parameter and respective claim, as described in section 4.5.3.2 of the linked reference.",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.1",
	}
	kcClientAuditorPublicClientShouldDisableDirectAccessGrants = kcClientAuditorDef{
		Class:     "PublicClientShouldDisableDirectAccessGrants",
		Severity:  model.High,
		Short:     "The 'direct access grant' flow MUST NOT be used, particularly not by public clients",
		Long:      "The resource owner password credentials grant (called 'direct access grant' in Keycloak) requires the client to submit username and password of the authenticating user. This greatly increases the attack surface for the credentials, as they are exposed outside of Keycloak. Additionally, it is generally incompatible with two-factor-authentication methods like WebAuthN or SMS tokens. This flow MUST NOT be used, and should be disabled on all clients. This is especially important on public clients like this one, as they allow anyone to authenticate using Direct Access Grants, not just the rightful user of the client, as in the case of confidential clients. (Some systems use the direct access grant flow to obtain tokens for technical users. In this case, please note that using technical users is strongly discouraged in favor of the 'service accounts' feature of Keycloak.)",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.4",
	}
	kcClientAuditorPublicClientsMustEnforcePKCE = kcClientAuditorDef{
		Class:     "PublicClientsMustEnforcePKCE",
		Severity:  model.High,
		Short:     "Public Clients MUST use and enforce PKCE",
		Long:      "Public Clients using the Authorization Code Grant flow (called 'standard flow' in Keycloak) MUST use PKCE when using the Authorization Code Flow. Otherwise, they may be vulnerable to authorization code injection, Cross-Site Request Forgery (CSRF), or other attacks. PKCE must also be enforced in the Keycloak client settings by setting the PKCE Code Challenge Method to 'S256'. Other methods are less secure.",
		Reference: "https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.1",
	}
	kcClientAuditorSamlClientHasErroneouslyConfiguredWildcardURI = kcClientAuditorDef{
		Class:     "SamlClientHasErroneouslyConfiguredWildcardURI",
		Severity:  model.Critical,
		Short:     "Erroneously configured redirect URI allows arbitrary domains for redirects",
		Long:      "The client has a SAML Assertion Consumer Service (ACS) URL where the wildcard appears in the domain part of the URI (e.g., https://example.com*) rather than after a path delimiter (e.g., https://example.com/*). This is almost certainly a misconfiguration. Keycloak uses the configured ACS URLs as an allowlist to validate where SAML assertions may be sent. A wildcard in the domain position allows any domain that begins with the specified prefix to match (e.g., https://example.com.attacker.tk), enabling an attacker to redirect SAML assertions to an arbitrary server and steal the victim's session.",
		Reference: "",
	}
	kcClientAuditorSamlClientShouldNotUseWildcardRedirectURI = kcClientAuditorDef{
		Class:     "SamlClientShouldNotUseWildcardRedirectURI",
		Severity:  model.Medium,
		Short:     "Client allows wildcard redirect URIs",
		Long:      "The client configuration contains a wildcard (*) at the end of a Redirect URI. This allows open redirects to subdirectories, potentially leading to token theft.",
		Reference: "",
	}
	kcClientAuditorSamlClientWithAssertionSignatureDisabled = kcClientAuditorDef{
		Class:     "SamlClientWithAssertionSignatureDisabled",
		Severity:  model.High,
		Short:     "SAML Assertion block is not signed",
		Long:      "Keycloak issues tokens without signing the Assertion block. This allows attackers to modify the NameID (username) or Roles in the XML to commit Token Forgery.",
		Reference: "",
	}
	kcClientAuditorSamlClientWithClientSignatureDisabled = kcClientAuditorDef{
		Class:     "SamlClientWithClientSignatureDisabled",
		Severity:  model.High,
		Short:     "SAML Client AuthnRequest signature not required",
		Long:      "Keycloak is configured not to verify the digital signature of the AuthnRequest sent by the Service Provider. This risks AuthnRequest Spoofing and Login CSRF.",
		Reference: "",
	}
	kcClientAuditorSamlClientWithEncryptionDisabled = kcClientAuditorDef{
		Class:     "SamlClientWithEncryptionDisabled",
		Severity:  model.Medium,
		Short:     "SAML Assertion encryption is disabled",
		Long:      "The SAML Assertion is sent in cleartext (Base64 encoded only). This allows intermediaries to read PII.",
		Reference: "",
	}
	kcClientAuditorSamlClientWithWeakSignatureAlgorithm = kcClientAuditorDef{
		Class:     "SamlClientWithWeakSignatureAlgorithm",
		Severity:  model.Medium,
		Short:     "Weak SAML Signature Algorithm detected",
		Long:      "The client is configured to use RSA_SHA1 or DSA_SHA1. These algorithms are considered weak and vulnerable to collision attacks.",
		Reference: "",
	}
	kcClientAuditorSamlClientWithoutOneTimeUseCondition = kcClientAuditorDef{
		Class:     "SamlClientWithoutOneTimeUseCondition",
		Severity:  model.Medium,
		Short:     "SAML OneTimeUse condition not enabled",
		Long:      "Keycloak is not configured to add the <OneTimeUse> condition to SAML Assertions. This increases the risk of Replay Attacks if the Service Provider does not strictly track Assertion IDs.",
		Reference: "",
	}
	kcClientAuditorUsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous = kcClientAuditorDef{
		Class:     "UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous",
		Severity:  model.High,
		Short:     "Client uses user attributes, but server does not have User Profiles feature enabled",
		Long:      "Keycloak allows assigning attributes to users. In addition to the default attributes (like name, email, phone number, etc.) you can also add custom attributes. By default, any user is allowed to edit their own attributes when signing up or accessing the default user console. This means that you MUST NOT store sensitive information in the attributes that you rely on in other systems (e.g., a customer number that is used to link their Keycloak account to a customer database). You can prevent the user from editing their own attributes using the User Profiles feature of Keycloak and defining a policy that controls who is allowed to edit specific attributes. See the linked documentation for details. Note that this auditor might generate false-positives when the attribute is imported via LDAP user federation and set to read-only there.",
		Reference: "https://www.keycloak.org/docs/latest/server_admin/#user-profile",
	}
)

const (
	// kcClientMaxAccessTokenLifespanSeconds mirrors MAX_ACCESS_TOKEN_LIFESPAN_SECONDS.
	kcClientMaxAccessTokenLifespanSeconds = 600
	// kcClientMaxSSOSessionIdleTimeoutSeconds mirrors MAX_SSO_SESSION_IDLE_TIMEOUT_SECONDS.
	kcClientMaxSSOSessionIdleTimeoutSeconds = 3600
)

var (
	// kcClientStrongAuthMethods mirrors STRONG_AUTH_METHODS.
	kcClientStrongAuthMethods = map[string]struct{}{
		"federated-jwt":     {},
		"client-jwt":        {},
		"client-secret-jwt": {},
		"client-x509":       {},
	}
	// kcClientWeakSAMLSignatureAlgorithms mirrors SamlClientWithWeakSignatureAlgorithm.WEAK_ALGORITHMS.
	kcClientWeakSAMLSignatureAlgorithms = []string{"RSA_SHA1", "DSA_SHA1"}
	// kcClientDefaultUserAttributes mirrors the scope auditor's DEFAULT_ATTRIBUTES.
	kcClientDefaultUserAttributes = map[string]struct{}{
		"firstName": {}, "nickname": {}, "zoneinfo": {}, "lastName": {},
		"username": {}, "middleName": {}, "picture": {}, "birthdate": {},
		"locale": {}, "website": {}, "gender": {}, "updatedAt": {},
		"profile": {}, "phoneNumber": {}, "phoneNumberVerified": {},
		"mobile_number": {}, "email": {}, "emailVerified": {},
	}
)

// kcClientMethodNames lists the auditors that exclude the built-in broker and
// realm-management clients (kcwarden issue #27).
func kcClientIsBrokerOrRealmManagement(client map[string]any) bool {
	id := ClientID(client)
	return id == "broker" || id == "realm-management"
}

func kcClientStringList(client map[string]any, key string) []string {
	list := Strs(client, key)
	if list == nil {
		return []string{}
	}
	return list
}

func kcClientContains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// kcClientAttrRaw returns the raw value of a client attribute and whether it is present.
func kcClientAttrRaw(client map[string]any, key string) (any, bool) {
	attrs := Obj(client, "attributes")
	if attrs == nil {
		return nil, false
	}
	value, ok := attrs[key]
	return value, ok
}

// kcClientAttrEquals mirrors a Python "attributes.get(key, default) == want"
// comparison, including the fact that non-string values never compare equal.
func kcClientAttrEquals(client map[string]any, key, want, def string) bool {
	value, ok := kcClientAttrRaw(client, key)
	if !ok {
		return def == want
	}
	s, ok := value.(string)
	return ok && s == want
}

// kcClientAttrString mirrors a Python "attributes.get(key, default)" read that
// is only used for string comparisons.
func kcClientAttrString(client map[string]any, key, def string) string {
	value, ok := kcClientAttrRaw(client, key)
	if !ok {
		return def
	}
	s, ok := value.(string)
	if !ok {
		return def
	}
	return s
}

// kcClientIntAttr mirrors Python int(attributes.get(key)) with the caller
// treating a missing or unparsable value as "not set".
func kcClientIntAttr(client map[string]any, key string) (int, bool) {
	value, ok := kcClientAttrRaw(client, key)
	if !ok {
		return 0, false
	}
	switch v := value.(type) {
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, false
		}
		return n, true
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	default:
		return 0, false
	}
}

// kcClientHasDeviceAuthorizationGrant mirrors
// Client.has_device_authorization_grant_flow_enabled: only the exact string
// "true" enables the flow.
func kcClientHasDeviceAuthorizationGrant(client map[string]any) bool {
	return kcClientAttrEquals(client, "oauth2.device.authorization.grant.enabled", "true", "false")
}

// kcClientAllowsUserAuthentication mirrors Client.allows_user_authentication.
func kcClientAllowsUserAuthentication(client map[string]any) bool {
	return kcClientHasDeviceAuthorizationGrant(client) ||
		HasDirectAccessGrants(client) ||
		HasStandardFlow(client) ||
		HasImplicitFlow(client)
}

// kcClientUseRefreshTokens mirrors Client.use_refresh_tokens: exact "true"
// comparison with a default of true when the attribute is absent.
func kcClientUseRefreshTokens(client map[string]any) bool {
	return kcClientAttrEquals(client, "use.refresh.tokens", "true", "true")
}

// kcClientPKCEEnforced reports whether the client pins PKCE to S256.
func kcClientPKCEEnforced(client map[string]any) bool {
	return kcClientAttrEquals(client, "pkce.code.challenge.method", "S256", "")
}

func kcClientSAMLAspect(client map[string]any, key string) bool {
	return kcClientAttrEquals(client, key, "true", "false")
}

func kcClientHasStandardOrImplicitFlow(client map[string]any) bool {
	return HasStandardFlow(client) || HasImplicitFlow(client)
}

// kcClientURLParts is the subset of Python 3.12 urllib.parse.urlsplit output
// needed to reimplement kcwarden's URL based checks.
type kcClientURLParts struct {
	Scheme   string
	Netloc   string
	Path     string
	Query    string
	Fragment string
}

func kcClientSchemeChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= 'A' && c <= 'Z':
		return true
	case c >= '0' && c <= '9':
		return true
	case c == '+' || c == '-' || c == '.':
		return true
	}
	return false
}

func kcClientASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// kcClientURLSplit reimplements the parts of Python's urllib.parse.urlsplit
// that kcwarden relies on (lstrip of C0 controls/space, tab/CR/LF removal,
// scheme, netloc, path, query and fragment splitting). It intentionally does
// not perform the strict validation that Python applies and that only raises
// for pathological URLs.
func kcClientURLSplit(raw string) kcClientURLParts {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\t', '\r', '\n':
			continue
		}
		b.WriteByte(raw[i])
	}
	s := b.String()
	for len(s) > 0 && s[0] <= ' ' {
		s = s[1:]
	}
	var parts kcClientURLParts
	// Scheme detection: Python requires the colon index to be non-zero, the
	// first character to be an ASCII letter, and the scheme characters to be
	// in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.".
	if i := strings.IndexByte(s, ':'); i > 0 && kcClientASCIIAlpha(s[0]) {
		valid := true
		for j := 0; j < i; j++ {
			if !kcClientSchemeChar(s[j]) {
				valid = false
				break
			}
		}
		if valid {
			parts.Scheme = strings.ToLower(s[:i])
			s = s[i+1:]
		}
	}
	// Netloc: only after "//" and only up to the first '/', '?' or '#'.
	if strings.HasPrefix(s, "//") {
		rest := s[2:]
		end := len(rest)
		for k := 0; k < len(rest); k++ {
			if rest[k] == '/' || rest[k] == '?' || rest[k] == '#' {
				end = k
				break
			}
		}
		parts.Netloc = rest[:end]
		s = rest[end:]
	}
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		parts.Fragment = s[idx+1:]
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		parts.Query = s[idx+1:]
		s = s[:idx]
	}
	parts.Path = s
	return parts
}

// kcClientURLHostname mirrors urllib.parse.SplitResult.hostname.
func kcClientURLHostname(raw string) (string, bool) {
	netloc := kcClientURLSplit(raw).Netloc
	if idx := strings.LastIndexByte(netloc, '@'); idx >= 0 {
		netloc = netloc[idx+1:]
	}
	var host string
	if idx := strings.IndexByte(netloc, '['); idx >= 0 {
		rest := netloc[idx+1:]
		if j := strings.IndexByte(rest, ']'); j >= 0 {
			host = rest[:j]
		} else {
			host = rest
		}
	} else if idx := strings.IndexByte(netloc, ':'); idx >= 0 {
		host = netloc[:idx]
	} else {
		host = netloc
	}
	if host == "" {
		return "", false
	}
	// Scoped IPv6 zone identifiers are not lowercased by Python.
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		return strings.ToLower(host[:pct]) + host[pct:], true
	}
	return strings.ToLower(host), true
}

// kcClientRedirectIsGlobalWildcard mirrors
// ClientMustNotUseGlobalWildcardURI.redirect_uri_is_global_wildcard.
func kcClientRedirectIsGlobalWildcard(redirect string) bool {
	if redirect == "*" {
		return true
	}
	parsed := kcClientURLSplit(redirect)
	return parsed.Netloc == "*" && strings.HasSuffix(redirect, "*")
}

// kcClientRedirectHasWildcardInDomain mirrors
// ClientHasErroneouslyConfiguredWildcardURI.redirect_uri_has_wildcard_in_domain
// (also reused by the SAML counterpart).
func kcClientRedirectHasWildcardInDomain(redirect string) bool {
	if kcClientRedirectIsGlobalWildcard(redirect) {
		return false
	}
	parsed := kcClientURLSplit(redirect)
	if (parsed.Scheme == "https" || parsed.Scheme == "http") &&
		strings.HasSuffix(parsed.Netloc, "*") && strings.HasSuffix(redirect, "*") {
		return true
	}
	// Workaround for URIs without a scheme: the would-be domain is part of the
	// path for urllib, so require an empty scheme/netloc and a slash-free path.
	return parsed.Scheme == "" && parsed.Netloc == "" &&
		!strings.Contains(parsed.Path, "/") && redirect != "*" &&
		strings.HasSuffix(parsed.Path, "*")
}

// kcClientRedirectUsesCustomScheme mirrors
// ClientUsesCustomRedirectUriScheme.redirect_uri_uses_custom_protocol.
func kcClientRedirectUsesCustomScheme(redirect string) bool {
	scheme := kcClientURLSplit(redirect).Scheme
	return scheme != "http" && scheme != "https" && scheme != ""
}

// kcClientRedirectHasEmptyScheme mirrors
// ClientHasUndefinedBaseDomainAndSchema.redirect_uri_has_empty_scheme.
func kcClientRedirectHasEmptyScheme(redirect string) bool {
	return kcClientURLSplit(redirect).Scheme == ""
}

// kcClientRedirectIsHTTPNonLocal mirrors
// ClientMustNotUseUnencryptedNonlocalRedirectUri.redirect_uri_is_http_and_non_local.
func kcClientRedirectIsHTTPNonLocal(redirect string) bool {
	if kcClientURLSplit(redirect).Scheme != "http" {
		return false
	}
	host, ok := kcClientURLHostname(redirect)
	if !ok {
		return true
	}
	return host != "localhost" && host != "127.0.0.1" && host != "::1"
}

// kcClientIsValidWebOrigin mirrors ClientWebOriginsMustBeValid.is_valid_origin.
func kcClientIsValidWebOrigin(origin string) bool {
	if origin == "" || origin == "+" || origin == "*" {
		return true
	}
	parsed := kcClientURLSplit(origin)
	return parsed.Scheme != "" && parsed.Netloc != "" &&
		parsed.Path == "" && parsed.Query == "" && parsed.Fragment == ""
}

// kcClientUnmanagedAttributePolicy mirrors Realm.get_unmanaged_attribute_policy.
// The boolean reports whether a (parsable) user-profile provider configuration
// exists, i.e. whether the Python implementation would return a policy instead
// of falling back to the legacy option. A parsed configuration without an
// explicit policy defaults to "DISABLED", like Keycloak 26+ does.
func kcClientUnmanagedAttributePolicy(export *Export) (string, bool) {
	if export == nil || export.Realm == nil {
		return "", false
	}
	components, ok := export.Realm["components"].(map[string]any)
	if !ok || components == nil {
		return "", false
	}
	providers, ok := components["org.keycloak.userprofile.UserProfileProvider"].([]any)
	if !ok || len(providers) == 0 {
		return "", false
	}
	provider, ok := providers[0].(map[string]any)
	if !ok {
		return "", false
	}
	configs, ok := provider["config"].(map[string]any)
	if !ok {
		return "", false
	}
	raw, ok := configs["kc.user.profile.config"].([]any)
	if !ok || len(raw) == 0 {
		return "", false
	}
	rawStr, ok := raw[0].(string)
	if !ok {
		return "", false
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(rawStr), &decoded); err != nil {
		return "", false
	}
	policy := "DISABLED"
	if value, ok := decoded["unmanagedAttributePolicy"]; ok {
		if s, ok := value.(string); ok {
			policy = s
		} else {
			policy = "\x00non-string"
		}
	}
	return policy, true
}

// kcClientUsersCanEditAttributes mirrors
// subchecks.realm.users_can_edit_attributes.
func kcClientUsersCanEditAttributes(export *Export) bool {
	legacyEnabled := false
	if attrs := Obj(export.Realm, "attributes"); attrs != nil {
		if value, ok := attrs["userProfileEnabled"]; ok {
			if s, ok := value.(string); ok {
				legacyEnabled = s == "true"
			}
		}
	}
	policy, configured := kcClientUnmanagedAttributePolicy(export)
	if !configured {
		return !legacyEnabled
	}
	switch policy {
	case "DISABLED", "ADMIN_EDIT", "ADMIN_VIEW":
		return false
	default:
		return true
	}
}

// kcAuditClientAccessTokenLifespanTooLong implements
// ClientAccessTokenLifespanTooLong.audit_client.
func kcAuditClientAccessTokenLifespanTooLong(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientAccessTokenLifespanTooLong.Class) {
			continue
		}
		if !IsOIDCClient(export, client) {
			continue
		}
		lifespan, ok := kcClientIntAttr(client, "access.token.lifespan")
		// 0 means unlimited; values up to and including 10 minutes are allowed.
		if !ok || (lifespan > 0 && lifespan <= kcClientMaxAccessTokenLifespanSeconds) {
			continue
		}
		out = append(out, kcClientAuditorClientAccessTokenLifespanTooLong.finding(client, map[string]any{
			"client_access_token_lifespan": lifespan,
			"realm_access_token_lifespan":  RealmInt(export, "accessTokenLifespan"),
		}))
	}
	return out
}

// kcAuditClientAuthenticationViaMTLSOrJWTRecommended implements
// ClientAuthenticationViaMTLSOrJWTRecommended.audit_client.
func kcAuditClientAuthenticationViaMTLSOrJWTRecommended(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientAuthenticationViaMTLSOrJWTRecommended.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) || IsPublicClient(client) {
			continue
		}
		if kcClientIsBrokerOrRealmManagement(client) {
			continue
		}
		authType := Str(client, "clientAuthenticatorType")
		if _, strong := kcClientStrongAuthMethods[authType]; strong {
			continue
		}
		out = append(out, kcClientAuditorClientAuthenticationViaMTLSOrJWTRecommended.finding(client, map[string]any{
			"client_authenticator_type": authType,
		}))
	}
	return out
}

// kcAuditClientHasErroneouslyConfiguredWildcardURI implements
// ClientHasErroneouslyConfiguredWildcardURI.audit_client.
func kcAuditClientHasErroneouslyConfiguredWildcardURI(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientHasErroneouslyConfiguredWildcardURI.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		var wildcardURIs []string
		for _, redirect := range ResolvedRedirectURIs(client) {
			if kcClientRedirectHasWildcardInDomain(redirect) {
				wildcardURIs = append(wildcardURIs, redirect)
			}
		}
		if len(wildcardURIs) > 0 {
			details := map[string]any{
				"redirect_uris": wildcardURIs,
				"public_client": IsPublicClient(client),
			}
			if len(wildcardURIs) == 1 {
				details["redirect_uri"] = wildcardURIs[0]
			}
			out = append(out, kcClientAuditorClientHasErroneouslyConfiguredWildcardURI.finding(client, details))
		}
	}
	return out
}

// kcAuditClientHasNoRedirectUris implements ClientHasNoRedirectUris.audit_client.
func kcAuditClientHasNoRedirectUris(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientHasNoRedirectUris.Class) {
			continue
		}
		if IsDefaultKeycloakClient(client) || IsRealmSpecificClient(export, client) ||
			!IsOIDCClient(export, client) || !kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		if len(ResolvedRedirectURIs(client)) == 0 {
			out = append(out, kcClientAuditorClientHasNoRedirectUris.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditClientHasUndefinedBaseDomainAndSchema implements
// ClientHasUndefinedBaseDomainAndSchema.audit_client.
func kcAuditClientHasUndefinedBaseDomainAndSchema(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientHasUndefinedBaseDomainAndSchema.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		for _, redirect := range ResolvedRedirectURIs(client) {
			if kcClientRedirectHasEmptyScheme(redirect) {
				out = append(out, kcClientAuditorClientHasUndefinedBaseDomainAndSchema.finding(client, map[string]any{
					"redirect_uri": redirect,
				}))
			}
		}
	}
	return out
}

// kcAuditClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri implements
// ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri.audit_client.
func kcAuditClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) {
			continue
		}
		for _, uri := range ResolvedPostLogoutRedirectURIs(client) {
			// "+" is the Keycloak sentinel for inheriting redirect URIs.
			if uri == "+" {
				continue
			}
			if kcClientRedirectHasEmptyScheme(uri) {
				out = append(out, kcClientAuditorClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri.finding(client, map[string]any{
					"post_logout_redirect_uri": uri,
				}))
			}
		}
	}
	return out
}

// kcAuditClientMustNotUseGlobalWildcardURI implements
// ClientMustNotUseGlobalWildcardURI.audit_client.
func kcAuditClientMustNotUseGlobalWildcardURI(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientMustNotUseGlobalWildcardURI.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		for _, redirect := range ResolvedRedirectURIs(client) {
			if kcClientRedirectIsGlobalWildcard(redirect) {
				out = append(out, kcClientAuditorClientMustNotUseGlobalWildcardURI.finding(client, map[string]any{
					"redirect_uri":  redirect,
					"public_client": IsPublicClient(client),
				}))
			}
		}
	}
	return out
}

// kcAuditClientMustNotUseUnencryptedNonlocalRedirectUri implements
// ClientMustNotUseUnencryptedNonlocalRedirectUri.audit_client.
func kcAuditClientMustNotUseUnencryptedNonlocalRedirectUri(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientMustNotUseUnencryptedNonlocalRedirectUri.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		for _, redirect := range ResolvedRedirectURIs(client) {
			if kcClientRedirectIsHTTPNonLocal(redirect) {
				out = append(out, kcClientAuditorClientMustNotUseUnencryptedNonlocalRedirectUri.finding(client, map[string]any{
					"redirect_uri": redirect,
				}))
			}
		}
	}
	return out
}

// kcAuditClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong implements
// ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong.audit_client.
func kcAuditClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong.Class) {
			continue
		}
		if !IsOIDCClient(export, client) {
			continue
		}
		ssoIdle := RealmInt(export, "ssoSessionIdleTimeout")
		realmClientIdle := RealmInt(export, "clientSessionIdleTimeout")
		clientOverride, ok := kcClientIntAttr(client, "client.session.idle.timeout")
		if !ok {
			clientOverride = 0
		}
		if clientOverride == 0 && realmClientIdle > 0 {
			// The realm-level client session idle timeout applies; this is
			// covered by the corresponding realm auditor.
			continue
		}
		if ssoIdle > kcClientMaxSSOSessionIdleTimeoutSeconds &&
			(clientOverride == 0 || clientOverride >= ssoIdle) {
			out = append(out, kcClientAuditorClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong.finding(client, map[string]any{
				"realm_sso_session_idle_timeout":       ssoIdle,
				"realm_client_session_idle_timeout":    realmClientIdle,
				"client_session_idle_timeout_override": clientOverride,
			}))
		}
	}
	return out
}

// kcAuditClientShouldDisableImplicitGrantFlow implements
// ClientShouldDisableImplicitGrantFlow.audit_client.
func kcAuditClientShouldDisableImplicitGrantFlow(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientShouldDisableImplicitGrantFlow.Class) {
			continue
		}
		if !IsOIDCClient(export, client) || IsRealmSpecificClient(export, client) {
			continue
		}
		if HasImplicitFlow(client) {
			out = append(out, kcClientAuditorClientShouldDisableImplicitGrantFlow.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditClientShouldNotUseWildcardRedirectURI implements
// ClientShouldNotUseWildcardRedirectURI.audit_client.
func kcAuditClientShouldNotUseWildcardRedirectURI(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientShouldNotUseWildcardRedirectURI.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		var wildcardURIs []string
		for _, redirect := range ResolvedRedirectURIs(client) {
			if kcClientRedirectIsGlobalWildcard(redirect) {
				continue
			}
			if strings.HasSuffix(redirect, "*") {
				wildcardURIs = append(wildcardURIs, redirect)
			}
		}
		if len(wildcardURIs) > 0 {
			details := map[string]any{
				"redirect_uris": wildcardURIs,
				"public_client": IsPublicClient(client),
			}
			if len(wildcardURIs) == 1 {
				details["redirect_uri"] = wildcardURIs[0]
			}
			out = append(out, kcClientAuditorClientShouldNotUseWildcardRedirectURI.finding(client, details))
		}
	}
	return out
}

// kcAuditClientUsesCustomRedirectUriScheme implements
// ClientUsesCustomRedirectUriScheme.audit_client.
func kcAuditClientUsesCustomRedirectUriScheme(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientUsesCustomRedirectUriScheme.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!kcClientHasStandardOrImplicitFlow(client) {
			continue
		}
		for _, redirect := range ResolvedRedirectURIs(client) {
			if kcClientRedirectUsesCustomScheme(redirect) {
				out = append(out, kcClientAuditorClientUsesCustomRedirectUriScheme.finding(client, map[string]any{
					"redirect_uri": redirect,
				}))
			}
		}
	}
	return out
}

// kcAuditClientWebOriginsMustBeValid implements
// ClientWebOriginsMustBeValid.audit_client.
func kcAuditClientWebOriginsMustBeValid(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientWebOriginsMustBeValid.Class) {
			continue
		}
		if !IsOIDCClient(export, client) {
			continue
		}
		for _, origin := range kcClientStringList(client, "webOrigins") {
			if !kcClientIsValidWebOrigin(origin) {
				out = append(out, kcClientAuditorClientWebOriginsMustBeValid.finding(client, map[string]any{
					"web_origin": origin,
				}))
			}
		}
	}
	return out
}

// kcAuditClientWebOriginsMustNotUseWildcard implements
// ClientWebOriginsMustNotUseWildcard.audit_client.
func kcAuditClientWebOriginsMustNotUseWildcard(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientWebOriginsMustNotUseWildcard.Class) {
			continue
		}
		if !IsOIDCClient(export, client) {
			continue
		}
		if kcClientContains(kcClientStringList(client, "webOrigins"), "*") {
			out = append(out, kcClientAuditorClientWebOriginsMustNotUseWildcard.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcClientOfflineAccessDetails builds the shared additional details of the two
// offline_access auditors.
func kcClientOfflineAccessDetails(client map[string]any) map[string]any {
	return map[string]any{
		"default_scopes":              kcClientStringList(client, "defaultClientScopes"),
		"optional_scopes":             kcClientStringList(client, "optionalClientScopes"),
		"client_public":               IsPublicClient(client),
		"standard_flow_enabled":       HasStandardFlow(client),
		"implicit_flow_enabled":       HasImplicitFlow(client),
		"direct_access_grant_enabled": HasDirectAccessGrants(client),
		"device_flow_enabled":         kcClientHasDeviceAuthorizationGrant(client),
	}
}

// kcClientCanGenerateOfflineTokens reports whether the client uses the
// offline_access scope together with a user-facing flow and refresh tokens.
func kcClientCanGenerateOfflineTokens(client map[string]any, scopeKey string) bool {
	return kcClientContains(kcClientStringList(client, scopeKey), "offline_access") &&
		kcClientAllowsUserAuthentication(client) &&
		kcClientUseRefreshTokens(client)
}

// kcAuditClientWithDefaultOfflineAccessScope implements
// ClientWithDefaultOfflineAccessScope.audit_client.
func kcAuditClientWithDefaultOfflineAccessScope(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientWithDefaultOfflineAccessScope.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) {
			continue
		}
		if kcClientCanGenerateOfflineTokens(client, "defaultClientScopes") {
			out = append(out, kcClientAuditorClientWithDefaultOfflineAccessScope.finding(client, kcClientOfflineAccessDetails(client)))
		}
	}
	return out
}

// kcAuditClientWithFullScopeAllowed implements ClientWithFullScopeAllowed.audit_client.
func kcAuditClientWithFullScopeAllowed(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientWithFullScopeAllowed.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) {
			continue
		}
		if HasFullScopeAllowed(client) {
			out = append(out, kcClientAuditorClientWithFullScopeAllowed.finding(client, map[string]any{
				"default_scopes":  kcClientStringList(client, "defaultClientScopes"),
				"optional_scopes": kcClientStringList(client, "optionalClientScopes"),
			}))
		}
	}
	return out
}

// kcAuditClientWithOptionalOfflineAccessScope implements
// ClientWithOptionalOfflineAccessScope.audit_client.
func kcAuditClientWithOptionalOfflineAccessScope(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientWithOptionalOfflineAccessScope.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) {
			continue
		}
		if kcClientCanGenerateOfflineTokens(client, "optionalClientScopes") {
			out = append(out, kcClientAuditorClientWithOptionalOfflineAccessScope.finding(client, kcClientOfflineAccessDetails(client)))
		}
	}
	return out
}

// kcClientServiceAccountFlowDetails builds the additional details of
// ClientWithServiceAccountAndOtherFlowEnabled.
func kcClientServiceAccountFlowDetails(client map[string]any) map[string]any {
	return map[string]any{
		"client_public":               IsPublicClient(client),
		"service_account_enabled":     HasServiceAccount(client),
		"standard_flow_enabled":       HasStandardFlow(client),
		"implicit_flow_enabled":       HasImplicitFlow(client),
		"direct_access_grant_enabled": HasDirectAccessGrants(client),
		"device_flow_enabled":         kcClientHasDeviceAuthorizationGrant(client),
	}
}

// kcAuditClientWithServiceAccountAndOtherFlowEnabled implements
// ClientWithServiceAccountAndOtherFlowEnabled.audit_client.
func kcAuditClientWithServiceAccountAndOtherFlowEnabled(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorClientWithServiceAccountAndOtherFlowEnabled.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			IsPublicClient(client) || !HasServiceAccount(client) {
			continue
		}
		if kcClientAllowsUserAuthentication(client) {
			out = append(out, kcClientAuditorClientWithServiceAccountAndOtherFlowEnabled.finding(client, kcClientServiceAccountFlowDetails(client)))
		}
	}
	return out
}

// kcAuditConfidentialClientShouldDisableDirectAccessGrants implements
// ConfidentialClientShouldDisableDirectAccessGrants.audit_client.
func kcAuditConfidentialClientShouldDisableDirectAccessGrants(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorConfidentialClientShouldDisableDirectAccessGrants.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) || IsPublicClient(client) {
			continue
		}
		if HasDirectAccessGrants(client) {
			out = append(out, kcClientAuditorConfidentialClientShouldDisableDirectAccessGrants.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditConfidentialClientShouldEnforcePKCE implements
// ConfidentialClientShouldEnforcePKCE.audit_client.
func kcAuditConfidentialClientShouldEnforcePKCE(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorConfidentialClientShouldEnforcePKCE.Class) {
			continue
		}
		if !IsOIDCClient(export, client) || IsRealmSpecificClient(export, client) ||
			IsPublicClient(client) || !HasStandardFlow(client) || kcClientIsBrokerOrRealmManagement(client) {
			continue
		}
		if !kcClientPKCEEnforced(client) {
			out = append(out, kcClientAuditorConfidentialClientShouldEnforcePKCE.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditPublicClientShouldDisableDirectAccessGrants implements
// PublicClientShouldDisableDirectAccessGrants.audit_client.
func kcAuditPublicClientShouldDisableDirectAccessGrants(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorPublicClientShouldDisableDirectAccessGrants.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) || !IsPublicClient(client) {
			continue
		}
		if HasDirectAccessGrants(client) {
			out = append(out, kcClientAuditorPublicClientShouldDisableDirectAccessGrants.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditPublicClientsMustEnforcePKCE implements
// PublicClientsMustEnforcePKCE.audit_client.
func kcAuditPublicClientsMustEnforcePKCE(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorPublicClientsMustEnforcePKCE.Class) {
			continue
		}
		if IsRealmSpecificClient(export, client) || !IsOIDCClient(export, client) ||
			!IsPublicClient(client) || !HasStandardFlow(client) {
			continue
		}
		if !kcClientPKCEEnforced(client) {
			out = append(out, kcClientAuditorPublicClientsMustEnforcePKCE.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditSamlClientHasErroneouslyConfiguredWildcardURI implements
// SamlClientHasErroneouslyConfiguredWildcardURI.audit_client.
func kcAuditSamlClientHasErroneouslyConfiguredWildcardURI(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientHasErroneouslyConfiguredWildcardURI.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		var wildcardURIs []string
		for _, uri := range ResolvedRedirectURIs(client) {
			if kcClientRedirectHasWildcardInDomain(uri) {
				wildcardURIs = append(wildcardURIs, uri)
			}
		}
		if len(wildcardURIs) > 0 {
			details := map[string]any{"redirect_uris": wildcardURIs}
			if len(wildcardURIs) == 1 {
				details["redirect_uri"] = wildcardURIs[0]
			}
			out = append(out, kcClientAuditorSamlClientHasErroneouslyConfiguredWildcardURI.finding(client, details))
		}
	}
	return out
}

// kcAuditSamlClientShouldNotUseWildcardRedirectURI implements
// SamlClientShouldNotUseWildcardRedirectURI.audit_client.
func kcAuditSamlClientShouldNotUseWildcardRedirectURI(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientShouldNotUseWildcardRedirectURI.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		var wildcardURIs []string
		for _, uri := range ResolvedRedirectURIs(client) {
			if strings.HasSuffix(uri, "*") {
				wildcardURIs = append(wildcardURIs, uri)
			}
		}
		if len(wildcardURIs) > 0 {
			details := map[string]any{"redirect_uris": wildcardURIs}
			if len(wildcardURIs) == 1 {
				details["redirect_uri"] = wildcardURIs[0]
			}
			out = append(out, kcClientAuditorSamlClientShouldNotUseWildcardRedirectURI.finding(client, details))
		}
	}
	return out
}

// kcAuditSamlClientWithAssertionSignatureDisabled implements
// SamlClientWithAssertionSignatureDisabled.audit_client.
func kcAuditSamlClientWithAssertionSignatureDisabled(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientWithAssertionSignatureDisabled.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		if !kcClientSAMLAspect(client, "saml.assertion.signature") {
			out = append(out, kcClientAuditorSamlClientWithAssertionSignatureDisabled.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditSamlClientWithClientSignatureDisabled implements
// SamlClientWithClientSignatureDisabled.audit_client.
func kcAuditSamlClientWithClientSignatureDisabled(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientWithClientSignatureDisabled.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		if !kcClientSAMLAspect(client, "saml.client.signature") {
			out = append(out, kcClientAuditorSamlClientWithClientSignatureDisabled.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditSamlClientWithEncryptionDisabled implements
// SamlClientWithEncryptionDisabled.audit_client.
func kcAuditSamlClientWithEncryptionDisabled(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientWithEncryptionDisabled.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		if !kcClientSAMLAspect(client, "saml.encrypt") {
			out = append(out, kcClientAuditorSamlClientWithEncryptionDisabled.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditSamlClientWithWeakSignatureAlgorithm implements
// SamlClientWithWeakSignatureAlgorithm.audit_client.
func kcAuditSamlClientWithWeakSignatureAlgorithm(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientWithWeakSignatureAlgorithm.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		algorithm := kcClientAttrString(client, "saml.signature.algorithm", "")
		if kcClientContains(kcClientWeakSAMLSignatureAlgorithms, algorithm) {
			out = append(out, kcClientAuditorSamlClientWithWeakSignatureAlgorithm.finding(client, map[string]any{
				"detected_algorithm": algorithm,
			}))
		}
	}
	return out
}

// kcAuditSamlClientWithoutOneTimeUseCondition implements
// SamlClientWithoutOneTimeUseCondition.audit_client.
func kcAuditSamlClientWithoutOneTimeUseCondition(export *Export, cfg *Config) []Finding {
	var out []Finding
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, kcClientAuditorSamlClientWithoutOneTimeUseCondition.Class) {
			continue
		}
		if !IsSAMLClient(export, client) {
			continue
		}
		if !kcClientSAMLAspect(client, "saml.onetimeuse.condition") {
			out = append(out, kcClientAuditorSamlClientWithoutOneTimeUseCondition.finding(client, map[string]any{}))
		}
	}
	return out
}

// kcAuditUsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous implements
// UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous.audit_client.
func kcAuditUsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous(export *Export, cfg *Config) []Finding {
	def := kcClientAuditorUsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous
	var out []Finding
	if !kcClientUsersCanEditAttributes(export) {
		return out
	}
	for _, client := range export.Clients {
		if !ConsiderClient(export, client, cfg, def.Class) {
			continue
		}
		for _, mapper := range Objs(client, "protocolMappers") {
			if Str(mapper, "protocolMapper") != "oidc-usermodel-attribute-mapper" {
				continue
			}
			config := Obj(mapper, "config")
			if config == nil {
				continue
			}
			rawAttribute, ok := config["user.attribute"]
			if !ok {
				continue
			}
			attribute, ok := rawAttribute.(string)
			if !ok {
				out = append(out, def.finding(client, map[string]any{"used-attribute": rawAttribute}))
				continue
			}
			if _, isDefault := kcClientDefaultUserAttributes[attribute]; isDefault {
				continue
			}
			out = append(out, def.finding(client, map[string]any{"used-attribute": attribute}))
		}
	}
	return out
}

// clientAuditFindings runs all kcwarden client auditors on the export.
func clientAuditFindings(export *Export, cfg *Config) []Finding {
	if export == nil {
		return nil
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}
	var out []Finding
	out = append(out, kcAuditClientAccessTokenLifespanTooLong(export, cfg)...)
	out = append(out, kcAuditClientAuthenticationViaMTLSOrJWTRecommended(export, cfg)...)
	out = append(out, kcAuditClientHasErroneouslyConfiguredWildcardURI(export, cfg)...)
	out = append(out, kcAuditClientHasNoRedirectUris(export, cfg)...)
	out = append(out, kcAuditClientHasUndefinedBaseDomainAndSchema(export, cfg)...)
	out = append(out, kcAuditClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri(export, cfg)...)
	out = append(out, kcAuditClientMustNotUseGlobalWildcardURI(export, cfg)...)
	out = append(out, kcAuditClientMustNotUseUnencryptedNonlocalRedirectUri(export, cfg)...)
	out = append(out, kcAuditClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong(export, cfg)...)
	out = append(out, kcAuditClientShouldDisableImplicitGrantFlow(export, cfg)...)
	out = append(out, kcAuditClientShouldNotUseWildcardRedirectURI(export, cfg)...)
	out = append(out, kcAuditClientUsesCustomRedirectUriScheme(export, cfg)...)
	out = append(out, kcAuditClientWebOriginsMustBeValid(export, cfg)...)
	out = append(out, kcAuditClientWebOriginsMustNotUseWildcard(export, cfg)...)
	out = append(out, kcAuditClientWithDefaultOfflineAccessScope(export, cfg)...)
	out = append(out, kcAuditClientWithFullScopeAllowed(export, cfg)...)
	out = append(out, kcAuditClientWithOptionalOfflineAccessScope(export, cfg)...)
	out = append(out, kcAuditClientWithServiceAccountAndOtherFlowEnabled(export, cfg)...)
	out = append(out, kcAuditConfidentialClientShouldDisableDirectAccessGrants(export, cfg)...)
	out = append(out, kcAuditConfidentialClientShouldEnforcePKCE(export, cfg)...)
	out = append(out, kcAuditPublicClientShouldDisableDirectAccessGrants(export, cfg)...)
	out = append(out, kcAuditPublicClientsMustEnforcePKCE(export, cfg)...)
	out = append(out, kcAuditSamlClientHasErroneouslyConfiguredWildcardURI(export, cfg)...)
	out = append(out, kcAuditSamlClientShouldNotUseWildcardRedirectURI(export, cfg)...)
	out = append(out, kcAuditSamlClientWithAssertionSignatureDisabled(export, cfg)...)
	out = append(out, kcAuditSamlClientWithClientSignatureDisabled(export, cfg)...)
	out = append(out, kcAuditSamlClientWithEncryptionDisabled(export, cfg)...)
	out = append(out, kcAuditSamlClientWithWeakSignatureAlgorithm(export, cfg)...)
	out = append(out, kcAuditSamlClientWithoutOneTimeUseCondition(export, cfg)...)
	out = append(out, kcAuditUsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous(export, cfg)...)
	return out
}
