package authflow

import (
	"errors"
	"fmt"
	"strings"
)

// Level is the severity of a discovery capability signal. It deliberately stops
// at Medium: metadata drift alone cannot justify High or Critical claims.
type Level int

const (
	// LevelInfo is an informational capability observation.
	LevelInfo Level = iota
	// LevelLow is a hardening gap with limited direct impact.
	LevelLow
	// LevelMedium is a configuration weakness worth fixing but not proof of
	// exploitability.
	LevelMedium
)

// String returns the lowercase severity name.
func (l Level) String() string {
	switch l {
	case LevelInfo:
		return "info"
	case LevelLow:
		return "low"
	case LevelMedium:
		return "medium"
	}
	return "info"
}

// Confidence is how certain a signal is.
type Confidence string

const (
	// ConfidenceFirm means the metadata directly supports the signal.
	ConfidenceFirm Confidence = "firm"
	// ConfidenceTentative means the signal is an inference that should be
	// confirmed with an authenticated configuration review.
	ConfidenceTentative Confidence = "tentative"
)

// Signal codes returned by AnalyzeDiscovery. They are stable finding-id
// suffixes for the core-oauth-flow-hardening module.
const (
	SignalAuthorizationCodeWithoutEndpoint  = "authorization-code-without-endpoint"
	SignalAuthorizationEndpointWithoutGrant = "authorization-endpoint-without-grant"
	SignalPARNotRequired                    = "par-advertised-not-required"
	SignalPARWithoutRequestURISupport       = "par-without-request-uri-support"
	SignalPARWithoutPKCE                    = "par-without-pkce"
	SignalPARRequiredWithoutEndpoint        = "par-required-without-endpoint"
	SignalDeviceEnabled                     = "device-grant-enabled"
	SignalDeviceEndpointWithoutGrant        = "device-endpoint-without-grant"
	SignalDeviceGrantWithoutEndpoint        = "device-grant-without-endpoint"
	SignalCIBAEnabled                       = "ciba-enabled"
	SignalCIBAEndpointWithoutGrant          = "ciba-endpoint-without-grant"
	SignalCIBAGrantWithoutEndpoint          = "ciba-grant-without-endpoint"
	SignalCIBAWithoutDeliveryModes          = "ciba-without-delivery-modes"
	SignalTokenExchangeEnabled              = "token-exchange-enabled"
	SignalTokenExchangePublicClients        = "token-exchange-public-clients"
	SignalPKCENotAdvertised                 = "pkce-not-advertised"
	SignalPKCEWithoutS256                   = "pkce-without-s256"
	SignalPKCEPlain                         = "pkce-plain"
	SignalDPoPAdvertised                    = "dpop-advertised"
	SignalDPoPWithoutES256                  = "dpop-without-es256"
	SignalDPoPWeakAlgorithms                = "dpop-weak-algorithms"
)

// Signal is one discovery capability-drift observation.
type Signal struct {
	Code           string
	Title          string
	Level          Level
	Confidence     Confidence
	Detail         string
	Evidence       string
	Recommendation string
}

// Discovery is the security-relevant subset of OpenID Connect Discovery 1.0 /
// RFC 8414 authorization server metadata.
type Discovery struct {
	Issuer                                     string
	AuthorizationEndpoint                      string
	TokenEndpoint                              string
	RegistrationEndpoint                       string
	DeviceAuthorizationEndpoint                string
	PushedAuthorizationRequestEndpoint         string
	BackchannelAuthenticationEndpoint          string
	JWKSURI                                    string
	GrantTypesSupported                        []string
	ResponseTypesSupported                     []string
	ResponseModesSupported                     []string
	CodeChallengeMethodsSupported              []string
	TokenEndpointAuthMethodsSupported          []string
	DPoPSigningAlgValuesSupported              []string
	BackchannelTokenDeliveryModesSupported     []string
	RequestParameterSupported                  bool
	RequestURIParameterSupported               bool
	RequireRequestURIRegistration              bool
	RequirePushedAuthorizationRequests         bool
	AuthorizationResponseISSParameterSupported bool
	Raw                                        map[string]any
}

// ParseDiscovery parses an OIDC discovery or RFC 8414 metadata document. It
// returns an error when the document is not JSON or carries no recognizable
// OAuth metadata.
func ParseDiscovery(data []byte) (*Discovery, error) {
	obj, err := decodeJSONObject(data)
	if err != nil {
		return nil, err
	}
	doc := ParseDiscoveryObject(obj)
	if doc.Issuer == "" && doc.AuthorizationEndpoint == "" && doc.TokenEndpoint == "" {
		return nil, errors.New("authflow: document is not OIDC/OAuth authorization server metadata")
	}
	return doc, nil
}

// ParseDiscoveryObject converts a decoded JSON object into Discovery.
func ParseDiscoveryObject(obj map[string]any) *Discovery {
	if obj == nil {
		return nil
	}
	doc := &Discovery{
		Issuer:                                 jsonString(obj, "issuer"),
		AuthorizationEndpoint:                  jsonString(obj, "authorization_endpoint"),
		TokenEndpoint:                          jsonString(obj, "token_endpoint"),
		RegistrationEndpoint:                   jsonString(obj, "registration_endpoint"),
		DeviceAuthorizationEndpoint:            jsonString(obj, "device_authorization_endpoint"),
		PushedAuthorizationRequestEndpoint:     jsonString(obj, "pushed_authorization_request_endpoint"),
		BackchannelAuthenticationEndpoint:      jsonString(obj, "backchannel_authentication_endpoint"),
		JWKSURI:                                jsonString(obj, "jwks_uri"),
		GrantTypesSupported:                    jsonStringList(obj, "grant_types_supported"),
		ResponseTypesSupported:                 jsonStringList(obj, "response_types_supported"),
		ResponseModesSupported:                 jsonStringList(obj, "response_modes_supported"),
		CodeChallengeMethodsSupported:          jsonStringList(obj, "code_challenge_methods_supported"),
		TokenEndpointAuthMethodsSupported:      jsonStringList(obj, "token_endpoint_auth_methods_supported"),
		DPoPSigningAlgValuesSupported:          jsonStringList(obj, "dpop_signing_alg_values_supported"),
		BackchannelTokenDeliveryModesSupported: jsonStringList(obj, "backchannel_token_delivery_modes_supported"),
		Raw:                                    obj,
	}
	doc.RequestParameterSupported, _ = jsonBool(obj, "request_parameter_supported")
	doc.RequestURIParameterSupported, _ = jsonBool(obj, "request_uri_parameter_supported")
	doc.RequireRequestURIRegistration, _ = jsonBool(obj, "require_request_uri_registration")
	doc.RequirePushedAuthorizationRequests, _ = jsonBool(obj, "require_pushed_authorization_requests")
	doc.AuthorizationResponseISSParameterSupported, _ = jsonBool(obj, "authorization_response_iss_parameter_supported")
	return doc
}

// AnalyzeDiscovery derives capability-drift signals from authorization server
// metadata. Every emitted signal is Info, Low or Medium by construction; no
// signal claims exploitability that metadata alone cannot prove.
func AnalyzeDiscovery(doc *Discovery) []Signal {
	if doc == nil {
		return nil
	}
	var signals []Signal
	add := func(code, title string, level Level, confidence Confidence, detail, evidence, recommendation string) {
		signals = append(signals, Signal{
			Code:           code,
			Title:          title,
			Level:          level,
			Confidence:     confidence,
			Detail:         detail,
			Evidence:       evidence,
			Recommendation: recommendation,
		})
	}
	grants := doc.GrantTypesSupported
	hasGrant := func(grant string) bool { return stringInSliceFold(grants, grant) }
	authCode := hasGrant(GrantTypeAuthorizationCode)
	authEndpoint := strings.TrimSpace(doc.AuthorizationEndpoint)

	// Authorization code grant vs authorization endpoint.
	switch {
	case authCode && authEndpoint == "":
		add(SignalAuthorizationCodeWithoutEndpoint,
			"The authorization_code grant is advertised without an authorization endpoint",
			LevelLow, ConfidenceFirm,
			"Clients reading this metadata cannot find the endpoint needed for the authorization code flow; a proxy or incomplete metadata document likely strips it. Browser logins will fail or fall back to hard-coded paths.",
			"grant_types_supported contains authorization_code; authorization_endpoint is absent",
			"Serve the complete authorization server metadata through the public proxy or remove the unsupported grant advertisement.")
	case !authCode && authEndpoint != "" && len(grants) > 0:
		add(SignalAuthorizationEndpointWithoutGrant,
			"The authorization endpoint is advertised without the authorization_code grant",
			LevelInfo, ConfidenceFirm,
			"The metadata advertises an authorization endpoint but does not list authorization_code in grant_types_supported. This is a capability-drift inconsistency that breaks generic OIDC clients.",
			"authorization_endpoint is set; grant_types_supported omits authorization_code",
			"Advertise authorization_code in grant_types_supported for realms that serve the authorization endpoint.")
	}

	// PAR advertised vs required.
	par := strings.TrimSpace(doc.PushedAuthorizationRequestEndpoint)
	if par != "" {
		if !doc.RequirePushedAuthorizationRequests {
			add(SignalPARNotRequired,
				"Pushed authorization requests are advertised but not required",
				LevelInfo, ConfidenceFirm,
				"PAR (RFC 9126) hardens the front channel by binding authorization parameters to the client, but if clients are not required to use it an attacker can still send parameters directly to the authorization endpoint. Treat this as a capability-drift hardening observation, not a vulnerability by itself.",
				"pushed_authorization_request_endpoint is set; require_pushed_authorization_requests is false or absent",
				"Require PAR in client policies where request tampering matters and set require_pushed_authorization_requests in metadata.")
		}
		if !doc.RequestURIParameterSupported {
			add(SignalPARWithoutRequestURISupport,
				"PAR is advertised while request_uri parameter support is not",
				LevelLow, ConfidenceTentative,
				"RFC 9126 builds a pushed authorization request around the request_uri parameter. Metadata that advertises the PAR endpoint but not request_uri_parameter_supported is inconsistent and may indicate a stripped or hand-written metadata document.",
				"pushed_authorization_request_endpoint is set; request_uri_parameter_supported is false or absent",
				"Advertise request_uri_parameter_supported: true together with the PAR endpoint.")
		}
		if len(doc.CodeChallengeMethodsSupported) > 0 && !stringInSliceFold(doc.CodeChallengeMethodsSupported, string(PKCES256)) {
			add(SignalPARWithoutPKCE,
				"PAR is advertised without S256 PKCE support",
				LevelLow, ConfidenceFirm,
				"Pushed requests protect the authorization request but do not protect the code exchange. Advertising PAR while no code challenge method includes S256 leaves the authorization code interceptable for public clients.",
				"pushed_authorization_request_endpoint is set; code_challenge_methods_supported="+strings.Join(doc.CodeChallengeMethodsSupported, ","),
				"Enable and require S256 PKCE for public clients in addition to PAR.")
		}
	} else if doc.RequirePushedAuthorizationRequests {
		add(SignalPARRequiredWithoutEndpoint,
			"PAR is required but the pushed authorization request endpoint is not advertised",
			LevelMedium, ConfidenceFirm,
			"The metadata requires pushed authorization requests but does not publish the endpoint clients must use. Clients that honor the requirement cannot start an authorization flow, which usually means the PAR endpoint is blocked or stripped by a reverse proxy.",
			"require_pushed_authorization_requests is true; pushed_authorization_request_endpoint is absent",
			"Expose pushed_authorization_request_endpoint through the public proxy or stop requiring PAR.")
	}

	// Device authorization grant.
	device := strings.TrimSpace(doc.DeviceAuthorizationEndpoint)
	deviceGrant := hasGrant(GrantTypeDeviceCode)
	if device != "" {
		add(SignalDeviceEnabled,
			"Device authorization grant is enabled",
			LevelInfo, ConfidenceFirm,
			"The RFC 8628 device authorization grant is available. Device-code phishing can convince a user to approve an attacker's device login; keep user-code verification and consent explicit, and monitor device grants.",
			"device_authorization_endpoint="+device,
			"Disable the device grant unless needed and require explicit consent for device approvals.")
		if !deviceGrant {
			add(SignalDeviceEndpointWithoutGrant,
				"The device authorization endpoint is advertised without the device_code grant",
				LevelLow, ConfidenceFirm,
				"Metadata advertises the device authorization endpoint but omits the device_code grant type, so standards-based clients cannot discover and use the flow. This is a drift signal, not a vulnerability.",
				"device_authorization_endpoint is set; grant_types_supported omits "+GrantTypeDeviceCode,
				"Advertise the device_code grant type together with the device authorization endpoint.")
		}
	} else if deviceGrant {
		add(SignalDeviceGrantWithoutEndpoint,
			"The device_code grant is advertised without a device authorization endpoint",
			LevelLow, ConfidenceFirm,
			"Clients reading the metadata cannot complete a device flow because the device authorization endpoint is missing, which usually means a proxy strips it or the metadata is incomplete.",
			"grant_types_supported contains "+GrantTypeDeviceCode+"; device_authorization_endpoint is absent",
			"Publish device_authorization_endpoint through the public proxy or remove the grant advertisement.")
	}

	// CIBA.
	ciba := strings.TrimSpace(doc.BackchannelAuthenticationEndpoint)
	cibaGrant := hasGrant(GrantTypeCIBA)
	if ciba != "" {
		add(SignalCIBAEnabled,
			"CIBA backchannel authentication is enabled",
			LevelInfo, ConfidenceFirm,
			"OpenID Connect CIBA lets a client initiate authentication out-of-band. A compromised or malicious client can spam authentication requests; require signed authentication requests and user consent for sensitive scopes.",
			"backchannel_authentication_endpoint="+ciba,
			"Require signed CIBA authentication requests and restrict the clients allowed to initiate them.")
		if !cibaGrant {
			add(SignalCIBAEndpointWithoutGrant,
				"The CIBA endpoint is advertised without the CIBA grant type",
				LevelLow, ConfidenceFirm,
				"Metadata advertises backchannel_authentication_endpoint but omits the CIBA grant type, so clients cannot discover the token request that completes CIBA. This is a capability-drift inconsistency.",
				"backchannel_authentication_endpoint is set; grant_types_supported omits "+GrantTypeCIBA,
				"Advertise the CIBA grant type together with the backchannel authentication endpoint.")
		}
		if len(doc.BackchannelTokenDeliveryModesSupported) == 0 {
			add(SignalCIBAWithoutDeliveryModes,
				"CIBA is advertised without backchannel token delivery modes",
				LevelInfo, ConfidenceFirm,
				"CIBA metadata should advertise backchannel_token_delivery_modes_supported (poll, ping or push). Its absence is a capability-drift signal that generic clients may not complete CIBA correctly.",
				"backchannel_authentication_endpoint is set; backchannel_token_delivery_modes_supported is absent",
				"Publish the supported CIBA token delivery modes in the metadata.")
		}
	} else if cibaGrant {
		add(SignalCIBAGrantWithoutEndpoint,
			"The CIBA grant is advertised without a backchannel authentication endpoint",
			LevelLow, ConfidenceFirm,
			"Clients reading the metadata cannot initiate CIBA because the backchannel authentication endpoint is missing, which usually indicates a stripped or hand-written metadata document.",
			"grant_types_supported contains "+GrantTypeCIBA+"; backchannel_authentication_endpoint is absent",
			"Publish backchannel_authentication_endpoint or remove the CIBA grant advertisement.")
	}

	// Token exchange.
	if hasGrant(GrantTypeTokenExchange) {
		add(SignalTokenExchangeEnabled,
			"Token exchange grant is enabled",
			LevelInfo, ConfidenceFirm,
			"The RFC 8693 token exchange grant is advertised. Delegation and impersonation can widen privileges when policies are loose; require explicit source clients, restrict destination clients and audiences, and keep exchanged token lifetimes short.",
			"grant_types_supported contains "+GrantTypeTokenExchange,
			"Restrict token exchange to specific clients and audiences through client policies.")
		if stringInSliceFold(doc.TokenEndpointAuthMethodsSupported, string(ClientAuthNone)) {
			add(SignalTokenExchangePublicClients,
				"Token exchange is advertised while public clients are allowed at the token endpoint",
				LevelLow, ConfidenceTentative,
				"Token exchange is enabled and token_endpoint_auth_methods_supported allows the 'none' client authentication method. Public clients that can obtain a token may be able to exchange it; confirm the token-exchange client policies rather than assuming exploitability.",
				"grant_types_supported contains "+GrantTypeTokenExchange+"; token_endpoint_auth_methods_supported contains none",
				"Require confidential client authentication for token exchange clients in client policies.")
		}
	}

	// PKCE.
	switch {
	case len(doc.CodeChallengeMethodsSupported) == 0:
		add(SignalPKCENotAdvertised,
			"PKCE capability is not advertised",
			LevelMedium, ConfidenceFirm,
			"The metadata does not advertise code_challenge_methods_supported. Public clients may then complete the authorization code flow without PKCE, so an intercepted authorization code can be exchanged. Some Keycloak versions enforce PKCE per client without advertising it, so confirm enforcement before relying on this signal.",
			"code_challenge_methods_supported is absent",
			"Enable and require S256 PKCE for public clients and advertise code_challenge_methods_supported: [S256].")
	case !stringInSliceFold(doc.CodeChallengeMethodsSupported, string(PKCES256)):
		add(SignalPKCEWithoutS256,
			"PKCE is advertised without S256",
			LevelMedium, ConfidenceFirm,
			"The metadata advertises PKCE without the S256 code challenge method, so clients may fall back to plain or no PKCE and an intercepted authorization code can be exchanged.",
			"code_challenge_methods_supported="+strings.Join(doc.CodeChallengeMethodsSupported, ","),
			"Advertise and require S256 PKCE for public clients.")
	case stringInSliceFold(doc.CodeChallengeMethodsSupported, string(PKCEPlain)):
		add(SignalPKCEPlain,
			"PKCE plain code-challenge method is advertised",
			LevelLow, ConfidenceFirm,
			"The provider accepts PKCE with the plain code challenge method in addition to S256. An intercepted authorization code can be exchanged with the plain verifier, weakening PKCE; require S256 for public clients and reject plain in client policies.",
			"code_challenge_methods_supported="+strings.Join(doc.CodeChallengeMethodsSupported, ","),
			"Reject the plain code challenge method in client policies and advertise S256 only.")
	}

	// DPoP advertisement (RFC 9449 §5.1).
	if len(doc.DPoPSigningAlgValuesSupported) > 0 {
		add(SignalDPoPAdvertised,
			"DPoP sender-constrained tokens are advertised",
			LevelInfo, ConfidenceFirm,
			"The metadata advertises dpop_signing_alg_values_supported, so clients may use DPoP-bound access tokens. Confirm whether token endpoints enforce DPoP for public clients and whether resource servers validate the DPoP binding; advertisement alone is a capability note.",
			"dpop_signing_alg_values_supported="+strings.Join(doc.DPoPSigningAlgValuesSupported, ","),
			"Enforce DPoP token binding on protected resources and reject non-DPoP tokens for clients that require it.")
		if !stringInSliceFold(doc.DPoPSigningAlgValuesSupported, algES256) {
			add(SignalDPoPWithoutES256,
				"DPoP is advertised without ES256 support",
				LevelLow, ConfidenceFirm,
				"RFC 9449 requires implementations to support ES256 for proof signing. Advertising DPoP without ES256 suggests a non-conformant or hand-written advertisement that generic clients cannot use.",
				"dpop_signing_alg_values_supported="+strings.Join(doc.DPoPSigningAlgValuesSupported, ","),
				"Advertise and accept ES256 for DPoP proofs.")
		}
		var weak []string
		for _, alg := range doc.DPoPSigningAlgValuesSupported {
			upper := strings.ToUpper(strings.TrimSpace(alg))
			if upper == "NONE" || strings.HasPrefix(upper, "HS") {
				weak = append(weak, alg)
			}
		}
		if len(weak) > 0 {
			add(SignalDPoPWeakAlgorithms,
				"DPoP advertises symmetric or none signing algorithms",
				LevelLow, ConfidenceFirm,
				"DPoP proofs must be signed with asymmetric keys. Advertising none or HMAC algorithms lets a shared secret forge proofs and breaks the sender-constraining property.",
				"dpop_signing_alg_values_supported contains "+strings.Join(weak, ","),
				"Remove none/HMAC algorithms from the DPoP advertisement.")
		}
	}

	return signals
}

// Validate checks that a Signal has the required identifying fields.
func (s Signal) Validate() error {
	if strings.TrimSpace(s.Code) == "" {
		return errors.New("authflow: discovery signal has no code")
	}
	if strings.TrimSpace(s.Title) == "" {
		return fmt.Errorf("authflow: discovery signal %q has no title", s.Code)
	}
	if s.Level < LevelInfo || s.Level > LevelMedium {
		return fmt.Errorf("authflow: discovery signal %q has an out-of-range level", s.Code)
	}
	return nil
}
