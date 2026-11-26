package authflow

import (
	"strings"
	"testing"
)

func TestParseDiscovery(t *testing.T) {
	doc, err := ParseDiscovery([]byte(`{
		"issuer": "https://idp.example/realms/demo",
		"authorization_endpoint": "https://idp.example/realms/demo/protocol/openid-connect/auth",
		"token_endpoint": "https://idp.example/realms/demo/protocol/openid-connect/token",
		"grant_types_supported": ["authorization_code", "refresh_token"],
		"code_challenge_methods_supported": ["plain", "S256"],
		"pushed_authorization_request_endpoint": "https://idp.example/par",
		"require_pushed_authorization_requests": false,
		"dpop_signing_alg_values_supported": ["ES256"]
	}`))
	if err != nil {
		t.Fatalf("ParseDiscovery: %v", err)
	}
	if doc.Issuer != "https://idp.example/realms/demo" {
		t.Fatalf("issuer = %q", doc.Issuer)
	}
	if len(doc.GrantTypesSupported) != 2 {
		t.Fatalf("grants = %v", doc.GrantTypesSupported)
	}
	if !stringInSliceFold(doc.CodeChallengeMethodsSupported, "s256") {
		t.Fatalf("pkce methods = %v", doc.CodeChallengeMethodsSupported)
	}
	if doc.PushedAuthorizationRequestEndpoint == "" || doc.RequirePushedAuthorizationRequests {
		t.Fatalf("PAR fields = %q / %v", doc.PushedAuthorizationRequestEndpoint, doc.RequirePushedAuthorizationRequests)
	}
	if len(doc.DPoPSigningAlgValuesSupported) != 1 {
		t.Fatalf("dpop algs = %v", doc.DPoPSigningAlgValuesSupported)
	}
	if _, err := ParseDiscovery([]byte("not json")); err == nil {
		t.Fatal("invalid JSON must be rejected")
	}
	if _, err := ParseDiscovery([]byte(`{"foo":"bar"}`)); err == nil {
		t.Fatal("non-metadata JSON must be rejected")
	}
}

func TestAnalyzeDiscoveryCapabilityDrift(t *testing.T) {
	doc := &Discovery{
		AuthorizationEndpoint:              "https://idp.example/auth",
		TokenEndpoint:                      "https://idp.example/token",
		PushedAuthorizationRequestEndpoint: "https://idp.example/par",
		RequirePushedAuthorizationRequests: false,
		RequestURIParameterSupported:       false,
		DeviceAuthorizationEndpoint:        "https://idp.example/device",
		BackchannelAuthenticationEndpoint:  "https://idp.example/ciba",
		GrantTypesSupported: []string{
			GrantTypeAuthorizationCode,
			GrantTypeDeviceCode,
			GrantTypeTokenExchange,
		},
		CodeChallengeMethodsSupported:     []string{"plain", "S256"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "none"},
		DPoPSigningAlgValuesSupported:     []string{"ES256", "HS256"},
	}
	signals := AnalyzeDiscovery(doc)
	byCode := map[string]Signal{}
	for _, signal := range signals {
		if err := signal.Validate(); err != nil {
			t.Fatalf("invalid signal: %v", err)
		}
		if signal.Level > LevelMedium {
			t.Fatalf("signal %q exceeds the Medium cap", signal.Code)
		}
		byCode[signal.Code] = signal
	}
	for _, want := range []string{
		SignalPARNotRequired,
		SignalPARWithoutRequestURISupport,
		SignalDeviceEnabled,
		SignalCIBAEnabled,
		SignalCIBAEndpointWithoutGrant,
		SignalCIBAWithoutDeliveryModes,
		SignalTokenExchangeEnabled,
		SignalTokenExchangePublicClients,
		SignalPKCEPlain,
		SignalDPoPAdvertised,
		SignalDPoPWeakAlgorithms,
	} {
		if _, ok := byCode[want]; !ok {
			t.Fatalf("missing signal %q; got %v", want, codesOf(signals))
		}
	}
	if got := byCode[SignalPARNotRequired].Level; got != LevelInfo {
		t.Fatalf("PAR-not-required level = %s, want info", got)
	}
	if got := byCode[SignalCIBAEndpointWithoutGrant].Level; got != LevelLow {
		t.Fatalf("CIBA drift level = %s, want low", got)
	}
	if got := byCode[SignalTokenExchangePublicClients].Level; got != LevelLow {
		t.Fatalf("token exchange public client level = %s, want low", got)
	}
	if got := byCode[SignalPKCEPlain].Level; got != LevelLow {
		t.Fatalf("PKCE plain level = %s, want low", got)
	}
	if got := byCode[SignalDPoPWeakAlgorithms].Level; got != LevelLow {
		t.Fatalf("DPoP weak algs level = %s, want low", got)
	}
	for _, signal := range signals {
		if strings.TrimSpace(signal.Evidence) == "" || strings.TrimSpace(signal.Recommendation) == "" {
			t.Fatalf("signal %q has no evidence/recommendation", signal.Code)
		}
	}
}

func TestAnalyzeDiscoveryCleanMetadata(t *testing.T) {
	doc := &Discovery{
		AuthorizationEndpoint:              "https://idp.example/auth",
		TokenEndpoint:                      "https://idp.example/token",
		PushedAuthorizationRequestEndpoint: "https://idp.example/par",
		RequirePushedAuthorizationRequests: true,
		RequestURIParameterSupported:       true,
		GrantTypesSupported:                []string{GrantTypeAuthorizationCode},
		CodeChallengeMethodsSupported:      []string{"S256"},
		TokenEndpointAuthMethodsSupported:  []string{"client_secret_basic", "private_key_jwt"},
	}
	if signals := AnalyzeDiscovery(doc); len(signals) != 0 {
		t.Fatalf("hardened metadata produced signals: %v", codesOf(signals))
	}
	if signals := AnalyzeDiscovery(nil); signals != nil {
		t.Fatalf("nil discovery must produce no signals: %v", codesOf(signals))
	}
}

func TestAnalyzeDiscoveryPKCEVariants(t *testing.T) {
	base := func() *Discovery {
		return &Discovery{
			AuthorizationEndpoint: "https://idp.example/auth",
			TokenEndpoint:         "https://idp.example/token",
			GrantTypesSupported:   []string{GrantTypeAuthorizationCode},
		}
	}
	cases := []struct {
		name     string
		methods  []string
		wantCode string
		wantSev  Level
	}{
		{"absent", nil, SignalPKCENotAdvertised, LevelMedium},
		{"plain only", []string{"plain"}, SignalPKCEWithoutS256, LevelMedium},
		{"s256 only", []string{"S256"}, "", LevelInfo},
		{"s256 and plain", []string{"plain", "S256"}, SignalPKCEPlain, LevelLow},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			doc := base()
			doc.CodeChallengeMethodsSupported = testCase.methods
			signals := AnalyzeDiscovery(doc)
			byCode := map[string]Signal{}
			for _, signal := range signals {
				byCode[signal.Code] = signal
			}
			if testCase.wantCode == "" {
				for _, code := range []string{SignalPKCENotAdvertised, SignalPKCEWithoutS256, SignalPKCEPlain} {
					if _, ok := byCode[code]; ok {
						t.Fatalf("unexpected PKCE signal %q", code)
					}
				}
				return
			}
			signal, ok := byCode[testCase.wantCode]
			if !ok {
				t.Fatalf("missing %q; got %v", testCase.wantCode, codesOf(signals))
			}
			if signal.Level != testCase.wantSev {
				t.Fatalf("level = %s, want %s", signal.Level, testCase.wantSev)
			}
		})
	}
}

func TestAnalyzeDiscoveryEndpointDrift(t *testing.T) {
	// PAR required but not advertised.
	doc := &Discovery{
		RequirePushedAuthorizationRequests: true,
		GrantTypesSupported:                []string{GrantTypeAuthorizationCode},
	}
	signals := AnalyzeDiscovery(doc)
	if !containsCode(signals, SignalPARRequiredWithoutEndpoint) {
		t.Fatalf("missing PAR required drift: %v", codesOf(signals))
	}
	// Device grant advertised without endpoint.
	doc = &Discovery{GrantTypesSupported: []string{GrantTypeAuthorizationCode, GrantTypeDeviceCode}}
	if !containsCode(AnalyzeDiscovery(doc), SignalDeviceGrantWithoutEndpoint) {
		t.Fatalf("missing device grant drift: %v", codesOf(AnalyzeDiscovery(doc)))
	}
	// Authorization code grant without endpoint.
	doc = &Discovery{GrantTypesSupported: []string{GrantTypeAuthorizationCode}}
	if !containsCode(AnalyzeDiscovery(doc), SignalAuthorizationCodeWithoutEndpoint) {
		t.Fatalf("missing authorization endpoint drift")
	}
	// Device endpoint without grant.
	doc = &Discovery{
		GrantTypesSupported:         []string{GrantTypeAuthorizationCode},
		AuthorizationEndpoint:       "https://idp.example/auth",
		DeviceAuthorizationEndpoint: "https://idp.example/device",
	}
	if !containsCode(AnalyzeDiscovery(doc), SignalDeviceEndpointWithoutGrant) {
		t.Fatalf("missing device endpoint drift")
	}
}

func codesOf(signals []Signal) []string {
	codes := make([]string, 0, len(signals))
	for _, signal := range signals {
		codes = append(codes, signal.Code)
	}
	return codes
}

func containsCode(signals []Signal, code string) bool {
	for _, signal := range signals {
		if signal.Code == code {
			return true
		}
	}
	return false
}
