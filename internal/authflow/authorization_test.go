package authflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBuildAuthorizationURL(t *testing.T) {
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	built, err := BuildAuthorizationURL(AuthorizationRequest{
		Endpoint:    "https://idp.example/realms/demo/protocol/openid-connect/auth?existing=1",
		ClientID:    "app",
		RedirectURI: "https://app.example/callback",
		Scope:       []string{"openid", "profile"},
		PKCE:        &pkce,
		Extra:       url.Values{"prompt": {"login"}, "state": {"attacker"}, "response_type": {"token"}},
	})
	if err != nil {
		t.Fatalf("BuildAuthorizationURL: %v", err)
	}
	parsed, err := url.Parse(built.URL)
	if err != nil {
		t.Fatalf("parse built URL: %v", err)
	}
	query := parsed.Query()
	if got := query.Get("existing"); got != "1" {
		t.Fatalf("existing endpoint query lost: %q", got)
	}
	if got := query.Get("response_type"); got != "code" {
		t.Fatalf("response_type = %q, want code", got)
	}
	if got := query.Get("client_id"); got != "app" {
		t.Fatalf("client_id = %q", got)
	}
	if got := query.Get("redirect_uri"); got != "https://app.example/callback" {
		t.Fatalf("redirect_uri = %q", got)
	}
	if got := query.Get("scope"); got != "openid profile" {
		t.Fatalf("scope = %q", got)
	}
	if got := query.Get("code_challenge"); got != pkce.Challenge {
		t.Fatalf("code_challenge = %q", got)
	}
	if got := query.Get("code_challenge_method"); got != string(PKCES256) {
		t.Fatalf("code_challenge_method = %q", got)
	}
	if got := query.Get("prompt"); got != "login" {
		t.Fatalf("extra parameter lost: %q", got)
	}
	if got := query.Get("state"); got != built.State || got == "" || got == "attacker" {
		t.Fatalf("state = %q, want generated value, not the Extra override", got)
	}
	if got := query.Get("nonce"); got != built.Nonce || got == "" {
		t.Fatalf("nonce = %q, want generated OIDC nonce", got)
	}
	if strings.Contains(built.URL, pkce.Verifier) {
		t.Fatal("authorization URL must never contain the PKCE verifier")
	}
}

func TestBuildAuthorizationURLValidation(t *testing.T) {
	cases := []AuthorizationRequest{
		{ClientID: "app", RedirectURI: "https://app.example/cb"},
		{Endpoint: "https://idp.example/auth", RedirectURI: "https://app.example/cb"},
		{Endpoint: "https://idp.example/auth", ClientID: "app"},
		{Endpoint: "/relative/auth", ClientID: "app", RedirectURI: "https://app.example/cb"},
		{Endpoint: "https://idp.example/auth", ClientID: "app", RedirectURI: "https://app.example/cb", PKCE: &PKCE{Verifier: "short", Challenge: "x", Method: PKCES256}},
	}
	for i, req := range cases {
		if _, err := BuildAuthorizationURL(req); err == nil {
			t.Fatalf("case %d: expected an error", i)
		}
	}
	if _, err := BuildAuthorizationURL(AuthorizationRequest{
		Endpoint:    "https://idp.example/auth",
		ClientID:    "app",
		RedirectURI: "https://app.example/cb",
		State:       "explicit-state",
		Nonce:       "explicit-nonce",
		PKCE:        nil,
	}); err != nil {
		t.Fatalf("explicit state/nonce request: %v", err)
	}
}

func TestParseAuthorizationResponse(t *testing.T) {
	result, err := ParseAuthorizationResponse("https://app.example/cb?code=abc123&state=state-1&iss=https%3A%2F%2Fidp.example", "state-1")
	if err != nil {
		t.Fatalf("ParseAuthorizationResponse: %v", err)
	}
	if result.Code != "abc123" || result.State != "state-1" {
		t.Fatalf("result = %+v", result)
	}
	if result.Issuer != "https://idp.example" {
		t.Fatalf("issuer = %q", result.Issuer)
	}

	// Fragment-encoded responses (implicit/hybrid) are parsed too.
	fragmentResult, err := ParseAuthorizationResponse("https://app.example/cb#code=fragcode&state=s2", "s2")
	if err != nil {
		t.Fatalf("fragment response: %v", err)
	}
	if fragmentResult.Code != "fragcode" {
		t.Fatalf("fragment code = %q", fragmentResult.Code)
	}

	if _, err := ParseAuthorizationResponse("https://app.example/cb?code=abc&state=wrong", "state-1"); !errors.Is(err, ErrStateMismatch) {
		t.Fatalf("state mismatch error = %v, want ErrStateMismatch", err)
	}

	errorResult, err := ParseAuthorizationResponse("https://app.example/cb?error=access_denied&error_description=User+cancelled&state=state-1", "state-1")
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Code != "access_denied" {
		t.Fatalf("error response = %v (result %+v)", err, errorResult)
	}
	if errorResult == nil || errorResult.ErrorDescription != "User cancelled" {
		t.Fatalf("error description lost: %+v", errorResult)
	}

	if _, err := ParseAuthorizationResponse("https://app.example/cb?state=state-1", "state-1"); err == nil {
		t.Fatal("response without code or error must be rejected")
	}
	if _, err := ParseAuthorizationResponse(":::not-a-url", ""); err == nil {
		t.Fatal("invalid callback URL must be rejected")
	}
}

func TestExchangeAuthorizationCode(t *testing.T) {
	var gotForm url.Values
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		gotForm = r.PostForm
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at-secret","refresh_token":"rt-secret","id_token":"id-secret","token_type":"Bearer","expires_in":300,"scope":"openid"}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	token, err := client.ExchangeAuthorizationCode(context.Background(), CodeExchangeRequest{
		TokenEndpoint: server.URL + "/token",
		Client:        ClientAuth{ClientID: "app", ClientSecret: "shh", Method: ClientAuthSecretBasic},
		RedirectURI:   "https://app.example/cb",
		Code:          "auth-code",
		PKCE:          &pkce,
	})
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if !token.HasAccessToken() || token.AccessToken != "at-secret" {
		t.Fatalf("access token not parsed")
	}
	if token.ExpiresIn.Seconds() != 300 {
		t.Fatalf("expires_in = %s", token.ExpiresIn)
	}
	if gotForm.Get("grant_type") != GrantTypeAuthorizationCode || gotForm.Get("code") != "auth-code" {
		t.Fatalf("token form = %v", gotForm)
	}
	if gotForm.Get("redirect_uri") != "https://app.example/cb" {
		t.Fatalf("redirect_uri = %q", gotForm.Get("redirect_uri"))
	}
	if gotForm.Get("code_verifier") != pkce.Verifier {
		t.Fatalf("code_verifier not sent")
	}
	if gotForm.Get("client_secret") != "" {
		t.Fatalf("client_secret must not be sent in the body with secret_basic")
	}
	if gotAuth != "Basic "+base64ForTest("app:shh") {
		t.Fatalf("basic auth header = %q", gotAuth)
	}

	// Tokens must never leak through logs or JSON serialization.
	if strings.Contains(token.String(), "at-secret") || strings.Contains(token.GoString(), "at-secret") {
		t.Fatal("TokenSet.String/GoString leaked a token")
	}
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}
	for _, secret := range []string{"at-secret", "rt-secret", "id-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("TokenSet JSON leaked %q: %s", secret, encoded)
		}
	}
}

func TestExchangeAuthorizationCodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Code not valid"}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	token, err := client.ExchangeAuthorizationCode(context.Background(), CodeExchangeRequest{
		TokenEndpoint: server.URL,
		Client:        ClientAuth{ClientID: "app"},
		Code:          "bad-code",
	})
	if err == nil || token != nil {
		t.Fatalf("expected an OAuth error, got token=%v err=%v", token, err)
	}
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Code != "invalid_grant" {
		t.Fatalf("error = %v", err)
	}
	if _, err := client.ExchangeAuthorizationCode(context.Background(), CodeExchangeRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}); err == nil {
		t.Fatal("missing code must be rejected")
	}
}

func TestExchangeAuthorizationCodeWithDPoP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof := r.Header.Get("DPoP")
		if proof == "" {
			t.Error("missing DPoP proof header")
			http.Error(w, "missing dpop", http.StatusBadRequest)
			return
		}
		if _, err := ValidateDPoPProof(proof, DPoPValidationOptions{Method: http.MethodPost, URL: serverURL(r)}); err != nil {
			t.Errorf("DPoP proof invalid: %v", err)
			http.Error(w, "bad dpop", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"dpop-at","token_type":"DPoP"}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	token, err := client.ExchangeAuthorizationCode(context.Background(), CodeExchangeRequest{
		TokenEndpoint: server.URL + "/token",
		Client:        ClientAuth{ClientID: "app"},
		Code:          "code",
		DPoP:          key,
	})
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if token.TokenType != "DPoP" {
		t.Fatalf("token_type = %q", token.TokenType)
	}
}

// serverURL reconstructs the externally visible URL of the request.
func serverURL(r *http.Request) string {
	return "http://" + r.Host + r.URL.Path
}

func base64ForTest(value string) string {
	return base64.StdEncoding.EncodeToString([]byte(value))
}
