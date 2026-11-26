package authflow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestClientAuthEffectiveMethod(t *testing.T) {
	cases := []struct {
		auth ClientAuth
		want ClientAuthMethod
	}{
		{ClientAuth{ClientID: "app"}, ClientAuthNone},
		{ClientAuth{ClientID: "app", ClientSecret: "secret"}, ClientAuthSecretBasic},
		{ClientAuth{ClientID: "app", ClientSecret: "secret", Method: ClientAuthSecretPost}, ClientAuthSecretPost},
		{ClientAuth{ClientID: "app", Method: ClientAuthPrivateKeyJWT}, ClientAuthPrivateKeyJWT},
	}
	for _, testCase := range cases {
		if got := testCase.auth.EffectiveMethod(); got != testCase.want {
			t.Fatalf("EffectiveMethod(%+v) = %q, want %q", testCase.auth, got, testCase.want)
		}
	}
}

func TestClientAuthValidation(t *testing.T) {
	cases := []ClientAuth{
		{},
		{ClientID: "app", Method: ClientAuthSecretBasic},
		{ClientID: "app", Method: ClientAuthSecretPost},
		{ClientID: "app", Method: ClientAuthPrivateKeyJWT},
	}
	for i, auth := range cases {
		if err := auth.validate(); err == nil {
			t.Fatalf("case %d: expected a validation error for %+v", i, auth)
		}
	}
}

func TestClientAuthRedaction(t *testing.T) {
	auth := ClientAuth{ClientID: "app", ClientSecret: "super-secret", Method: ClientAuthSecretPost}
	for _, formatted := range []string{auth.String(), auth.GoString()} {
		if strings.Contains(formatted, "super-secret") {
			t.Fatalf("client secret leaked: %s", formatted)
		}
		if !strings.Contains(formatted, "redacted") {
			t.Fatalf("expected a redaction marker: %s", formatted)
		}
	}
	if auth.Redacted().ClientSecret != "<redacted>" {
		t.Fatal("Redacted() must remove the secret")
	}
}

func TestCredentialsRedaction(t *testing.T) {
	credentials := Credentials{
		Username:    "alice-admin",
		Password:    "password-1",
		AccessToken: "access-token-1",
		IDToken:     "id-token-1",
		LoginHint:   "alice@example.com",
		UserCode:    "ABCD-EFGH",
	}
	for _, formatted := range []string{credentials.String(), credentials.GoString()} {
		for _, secret := range []string{"alice-admin", "password-1", "access-token-1", "id-token-1", "ABCD-EFGH"} {
			if strings.Contains(formatted, secret) {
				t.Fatalf("credential %q leaked: %s", secret, formatted)
			}
		}
	}
	if credentials.Redacted().Password != "<redacted>" {
		t.Fatal("Redacted() must remove the password")
	}
	if credentials.LoginHintValue() != "alice@example.com" {
		t.Fatal("LoginHintValue must prefer the login hint")
	}
}

func TestClientAssertion(t *testing.T) {
	key, err := GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	auth := ClientAuth{ClientID: "app", Method: ClientAuthPrivateKeyJWT, PrivateKey: key, KeyID: "kid-1"}
	now := time.Unix(1700000000, 0)
	assertion, err := auth.ClientAssertion(now, "https://idp.example/token")
	if err != nil {
		t.Fatalf("ClientAssertion: %v", err)
	}
	parsed, err := parseJWT(assertion)
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	if alg := jsonString(parsed.Header, "alg"); alg != algES256 {
		t.Fatalf("alg = %q", alg)
	}
	if kid := jsonString(parsed.Header, "kid"); kid != "kid-1" {
		t.Fatalf("kid = %q", kid)
	}
	if err := verifyES256(key.PublicKey(), parsed.SigningInput, parsed.Signature); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	if got := jsonString(parsed.Claims, "iss"); got != "app" {
		t.Fatalf("iss = %q", got)
	}
	if got := jsonString(parsed.Claims, "sub"); got != "app" {
		t.Fatalf("sub = %q", got)
	}
	if got := jsonString(parsed.Claims, "aud"); got != "https://idp.example/token" {
		t.Fatalf("aud = %q", got)
	}
	if got := jsonString(parsed.Claims, "jti"); got == "" {
		t.Fatal("jti must be present")
	}
	if exp, ok := jsonInt64(parsed.Claims, "exp"); !ok || exp != now.Add(clientAssertionLifetime).Unix() {
		t.Fatalf("exp = %v (ok=%v)", exp, ok)
	}
	if _, err := auth.ClientAssertion(now, ""); err == nil {
		t.Fatal("empty audience must be rejected")
	}
}

func TestClientAuthApplySecretPost(t *testing.T) {
	auth := ClientAuth{ClientID: "app", ClientSecret: "secret", Method: ClientAuthSecretPost}
	form := url.Values{}
	header := http.Header{}
	client := New(Options{Transport: TransportFunc(func(context.Context, *Request) (*Response, error) {
		t.Fatal("apply must not send a request")
		return nil, nil
	})})
	if err := auth.apply(context.Background(), client, form, header, "https://idp.example/token"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if form.Get("client_id") != "app" || form.Get("client_secret") != "secret" {
		t.Fatalf("form = %v", form)
	}
	if header.Get("Authorization") != "" {
		t.Fatal("secret_post must not set basic auth")
	}
}

func TestClientAuthApplyPrivateKeyJWT(t *testing.T) {
	key, err := GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	auth := ClientAuth{ClientID: "app", Method: ClientAuthPrivateKeyJWT, PrivateKey: key}
	form := url.Values{}
	client := New(Options{Transport: TransportFunc(func(context.Context, *Request) (*Response, error) {
		t.Fatal("apply must not send a request")
		return nil, nil
	})})
	if err := auth.apply(context.Background(), client, form, http.Header{}, "https://idp.example/token"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if form.Get("client_assertion_type") != ClientAssertionTypeJWT {
		t.Fatalf("client_assertion_type = %q", form.Get("client_assertion_type"))
	}
	parsed, err := parseJWT(form.Get("client_assertion"))
	if err != nil {
		t.Fatalf("parse client assertion: %v", err)
	}
	if err := verifyES256(key.PublicKey(), parsed.SigningInput, parsed.Signature); err != nil {
		t.Fatalf("client assertion signature: %v", err)
	}
}
func TestCredentialsApplyCIBA(t *testing.T) {
	credentials := Credentials{Username: "alice-admin", IDToken: "id-token-value", UserCode: "USER-1"}
	request := &CIBARequest{}
	credentials.ApplyCIBA(request)
	if request.LoginHint != "alice-admin" {
		t.Fatalf("login hint = %q, want the supplied username fallback", request.LoginHint)
	}
	if request.IDTokenHint != "id-token-value" || request.UserCode != "USER-1" {
		t.Fatalf("credentials not applied: %+v", request)
	}
	explicit := &CIBARequest{LoginHint: "explicit@example.com", IDTokenHint: "explicit-id", UserCode: "EXPLICIT"}
	credentials.ApplyCIBA(explicit)
	if explicit.LoginHint != "explicit@example.com" || explicit.IDTokenHint != "explicit-id" || explicit.UserCode != "EXPLICIT" {
		t.Fatalf("explicit request values must win: %+v", explicit)
	}
}

func TestCredentialsApplyTokenExchange(t *testing.T) {
	credentials := Credentials{AccessToken: "access-token-value", ActorToken: "actor-token-value"}
	request := &TokenExchangeRequest{}
	credentials.ApplyTokenExchange(request)
	if request.SubjectToken != "access-token-value" {
		t.Fatalf("subject token = %q, want the supplied access token fallback", request.SubjectToken)
	}
	if request.ActorToken != "actor-token-value" {
		t.Fatalf("actor token = %q", request.ActorToken)
	}
	explicit := &TokenExchangeRequest{SubjectToken: "explicit-subject", ActorToken: "explicit-actor"}
	credentials.ApplyTokenExchange(explicit)
	if explicit.SubjectToken != "explicit-subject" || explicit.ActorToken != "explicit-actor" {
		t.Fatalf("explicit request tokens must win: %+v", explicit)
	}
}

func TestCredentialsJSONRedaction(t *testing.T) {
	credentials := Credentials{
		Username:     "alice-admin",
		Password:     "password-1",
		AccessToken:  "access-token-1",
		IDToken:      "id-token-1",
		LoginHint:    "alice@example.com",
		UserCode:     "ABCD-EFGH",
		SubjectToken: "subject-token-1",
		ActorToken:   "actor-token-1",
	}
	encoded, err := json.Marshal(credentials)
	if err != nil {
		t.Fatalf("marshal credentials: %v", err)
	}
	for _, secret := range []string{"alice-admin", "password-1", "access-token-1", "id-token-1", "ABCD-EFGH", "subject-token-1", "actor-token-1"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("credentials JSON leaked %q: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"redacted":true`) {
		t.Fatalf("credentials JSON must be marked redacted: %s", encoded)
	}
}
