package authflow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestInitiateBackchannelAuthentication(t *testing.T) {
	var gotForm url.Values
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth_req_id":"ciba-req","expires_in":120,"interval":3}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	authorization, err := client.InitiateBackchannelAuthentication(context.Background(), CIBARequest{
		Endpoint:        server.URL,
		Client:          ClientAuth{ClientID: "app", ClientSecret: "shh", Method: ClientAuthSecretPost},
		Scope:           []string{"openid", "email"},
		LoginHint:       "alice@example.com",
		BindingMessage:  "device-42",
		RequestedExpiry: 90 * time.Second,
	})
	if err != nil {
		t.Fatalf("InitiateBackchannelAuthentication: %v", err)
	}
	if authorization.AuthReqID != "ciba-req" || authorization.ExpiresIn != 120*time.Second || authorization.Interval != 3*time.Second {
		t.Fatalf("authorization = %+v", authorization)
	}
	if gotForm.Get("scope") != "openid email" || gotForm.Get("login_hint") != "alice@example.com" {
		t.Fatalf("CIBA form = %v", gotForm)
	}
	if gotForm.Get("binding_message") != "device-42" || gotForm.Get("requested_expiry") != "90" {
		t.Fatalf("CIBA form = %v", gotForm)
	}
	if gotForm.Get("client_secret") != "shh" {
		t.Fatalf("client authentication missing: %v", gotForm)
	}
	if gotAuth != "" {
		t.Fatalf("secret_post must not use basic auth, got %q", gotAuth)
	}
}

func TestCIBAValidation(t *testing.T) {
	client := New(Options{})
	cases := []CIBARequest{
		{Client: ClientAuth{ClientID: "app"}, Scope: []string{"openid"}, LoginHint: "alice"},
		{Endpoint: "https://idp.example/ciba", Client: ClientAuth{ClientID: "app"}, LoginHint: "alice"},
		{Endpoint: "https://idp.example/ciba", Client: ClientAuth{ClientID: "app"}, Scope: []string{"openid"}},
	}
	for i, req := range cases {
		if _, err := client.InitiateBackchannelAuthentication(context.Background(), req); err == nil {
			t.Fatalf("case %d: expected a validation error", i)
		}
	}
}

func TestPushAuthorizationRequest(t *testing.T) {
	var gotForm url.Values
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"request_uri":"urn:ietf:params:oauth:request_uri:abc","expires_in":60}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	result, err := client.PushAuthorizationRequest(context.Background(), PARRequest{
		Endpoint: server.URL,
		Client:   ClientAuth{ClientID: "app", ClientSecret: "shh", Method: ClientAuthSecretBasic},
		Authorization: AuthorizationRequest{
			ClientID:    "app",
			RedirectURI: "https://app.example/cb",
			Scope:       []string{"openid"},
			State:       "state-1",
			PKCE:        &pkce,
		},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if result.RequestURI != "urn:ietf:params:oauth:request_uri:abc" || result.ExpiresIn != time.Minute {
		t.Fatalf("PAR result = %+v", result)
	}
	if gotForm.Get("response_type") != "code" || gotForm.Get("code_challenge") != pkce.Challenge {
		t.Fatalf("PAR form = %v", gotForm)
	}
	if gotForm.Get("code_challenge_method") != string(PKCES256) {
		t.Fatalf("PAR form = %v", gotForm)
	}
	if gotForm.Get("state") != "state-1" || gotForm.Get("redirect_uri") != "https://app.example/cb" {
		t.Fatalf("PAR form = %v", gotForm)
	}
	if gotForm.Get("client_secret") != "" {
		t.Fatal("secret_basic must not put the secret in the body")
	}
	if gotAuth != "Basic "+base64ForTest("app:shh") {
		t.Fatalf("PAR basic auth = %q", gotAuth)
	}
	authURL, err := BuildPARAuthorizationURL("https://idp.example/auth?tenant=1", "app", result.RequestURI)
	if err != nil {
		t.Fatalf("BuildPARAuthorizationURL: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse PAR authorization URL: %v", err)
	}
	if parsed.Query().Get("client_id") != "app" || parsed.Query().Get("request_uri") != result.RequestURI {
		t.Fatalf("PAR authorization URL = %s", authURL)
	}
	if parsed.Query().Get("tenant") != "1" {
		t.Fatalf("existing endpoint query lost: %s", authURL)
	}
	if _, err := BuildPARAuthorizationURL("https://idp.example/auth", "app", ""); err == nil {
		t.Fatal("missing request_uri must be rejected")
	}
}

func TestTokenExchange(t *testing.T) {
	var gotForm url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"exchanged-at","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":100}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	token, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		TokenEndpoint:      server.URL,
		Client:             ClientAuth{ClientID: "app", ClientSecret: "shh", Method: ClientAuthSecretBasic},
		SubjectToken:       "subject-token-value",
		RequestedTokenType: TokenTypeJWT,
		Audience:           []string{"api://downstream"},
		Scope:              []string{"read"},
	})
	if err != nil {
		t.Fatalf("ExchangeToken: %v", err)
	}
	if token.AccessToken != "exchanged-at" {
		t.Fatalf("token = %+v", token)
	}
	if gotForm.Get("grant_type") != GrantTypeTokenExchange {
		t.Fatalf("grant_type = %q", gotForm.Get("grant_type"))
	}
	if gotForm.Get("subject_token") != "subject-token-value" {
		t.Fatalf("subject_token missing")
	}
	if gotForm.Get("subject_token_type") != TokenTypeAccessToken {
		t.Fatalf("subject_token_type = %q", gotForm.Get("subject_token_type"))
	}
	if gotForm.Get("requested_token_type") != TokenTypeJWT {
		t.Fatalf("requested_token_type = %q", gotForm.Get("requested_token_type"))
	}
	if gotForm.Get("audience") != "api://downstream" || gotForm.Get("scope") != "read" {
		t.Fatalf("token exchange form = %v", gotForm)
	}
	if _, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}); err == nil {
		t.Fatal("missing subject_token must be rejected")
	}
}

func TestTokenExchangeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"access_denied","error_description":"exchange not allowed"}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		TokenEndpoint: server.URL,
		Client:        ClientAuth{ClientID: "app"},
		SubjectToken:  "subject-token",
	})
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Code != "access_denied" {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "subject-token") {
		t.Fatalf("error message leaked the subject token: %v", err)
	}
}

func TestNonJSONErrorResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	for name, call := range map[string]func() error{
		"device start": func() error {
			_, err := client.StartDeviceAuthorization(context.Background(), DeviceAuthorizationRequest{
				DeviceAuthorizationEndpoint: server.URL, Client: ClientAuth{ClientID: "app"},
			})
			return err
		},
		"ciba": func() error {
			_, err := client.InitiateBackchannelAuthentication(context.Background(), CIBARequest{
				Endpoint: server.URL, Client: ClientAuth{ClientID: "app"}, Scope: []string{"openid"}, LoginHint: "alice",
			})
			return err
		},
		"par": func() error {
			_, err := client.PushAuthorizationRequest(context.Background(), PARRequest{
				Endpoint:      server.URL,
				Client:        ClientAuth{ClientID: "app"},
				Authorization: AuthorizationRequest{ClientID: "app", RedirectURI: "https://app.example/cb"},
			})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Fatalf("%s: expected an error for a non-JSON upstream failure", name)
		}
	}
}

func TestTransportDoesNotFollowRedirects(t *testing.T) {
	redirected := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			redirected = true
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer server.Close()
	transport := NewHTTPTransport(server.Client())
	resp, err := transport.Do(context.Background(), &Request{Method: http.MethodPost, URL: server.URL + "/token"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != http.StatusFound {
		t.Fatalf("status = %d, want the 302 returned as a protocol response", resp.Status)
	}
	if redirected {
		t.Fatal("transport must not follow redirects")
	}
}
func TestCIBAUsesSuppliedCredentials(t *testing.T) {
	var gotForm url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth_req_id":"ciba-req","expires_in":60}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	_, err := client.InitiateBackchannelAuthentication(context.Background(), CIBARequest{
		Endpoint:    server.URL,
		Client:      ClientAuth{ClientID: "app"},
		Scope:       []string{"openid"},
		Credentials: &Credentials{LoginHint: "bob@example.com"},
	})
	if err != nil {
		t.Fatalf("InitiateBackchannelAuthentication: %v", err)
	}
	if gotForm.Get("login_hint") != "bob@example.com" {
		t.Fatalf("supplied credential not used: %v", gotForm)
	}
}

func TestTokenExchangeUsesSuppliedCredentials(t *testing.T) {
	var gotForm url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"converted","token_type":"Bearer"}`))
	}))
	defer server.Close()
	client := New(Options{Transport: NewHTTPTransport(server.Client())})
	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		TokenEndpoint: server.URL,
		Client:        ClientAuth{ClientID: "app"},
		Credentials:   &Credentials{SubjectToken: "supplied-subject-token"},
	})
	if err != nil {
		t.Fatalf("ExchangeToken: %v", err)
	}
	if gotForm.Get("subject_token") != "supplied-subject-token" {
		t.Fatalf("supplied subject token not used: %v", gotForm)
	}
}
