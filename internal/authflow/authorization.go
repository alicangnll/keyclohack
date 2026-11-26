package authflow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ErrStateMismatch is returned when an authorization response state does not
// match the state sent in the authorization request.
var ErrStateMismatch = errors.New("authflow: authorization state mismatch")

// AuthorizationRequest describes one authorization code (or hybrid) request.
// The caller supplies every value; the engine only fills in missing random state
// and nonce values and never invents redirect URIs.
type AuthorizationRequest struct {
	// Endpoint is the realm authorization endpoint.
	Endpoint string
	// ClientID is the registered client identifier.
	ClientID string
	// RedirectURI is the client redirect URI.
	RedirectURI string
	// Scope is the requested scope list.
	Scope []string
	// State is the CSRF state; generated when empty.
	State string
	// Nonce is the OIDC nonce; generated when empty and openid is requested.
	Nonce string
	// ResponseType defaults to "code".
	ResponseType string
	// PKCE is the code challenge pair; S256 is strongly recommended.
	PKCE *PKCE
	// Extra adds custom authorization parameters without overriding the
	// standard parameters above.
	Extra url.Values
}

// AuthorizationURL is a built authorization request URL plus the state values
// the caller must retain in memory for callback validation.
type AuthorizationURL struct {
	URL      string
	Endpoint string
	State    string
	Nonce    string
	PKCE     *PKCE
	Params   url.Values
}

// BuildAuthorizationURL builds a GET authorization URL. It performs no I/O.
func BuildAuthorizationURL(req AuthorizationRequest) (*AuthorizationURL, error) {
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		return nil, errors.New("authflow: authorization endpoint is required")
	}
	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		return nil, errors.New("authflow: client_id is required")
	}
	redirectURI := strings.TrimSpace(req.RedirectURI)
	if redirectURI == "" {
		return nil, errors.New("authflow: redirect_uri is required")
	}
	responseType := strings.TrimSpace(req.ResponseType)
	if responseType == "" {
		responseType = "code"
	}
	state := strings.TrimSpace(req.State)
	if state == "" {
		generated, err := randomToken(32)
		if err != nil {
			return nil, err
		}
		state = generated
	}
	scope := trimNonEmpty(req.Scope)
	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" && stringInSliceFold(scope, "openid") {
		generated, err := randomToken(32)
		if err != nil {
			return nil, err
		}
		nonce = generated
	}
	if req.PKCE != nil {
		if err := req.PKCE.Validate(); err != nil {
			return nil, err
		}
	}
	params := url.Values{}
	params.Set("response_type", responseType)
	params.Set("client_id", clientID)
	params.Set("redirect_uri", redirectURI)
	if len(scope) > 0 {
		params.Set("scope", strings.Join(scope, " "))
	}
	params.Set("state", state)
	if nonce != "" {
		params.Set("nonce", nonce)
	}
	if req.PKCE != nil {
		params.Set("code_challenge", req.PKCE.Challenge)
		params.Set("code_challenge_method", string(req.PKCE.Method))
	}
	for key, values := range req.Extra {
		if params.Has(key) {
			continue
		}
		for _, value := range values {
			params.Add(key, value)
		}
	}
	built, err := mergeURLQuery(endpoint, params)
	if err != nil {
		return nil, err
	}
	return &AuthorizationURL{
		URL:      built,
		Endpoint: endpoint,
		State:    state,
		Nonce:    nonce,
		PKCE:     req.PKCE,
		Params:   params,
	}, nil
}

// mergeURLQuery merges params into an absolute endpoint URL, preserving the
// endpoint's existing query parameters and dropping any fragment.
func mergeURLQuery(endpoint string, params url.Values) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return "", fmt.Errorf("authflow: invalid endpoint %q: %w", endpoint, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("authflow: endpoint %q must be absolute HTTP(S)", endpoint)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("authflow: endpoint %q has no host", endpoint)
	}
	query := parsed.Query()
	for key, values := range params {
		query.Del(key)
		for _, value := range values {
			query.Add(key, value)
		}
	}
	parsed.RawQuery = query.Encode()
	parsed.Fragment = ""
	return parsed.String(), nil
}

// AuthorizationResult is a parsed authorization response.
type AuthorizationResult struct {
	Code             string
	State            string
	Error            string
	ErrorDescription string
	ErrorURI         string
	// Issuer is the RFC 9207 iss response parameter.
	Issuer string
	Params url.Values
}

// ParseAuthorizationResponse parses a redirect callback URL (query or fragment
// encoded). When expectedState is non-empty a mismatch returns ErrStateMismatch.
// A response carrying the OAuth error parameter returns both the result and an
// *OAuthError so callers cannot silently treat it as success.
func ParseAuthorizationResponse(callbackURL, expectedState string) (*AuthorizationResult, error) {
	raw := strings.TrimSpace(callbackURL)
	if raw == "" {
		return nil, errors.New("authflow: empty authorization response URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("authflow: invalid authorization response URL: %w", err)
	}
	params := parsed.Query()
	if parsed.Fragment != "" {
		if fragmentParams, ferr := url.ParseQuery(parsed.Fragment); ferr == nil {
			for key, values := range fragmentParams {
				params[key] = values
			}
		}
	}
	result := &AuthorizationResult{
		Code:             strings.TrimSpace(params.Get("code")),
		State:            strings.TrimSpace(params.Get("state")),
		Error:            strings.TrimSpace(params.Get("error")),
		ErrorDescription: strings.TrimSpace(params.Get("error_description")),
		ErrorURI:         strings.TrimSpace(params.Get("error_uri")),
		Issuer:           strings.TrimSpace(params.Get("iss")),
		Params:           params,
	}
	if expected := strings.TrimSpace(expectedState); expected != "" {
		if !EqualConstantTime(result.State, expected) {
			return result, ErrStateMismatch
		}
	}
	if result.Error != "" {
		return result, &OAuthError{
			Code:        result.Error,
			Description: truncateText(result.ErrorDescription, 200),
			URI:         result.ErrorURI,
		}
	}
	if result.Code == "" {
		return result, errors.New("authflow: authorization response carries neither code nor error")
	}
	return result, nil
}

// CodeExchangeRequest describes an authorization code exchange.
type CodeExchangeRequest struct {
	// TokenEndpoint is the realm token endpoint.
	TokenEndpoint string
	// Client authenticates the client.
	Client ClientAuth
	// RedirectURI must be identical to the authorization request value.
	RedirectURI string
	// Code is the authorization code supplied by the user/browser callback.
	Code string
	// PKCE is the verifier pair used for the authorization request.
	PKCE *PKCE
	// DPoP, when set, adds a DPoP proof header bound to the token endpoint.
	DPoP *DPoPKey
	// DPoPNonce is an optional server-provided DPoP nonce.
	DPoPNonce string
}

// ExchangeAuthorizationCode performs the explicit RFC 6749 token request for an
// authorization code. The returned TokenSet is held in memory only.
func (c *Client) ExchangeAuthorizationCode(ctx context.Context, req CodeExchangeRequest) (*TokenSet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tokenEndpoint := strings.TrimSpace(req.TokenEndpoint)
	if tokenEndpoint == "" {
		return nil, errors.New("authflow: token endpoint is required")
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		return nil, errors.New("authflow: authorization code is required")
	}
	form := url.Values{}
	form.Set("grant_type", GrantTypeAuthorizationCode)
	form.Set("code", code)
	if redirectURI := strings.TrimSpace(req.RedirectURI); redirectURI != "" {
		form.Set("redirect_uri", redirectURI)
	}
	if req.PKCE != nil {
		if err := req.PKCE.Validate(); err != nil {
			return nil, err
		}
		form.Set("code_verifier", req.PKCE.Verifier)
	}
	header := http.Header{}
	if err := req.Client.apply(ctx, c, form, header, tokenEndpoint); err != nil {
		return nil, err
	}
	if err := applyDPoPProof(req.DPoP, header, http.MethodPost, tokenEndpoint, "", req.DPoPNonce); err != nil {
		return nil, err
	}
	resp, err := c.postForm(ctx, tokenEndpoint, form, header)
	if err != nil {
		return nil, err
	}
	return decodeTokenResponse(resp, c.Now())
}
