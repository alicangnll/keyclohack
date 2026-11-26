package authflow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CIBARequest initiates OpenID Connect CIBA backchannel authentication.
type CIBARequest struct {
	// Endpoint is the realm backchannel_authentication_endpoint.
	Endpoint string
	// Client authenticates the client.
	Client ClientAuth
	// Scope is the required CIBA scope list.
	Scope []string
	// LoginHint is a supplied user identifier (username, email or phone). The
	// engine never derives it or prompts for it.
	LoginHint string
	// LoginHintToken is a supplied login hint token.
	LoginHintToken string
	// IDTokenHint is a supplied ID token hint.
	IDTokenHint string
	// UserCode is an optional user code supplied by the caller.
	UserCode string
	// BindingMessage is shown to the user in the authentication device.
	BindingMessage string
	// RequestedExpiry is the requested auth_req_id lifetime.
	RequestedExpiry time.Duration
	// Credentials optionally fills the user hints above from caller-supplied
	// credentials; explicit request fields win.
	Credentials *Credentials
	// DPoP, when set, adds a DPoP proof header bound to the CIBA endpoint.
	DPoP *DPoPKey
	// DPoPNonce is an optional server-provided DPoP nonce.
	DPoPNonce string
}

// CIBAAuthorization is the CIBA initiation response. The auth request id is kept
// in memory only and polling is left to the caller.
type CIBAAuthorization struct {
	AuthReqID string
	ExpiresIn time.Duration
	Interval  time.Duration
	IssuedAt  time.Time
}

// InitiateBackchannelAuthentication performs the explicit CIBA initiation
// request. The caller must supply the user hint/token; the engine does not
// resolve users or push anything to a user device itself.
func (c *Client) InitiateBackchannelAuthentication(ctx context.Context, req CIBARequest) (*CIBAAuthorization, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		return nil, errors.New("authflow: CIBA endpoint is required")
	}
	if req.Credentials != nil {
		// Fill only empty hint fields from caller-supplied credentials.
		req.Credentials.ApplyCIBA(&req)
	}
	scope := trimNonEmpty(req.Scope)
	if len(scope) == 0 {
		return nil, errors.New("authflow: CIBA requires a scope")
	}
	loginHint := strings.TrimSpace(req.LoginHint)
	loginHintToken := strings.TrimSpace(req.LoginHintToken)
	idTokenHint := strings.TrimSpace(req.IDTokenHint)
	userCode := strings.TrimSpace(req.UserCode)
	if loginHint == "" && loginHintToken == "" && idTokenHint == "" && userCode == "" {
		return nil, errors.New("authflow: CIBA requires one of login_hint, login_hint_token, id_token_hint or user_code")
	}
	form := url.Values{}
	form.Set("scope", strings.Join(scope, " "))
	if loginHint != "" {
		form.Set("login_hint", loginHint)
	}
	if loginHintToken != "" {
		form.Set("login_hint_token", loginHintToken)
	}
	if idTokenHint != "" {
		form.Set("id_token_hint", idTokenHint)
	}
	if userCode != "" {
		form.Set("user_code", userCode)
	}
	if message := strings.TrimSpace(req.BindingMessage); message != "" {
		form.Set("binding_message", message)
	}
	if req.RequestedExpiry > 0 {
		form.Set("requested_expiry", fmt.Sprintf("%d", int64(req.RequestedExpiry/time.Second)))
	}
	header := http.Header{}
	if err := req.Client.apply(ctx, c, form, header, endpoint); err != nil {
		return nil, err
	}
	if err := applyDPoPProof(req.DPoP, header, http.MethodPost, endpoint, "", req.DPoPNonce); err != nil {
		return nil, err
	}
	resp, err := c.postForm(ctx, endpoint, form, header)
	if err != nil {
		return nil, err
	}
	obj, err := resp.JSONObject()
	if err != nil {
		if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
			return nil, oauthErr
		}
		return nil, fmt.Errorf("authflow: CIBA endpoint returned a non-JSON response (HTTP %d)", resp.Status)
	}
	if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
		return nil, oauthErr
	}
	if resp.Status >= 400 {
		return nil, &OAuthError{StatusCode: resp.Status, Code: "http_error"}
	}
	authorization := &CIBAAuthorization{
		AuthReqID: jsonString(obj, "auth_req_id"),
		IssuedAt:  c.Now(),
	}
	if authorization.AuthReqID == "" {
		return nil, errors.New("authflow: CIBA response has no auth_req_id")
	}
	if seconds, ok := jsonInt64(obj, "expires_in"); ok && seconds > 0 {
		authorization.ExpiresIn = time.Duration(seconds) * time.Second
	}
	if seconds, ok := jsonInt64(obj, "interval"); ok && seconds > 0 {
		authorization.Interval = time.Duration(seconds) * time.Second
	}
	return authorization, nil
}
