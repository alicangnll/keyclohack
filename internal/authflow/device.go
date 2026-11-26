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

// ErrDeviceAuthorizationExpired reports that a device authorization expired
// before the user approved it.
var ErrDeviceAuthorizationExpired = errors.New("authflow: device authorization expired")

// DeviceAuthorizationRequest starts an RFC 8628 device authorization.
type DeviceAuthorizationRequest struct {
	// DeviceAuthorizationEndpoint is the realm device_authorization_endpoint.
	DeviceAuthorizationEndpoint string
	// Client authenticates the client.
	Client ClientAuth
	// Scope is the requested scope list.
	Scope []string
	// DPoP, when set, adds a DPoP proof header bound to the device endpoint.
	DPoP *DPoPKey
	// DPoPNonce is an optional server-provided DPoP nonce.
	DPoPNonce string
}

// DeviceAuthorization is the RFC 8628 device authorization response. The user
// code is meant to be shown to the user out-of-band; the engine never submits it.
type DeviceAuthorization struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresIn               time.Duration
	Interval                time.Duration
	IssuedAt                time.Time
}

// StartDeviceAuthorization performs the explicit device authorization request.
func (c *Client) StartDeviceAuthorization(ctx context.Context, req DeviceAuthorizationRequest) (*DeviceAuthorization, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := strings.TrimSpace(req.DeviceAuthorizationEndpoint)
	if endpoint == "" {
		return nil, errors.New("authflow: device authorization endpoint is required")
	}
	form := url.Values{}
	if err := req.Client.apply(ctx, c, form, http.Header{}, endpoint); err != nil {
		return nil, err
	}
	if scope := trimNonEmpty(req.Scope); len(scope) > 0 {
		form.Set("scope", strings.Join(scope, " "))
	}
	header := http.Header{}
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
		return nil, fmt.Errorf("authflow: device authorization returned a non-JSON response (HTTP %d)", resp.Status)
	}
	if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
		return nil, oauthErr
	}
	if resp.Status >= 400 {
		return nil, &OAuthError{StatusCode: resp.Status, Code: "http_error"}
	}
	device := &DeviceAuthorization{
		DeviceCode:              jsonString(obj, "device_code"),
		UserCode:                jsonString(obj, "user_code"),
		VerificationURI:         jsonString(obj, "verification_uri"),
		VerificationURIComplete: jsonString(obj, "verification_uri_complete"),
		IssuedAt:                c.Now(),
	}
	if device.VerificationURI == "" {
		device.VerificationURI = jsonString(obj, "verification_url")
	}
	if device.DeviceCode == "" {
		return nil, errors.New("authflow: device authorization response has no device_code")
	}
	if seconds, ok := jsonInt64(obj, "expires_in"); ok && seconds > 0 {
		device.ExpiresIn = time.Duration(seconds) * time.Second
	}
	if seconds, ok := jsonInt64(obj, "interval"); ok && seconds > 0 {
		device.Interval = time.Duration(seconds) * time.Second
	}
	if device.Interval <= 0 {
		device.Interval = DefaultPollInterval
	}
	return device, nil
}

// DeviceTokenRequest polls the token endpoint for a device authorization.
type DeviceTokenRequest struct {
	// TokenEndpoint is the realm token endpoint.
	TokenEndpoint string
	// Client authenticates the client.
	Client ClientAuth
	// DPoP, when set, adds a DPoP proof header bound to the token endpoint.
	DPoP *DPoPKey
	// DPoPNonce is an optional server-provided DPoP nonce. A slow_down response
	// may carry a new nonce; the caller can update it between polls only when
	// polling manually. PollDeviceToken retries with the configured nonce.
	DPoPNonce string
}

// PollDeviceToken polls the token endpoint until the user approves or denies the
// device authorization, the authorization expires, or ctx is done. The first
// poll is immediate; subsequent polls wait for the advertised interval. All
// waits use the engine sleep function so tests are fast and deterministic.
func (c *Client) PollDeviceToken(ctx context.Context, req DeviceTokenRequest, authorization *DeviceAuthorization) (*TokenSet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if authorization == nil {
		return nil, errors.New("authflow: device authorization is required")
	}
	if strings.TrimSpace(authorization.DeviceCode) == "" {
		return nil, errors.New("authflow: device authorization has no device_code")
	}
	tokenEndpoint := strings.TrimSpace(req.TokenEndpoint)
	if tokenEndpoint == "" {
		return nil, errors.New("authflow: token endpoint is required")
	}
	interval := authorization.Interval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	var deadline time.Time
	if authorization.ExpiresIn > 0 {
		deadline = authorization.IssuedAt.Add(authorization.ExpiresIn)
	}
	for attempt := 0; attempt < maxPollAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !deadline.IsZero() && !c.Now().Before(deadline) {
			return nil, ErrDeviceAuthorizationExpired
		}
		form := url.Values{}
		form.Set("grant_type", GrantTypeDeviceCode)
		form.Set("device_code", authorization.DeviceCode)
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
		token, err := decodeTokenResponse(resp, c.Now())
		if err == nil {
			return token, nil
		}
		var oauthErr *OAuthError
		if !errors.As(err, &oauthErr) {
			return nil, err
		}
		switch oauthErr.Code {
		case "authorization_pending":
			// Keep polling.
		case "slow_down":
			interval += 5 * time.Second
		case "expired_token":
			return nil, fmt.Errorf("%w: %s", ErrDeviceAuthorizationExpired, oauthErr.Code)
		case "access_denied":
			return nil, err
		default:
			return nil, err
		}
		if err := c.wait(ctx, interval); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: poll attempt limit reached", ErrDeviceAuthorizationExpired)
}

// applyDPoPProof adds an RFC 9449 DPoP proof header when key is set.
func applyDPoPProof(key *DPoPKey, header http.Header, method, endpoint, accessToken, nonce string) error {
	if key == nil {
		return nil
	}
	proof, err := key.Proof(DPoPProofOptions{
		HTM:         method,
		HTU:         endpoint,
		AccessToken: accessToken,
		Nonce:       nonce,
	})
	if err != nil {
		return err
	}
	header.Set("DPoP", proof)
	return nil
}
