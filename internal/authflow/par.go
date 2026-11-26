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

// PARRequest is an RFC 9126 pushed authorization request.
type PARRequest struct {
	// Endpoint is the realm pushed_authorization_request_endpoint.
	Endpoint string
	// Client authenticates the client at the PAR endpoint.
	Client ClientAuth
	// Authorization is the same authorization request that would otherwise be
	// sent to the authorization endpoint. Its Endpoint field is ignored.
	Authorization AuthorizationRequest
	// DPoP, when set, adds a DPoP proof header bound to the PAR endpoint.
	DPoP *DPoPKey
	// DPoPNonce is an optional server-provided DPoP nonce.
	DPoPNonce string
}

// PARResult is an RFC 9126 pushed authorization response.
type PARResult struct {
	RequestURI string
	ExpiresIn  time.Duration
}

// PushAuthorizationRequest pushes authorization parameters to the PAR endpoint.
// It returns the request_uri the caller must place in the authorization URL.
func (c *Client) PushAuthorizationRequest(ctx context.Context, req PARRequest) (*PARResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		return nil, errors.New("authflow: PAR endpoint is required")
	}
	authorization := req.Authorization
	authorization.Endpoint = endpoint
	prepared, err := BuildAuthorizationURL(authorization)
	if err != nil {
		return nil, err
	}
	form := cloneValues(prepared.Params)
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
		return nil, fmt.Errorf("authflow: PAR endpoint returned a non-JSON response (HTTP %d)", resp.Status)
	}
	if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
		return nil, oauthErr
	}
	if resp.Status >= 400 {
		return nil, &OAuthError{StatusCode: resp.Status, Code: "http_error"}
	}
	result := &PARResult{RequestURI: jsonString(obj, "request_uri")}
	if result.RequestURI == "" {
		return nil, errors.New("authflow: PAR response has no request_uri")
	}
	if seconds, ok := jsonInt64(obj, "expires_in"); ok && seconds > 0 {
		result.ExpiresIn = time.Duration(seconds) * time.Second
	}
	return result, nil
}

// BuildPARAuthorizationURL builds the front-channel authorization URL for a
// pushed request: authorization_endpoint?client_id=...&request_uri=... .
func BuildPARAuthorizationURL(authEndpoint, clientID, requestURI string) (string, error) {
	authEndpoint = strings.TrimSpace(authEndpoint)
	if authEndpoint == "" {
		return "", errors.New("authflow: authorization endpoint is required")
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return "", errors.New("authflow: client_id is required")
	}
	requestURI = strings.TrimSpace(requestURI)
	if requestURI == "" {
		return "", errors.New("authflow: request_uri is required")
	}
	params := url.Values{}
	params.Set("client_id", clientID)
	params.Set("request_uri", requestURI)
	return mergeURLQuery(authEndpoint, params)
}

// cloneValues returns a deep copy of values.
func cloneValues(values url.Values) url.Values {
	if values == nil {
		return url.Values{}
	}
	out := make(url.Values, len(values))
	for key, items := range values {
		out[key] = append([]string(nil), items...)
	}
	return out
}
