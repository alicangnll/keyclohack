package authflow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// TokenExchangeRequest is an RFC 8693 token exchange.
type TokenExchangeRequest struct {
	// TokenEndpoint is the realm token endpoint.
	TokenEndpoint string
	// Client authenticates the client.
	Client ClientAuth
	// SubjectToken is the caller-supplied token being exchanged.
	SubjectToken string
	// SubjectTokenType identifies SubjectToken (default: access token).
	SubjectTokenType string
	// RequestedTokenType optionally requests an output token type.
	RequestedTokenType string
	// Audience restricts the issued token audience.
	Audience []string
	// Resource requests a specific resource (RFC 8707).
	Resource []string
	// Scope restricts the issued token scope.
	Scope []string
	// ActorToken is an optional caller-supplied actor token.
	ActorToken string
	// ActorTokenType identifies ActorToken.
	ActorTokenType string
	// Credentials optionally fills a missing subject and actor token from
	// caller-supplied tokens; explicit request fields win.
	Credentials *Credentials
	// DPoP, when set, adds a DPoP proof header bound to the token endpoint.
	DPoP *DPoPKey
	// DPoPNonce is an optional server-provided DPoP nonce.
	DPoPNonce string
}

// ExchangeToken performs the explicit RFC 8693 token exchange. Both the subject
// token and any issued token remain in memory only; nothing is logged.
func (c *Client) ExchangeToken(ctx context.Context, req TokenExchangeRequest) (*TokenSet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Credentials != nil {
		// Fill only empty token fields from caller-supplied tokens.
		req.Credentials.ApplyTokenExchange(&req)
	}
	tokenEndpoint := strings.TrimSpace(req.TokenEndpoint)
	if tokenEndpoint == "" {
		return nil, errors.New("authflow: token endpoint is required")
	}
	subjectToken := strings.TrimSpace(req.SubjectToken)
	if subjectToken == "" {
		return nil, errors.New("authflow: subject_token is required")
	}
	subjectTokenType := strings.TrimSpace(req.SubjectTokenType)
	if subjectTokenType == "" {
		subjectTokenType = TokenTypeAccessToken
	}
	form := url.Values{}
	form.Set("grant_type", GrantTypeTokenExchange)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", subjectTokenType)
	if requested := strings.TrimSpace(req.RequestedTokenType); requested != "" {
		form.Set("requested_token_type", requested)
	}
	if len(req.Audience) > 0 {
		form.Set("audience", strings.Join(trimNonEmpty(req.Audience), " "))
	}
	if len(req.Resource) > 0 {
		form.Set("resource", strings.Join(trimNonEmpty(req.Resource), " "))
	}
	if len(req.Scope) > 0 {
		form.Set("scope", strings.Join(trimNonEmpty(req.Scope), " "))
	}
	if actorToken := strings.TrimSpace(req.ActorToken); actorToken != "" {
		form.Set("actor_token", actorToken)
		actorTokenType := strings.TrimSpace(req.ActorTokenType)
		if actorTokenType == "" {
			actorTokenType = TokenTypeAccessToken
		}
		form.Set("actor_token_type", actorTokenType)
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
	if token, err := decodeTokenResponse(resp, c.Now()); err == nil {
		return token, nil
	} else if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
		return nil, oauthErr
	} else {
		return nil, fmt.Errorf("authflow: token exchange failed: %w", err)
	}
}
