package authflow

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Grant type and token type identifiers used by the flows.
const (
	// GrantTypeAuthorizationCode is the RFC 6749 authorization code grant.
	GrantTypeAuthorizationCode = "authorization_code"
	// GrantTypeDeviceCode is the RFC 8628 device authorization grant.
	GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"
	// GrantTypeTokenExchange is the RFC 8693 token exchange grant.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// GrantTypeCIBA is the OpenID Connect CIBA grant.
	GrantTypeCIBA = "urn:openid:params:grant-type:ciba"
	// GrantTypeRefreshToken is the RFC 6749 refresh token grant.
	GrantTypeRefreshToken = "refresh_token"

	// TokenTypeAccessToken is the RFC 8693 access token token type.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// TokenTypeIDToken is the RFC 8693 ID token token type.
	TokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token"
	// TokenTypeRefreshToken is the RFC 8693 refresh token token type.
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	// TokenTypeJWT is the RFC 8693 JWT token type.
	TokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt"
	// TokenTypeSAML2 is the RFC 8693 SAML 2.0 token type.
	TokenTypeSAML2 = "urn:ietf:params:oauth:token-type:saml2"

	// ClientAssertionTypeJWT is the RFC 7523 client assertion type.
	ClientAssertionTypeJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// TokenSet is an in-memory token endpoint response. Tokens are never written to
// disk, logged or serialized: String, GoString and MarshalJSON redact them.
type TokenSet struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	TokenType    string
	Scope        string
	ExpiresIn    time.Duration
	IssuedAt     time.Time
}

// HasAccessToken reports whether an access token was returned.
func (t *TokenSet) HasAccessToken() bool {
	return t != nil && strings.TrimSpace(t.AccessToken) != ""
}

// IsBearer reports whether the token type is Bearer.
func (t *TokenSet) IsBearer() bool {
	return t != nil && strings.EqualFold(strings.TrimSpace(t.TokenType), "bearer")
}

// Redacted returns a copy with every token value removed.
func (t TokenSet) Redacted() TokenSet {
	return TokenSet{
		TokenType: t.TokenType,
		Scope:     t.Scope,
		ExpiresIn: t.ExpiresIn,
		IssuedAt:  t.IssuedAt,
	}
}

// String implements fmt.Stringer with secrets redacted.
func (t *TokenSet) String() string {
	token := t.Redacted()
	return fmt.Sprintf("TokenSet{type:%q scope:%q expires_in:%s access_token:<redacted> refresh_token:<redacted> id_token:<redacted>}",
		token.TokenType, token.Scope, token.ExpiresIn)
}

// GoString implements fmt.GoStringer with secrets redacted.
func (t *TokenSet) GoString() string { return t.String() }

// MarshalJSON serializes only non-secret metadata, never token values.
func (t TokenSet) MarshalJSON() ([]byte, error) {
	type tokenMeta struct {
		TokenType string `json:"token_type,omitempty"`
		Scope     string `json:"scope,omitempty"`
		ExpiresIn int64  `json:"expires_in,omitempty"`
		IssuedAt  string `json:"issued_at,omitempty"`
		Redacted  bool   `json:"redacted"`
	}
	meta := tokenMeta{TokenType: t.TokenType, Scope: t.Scope, Redacted: true}
	if t.ExpiresIn > 0 {
		meta.ExpiresIn = int64(t.ExpiresIn / time.Second)
	}
	if !t.IssuedAt.IsZero() {
		meta.IssuedAt = t.IssuedAt.UTC().Format(time.RFC3339)
	}
	return json.Marshal(meta)
}

// Credentials are caller-supplied user credentials or tokens. The engine never
// prompts for, generates, stores or logs them: they are consumed only by the
// explicit request struct or Apply helper that names them. Credentials redact
// their values in String, GoString and JSON.
type Credentials struct {
	Username     string
	Password     string
	AccessToken  string
	IDToken      string
	LoginHint    string
	UserCode     string
	SubjectToken string
	ActorToken   string
}

// LoginHintValue returns the explicit login hint, falling back to the username.
func (c Credentials) LoginHintValue() string {
	if hint := strings.TrimSpace(c.LoginHint); hint != "" {
		return hint
	}
	return strings.TrimSpace(c.Username)
}

// SubjectTokenValue returns the supplied subject token, falling back to the
// supplied access token.
func (c Credentials) SubjectTokenValue() string {
	if token := strings.TrimSpace(c.SubjectToken); token != "" {
		return token
	}
	return strings.TrimSpace(c.AccessToken)
}

// ApplyCIBA fills a CIBA request from supplied credentials. Values already set
// on the request win; the helper only fills empty fields.
func (c Credentials) ApplyCIBA(req *CIBARequest) {
	if req == nil {
		return
	}
	if strings.TrimSpace(req.LoginHint) == "" {
		req.LoginHint = c.LoginHintValue()
	}
	if strings.TrimSpace(req.IDTokenHint) == "" {
		req.IDTokenHint = strings.TrimSpace(c.IDToken)
	}
	if strings.TrimSpace(req.UserCode) == "" {
		req.UserCode = strings.TrimSpace(c.UserCode)
	}
}

// ApplyTokenExchange fills a token exchange request from supplied credentials.
// Values already set on the request win; the helper only fills empty fields.
func (c Credentials) ApplyTokenExchange(req *TokenExchangeRequest) {
	if req == nil {
		return
	}
	if strings.TrimSpace(req.SubjectToken) == "" {
		req.SubjectToken = c.SubjectTokenValue()
	}
	if strings.TrimSpace(req.ActorToken) == "" {
		req.ActorToken = strings.TrimSpace(c.ActorToken)
	}
}

// Redacted returns a copy with every secret value removed.
func (c Credentials) Redacted() Credentials {
	redacted := Credentials{LoginHint: c.LoginHint}
	redactIfSet := func(value string) string {
		if value != "" {
			return "<redacted>"
		}
		return ""
	}
	redacted.Username = redactIfSet(c.Username)
	redacted.Password = redactIfSet(c.Password)
	redacted.AccessToken = redactIfSet(c.AccessToken)
	redacted.IDToken = redactIfSet(c.IDToken)
	redacted.UserCode = redactIfSet(c.UserCode)
	redacted.SubjectToken = redactIfSet(c.SubjectToken)
	redacted.ActorToken = redactIfSet(c.ActorToken)
	return redacted
}

// String implements fmt.Stringer with secrets redacted.
func (c Credentials) String() string {
	redacted := c.Redacted()
	return fmt.Sprintf("Credentials{username:%q password:%q access_token:%q id_token:%q login_hint:%q user_code:%q}",
		redacted.Username, redacted.Password, redacted.AccessToken, redacted.IDToken,
		redacted.LoginHint, redacted.UserCode)
}

// GoString implements fmt.GoStringer with secrets redacted.
func (c Credentials) GoString() string { return c.String() }

// MarshalJSON serializes only the presence of supplied values, never the values
// themselves, so accidental report or log serialization cannot leak them.
func (c Credentials) MarshalJSON() ([]byte, error) {
	type credentialPresence struct {
		Username     bool `json:"username"`
		Password     bool `json:"password"`
		AccessToken  bool `json:"access_token"`
		IDToken      bool `json:"id_token"`
		LoginHint    bool `json:"login_hint"`
		UserCode     bool `json:"user_code"`
		SubjectToken bool `json:"subject_token"`
		ActorToken   bool `json:"actor_token"`
		Redacted     bool `json:"redacted"`
	}
	return json.Marshal(credentialPresence{
		Username:     c.Username != "",
		Password:     c.Password != "",
		AccessToken:  c.AccessToken != "",
		IDToken:      c.IDToken != "",
		LoginHint:    c.LoginHint != "",
		UserCode:     c.UserCode != "",
		SubjectToken: c.SubjectToken != "",
		ActorToken:   c.ActorToken != "",
		Redacted:     true,
	})
}

// decodeTokenResponse validates and decodes a token endpoint response. Tokens
// stay in the returned TokenSet; nothing is logged or persisted.
func decodeTokenResponse(resp *Response, now time.Time) (*TokenSet, error) {
	obj, err := resp.JSONObject()
	if err != nil {
		if resp.Status >= 400 {
			if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
				return nil, oauthErr
			}
			return nil, fmt.Errorf("authflow: token endpoint returned HTTP %d without a JSON error body", resp.Status)
		}
		return nil, fmt.Errorf("authflow: token endpoint returned a non-JSON response (HTTP %d)", resp.Status)
	}
	if oauthErr := oauthErrorFromResponse(resp); oauthErr != nil {
		return nil, oauthErr
	}
	if resp.Status >= 400 {
		return nil, &OAuthError{StatusCode: resp.Status, Code: "http_error"}
	}
	token := &TokenSet{
		AccessToken:  jsonString(obj, "access_token"),
		RefreshToken: jsonString(obj, "refresh_token"),
		IDToken:      jsonString(obj, "id_token"),
		TokenType:    jsonString(obj, "token_type"),
		Scope:        jsonString(obj, "scope"),
		IssuedAt:     now,
	}
	if seconds, ok := jsonInt64(obj, "expires_in"); ok && seconds > 0 {
		token.ExpiresIn = time.Duration(seconds) * time.Second
	}
	if !token.HasAccessToken() {
		return nil, fmt.Errorf("authflow: token endpoint response (HTTP %d) has no access_token", resp.Status)
	}
	return token, nil
}
