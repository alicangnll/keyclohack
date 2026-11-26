package authflow

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ClientAuthMethod is an OAuth token endpoint client authentication method.
type ClientAuthMethod string

const (
	// ClientAuthNone is a public client that authenticates with client_id only.
	ClientAuthNone ClientAuthMethod = "none"
	// ClientAuthSecretBasic is HTTP Basic client authentication.
	ClientAuthSecretBasic ClientAuthMethod = "client_secret_basic"
	// ClientAuthSecretPost is form-encoded client authentication.
	ClientAuthSecretPost ClientAuthMethod = "client_secret_post"
	// ClientAuthPrivateKeyJWT is RFC 7523 private_key_jwt authentication.
	ClientAuthPrivateKeyJWT ClientAuthMethod = "private_key_jwt"

	// clientAssertionLifetime bounds a generated client assertion.
	clientAssertionLifetime = 5 * time.Minute
)

// ClientAuth describes how the engine authenticates a client at a token-like
// endpoint. It carries secrets only in memory and redacts them in String.
type ClientAuth struct {
	ClientID     string
	ClientSecret string
	Method       ClientAuthMethod
	// PrivateKey signs private_key_jwt client assertions (ES256).
	PrivateKey *SigningKey
	// KeyID is the optional assertion key id.
	KeyID string
}

// EffectiveMethod returns the explicitly configured method, or a method derived
// from the supplied secret.
func (a ClientAuth) EffectiveMethod() ClientAuthMethod {
	switch a.Method {
	case ClientAuthNone, ClientAuthSecretBasic, ClientAuthSecretPost, ClientAuthPrivateKeyJWT:
		return a.Method
	}
	if strings.TrimSpace(a.ClientSecret) != "" {
		return ClientAuthSecretBasic
	}
	return ClientAuthNone
}

// Redacted returns a copy with the client secret removed.
func (a ClientAuth) Redacted() ClientAuth {
	redacted := a
	if redacted.ClientSecret != "" {
		redacted.ClientSecret = "<redacted>"
	}
	return redacted
}

// String implements fmt.Stringer with secrets redacted.
func (a ClientAuth) String() string {
	redacted := a.Redacted()
	return fmt.Sprintf("ClientAuth{client_id:%q method:%q secret:%q}", redacted.ClientID, redacted.EffectiveMethod(), redacted.ClientSecret)
}

// GoString implements fmt.GoStringer with secrets redacted.
func (a ClientAuth) GoString() string { return a.String() }

// validate checks the credentials needed by the effective method.
func (a ClientAuth) validate() error {
	if strings.TrimSpace(a.ClientID) == "" {
		return fmt.Errorf("authflow: client_id is required")
	}
	switch a.EffectiveMethod() {
	case ClientAuthSecretBasic, ClientAuthSecretPost:
		if strings.TrimSpace(a.ClientSecret) == "" {
			return fmt.Errorf("authflow: client_secret is required for %s authentication", a.EffectiveMethod())
		}
	case ClientAuthPrivateKeyJWT:
		if a.PrivateKey == nil {
			return fmt.Errorf("authflow: a signing key is required for private_key_jwt authentication")
		}
	}
	return nil
}

// apply adds the client authentication parameters to form and/or header.
func (a ClientAuth) apply(ctx context.Context, c *Client, form url.Values, header http.Header, audience string) error {
	if err := a.validate(); err != nil {
		return err
	}
	switch a.EffectiveMethod() {
	case ClientAuthSecretBasic:
		header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(a.ClientID+":"+a.ClientSecret)))
	case ClientAuthSecretPost:
		form.Set("client_id", a.ClientID)
		form.Set("client_secret", a.ClientSecret)
	case ClientAuthPrivateKeyJWT:
		assertion, err := a.ClientAssertion(c.Now(), audience)
		if err != nil {
			return err
		}
		form.Set("client_id", a.ClientID)
		form.Set("client_assertion_type", ClientAssertionTypeJWT)
		form.Set("client_assertion", assertion)
	default:
		form.Set("client_id", a.ClientID)
	}
	return nil
}

// ClientAssertion builds an RFC 7523 JWT bearer client assertion for audience.
func (a ClientAuth) ClientAssertion(now time.Time, audience string) (string, error) {
	if a.PrivateKey == nil {
		return "", fmt.Errorf("authflow: no signing key for client assertion")
	}
	if strings.TrimSpace(a.ClientID) == "" {
		return "", fmt.Errorf("authflow: client_id is required for a client assertion")
	}
	audience = strings.TrimSpace(audience)
	if audience == "" {
		return "", fmt.Errorf("authflow: assertion audience is required")
	}
	jti, err := randomToken(16)
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss": a.ClientID,
		"sub": a.ClientID,
		"aud": audience,
		"jti": jti,
		"iat": now.Unix(),
		"exp": now.Add(clientAssertionLifetime).Unix(),
	}
	header := map[string]any{"typ": "JWT"}
	if kid := strings.TrimSpace(a.KeyID); kid != "" {
		header["kid"] = kid
	} else if kid := strings.TrimSpace(a.PrivateKey.Kid); kid != "" {
		header["kid"] = kid
	}
	return a.PrivateKey.Sign(header, claims)
}
