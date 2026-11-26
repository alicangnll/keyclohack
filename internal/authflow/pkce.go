package authflow

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
)

const (
	// PKCEVerifierLength is the generated code verifier length in characters.
	// RFC 7636 allows 43 to 128 characters.
	PKCEVerifierLength = 64
	// PKCEMinVerifierLength is the RFC 7636 minimum verifier length.
	PKCEMinVerifierLength = 43
	// PKCEMaxVerifierLength is the RFC 7636 maximum verifier length.
	PKCEMaxVerifierLength = 128
)

// PKCEMethod is an RFC 7636 code challenge method.
type PKCEMethod string

const (
	// PKCES256 is the SHA-256 code challenge method (recommended by RFC 9700).
	PKCES256 PKCEMethod = "S256"
	// PKCEPlain is the legacy plain code challenge method.
	PKCEPlain PKCEMethod = "plain"
)

// PKCE holds one PKCE verifier/challenge pair.
type PKCE struct {
	Verifier  string
	Challenge string
	Method    PKCEMethod
}

// GeneratePKCE creates a fresh S256 PKCE pair from 48 random bytes.
func GeneratePKCE() (PKCE, error) {
	verifier, err := randomToken(48)
	if err != nil {
		return PKCE{}, err
	}
	return NewPKCE(verifier)
}

// NewPKCE derives the S256 challenge for verifier and validates it.
func NewPKCE(verifier string) (PKCE, error) {
	return NewPKCEWithMethod(verifier, PKCES256)
}

// NewPKCEWithMethod derives the challenge for verifier using method. Only S256
// and plain are supported; plain exists for interoperability tests, not for
// production use.
func NewPKCEWithMethod(verifier string, method PKCEMethod) (PKCE, error) {
	verifier = strings.TrimSpace(verifier)
	if err := ValidateVerifier(verifier); err != nil {
		return PKCE{}, err
	}
	challenge, err := ComputeChallenge(verifier, method)
	if err != nil {
		return PKCE{}, err
	}
	return PKCE{Verifier: verifier, Challenge: challenge, Method: method}, nil
}

// ValidateVerifier checks the RFC 7636 verifier syntax and length.
func ValidateVerifier(verifier string) error {
	if len(verifier) < PKCEMinVerifierLength || len(verifier) > PKCEMaxVerifierLength {
		return fmt.Errorf("authflow: PKCE verifier must be %d-%d characters, got %d",
			PKCEMinVerifierLength, PKCEMaxVerifierLength, len(verifier))
	}
	for _, r := range verifier {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-', r == '.', r == '_', r == '~':
		default:
			return fmt.Errorf("authflow: PKCE verifier contains an invalid character %q", r)
		}
	}
	return nil
}

// Validate checks the whole PKCE pair: verifier syntax, supported method and
// that Challenge is the correct transformation of Verifier.
func (p PKCE) Validate() error {
	if err := ValidateVerifier(p.Verifier); err != nil {
		return err
	}
	challenge, err := ComputeChallenge(p.Verifier, p.Method)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(p.Challenge)) != 1 {
		return fmt.Errorf("authflow: PKCE challenge does not match the verifier")
	}
	return nil
}

// ComputeChallenge derives the RFC 7636 code challenge for verifier.
func ComputeChallenge(verifier string, method PKCEMethod) (string, error) {
	switch method {
	case PKCES256:
		sum := sha256.Sum256([]byte(verifier))
		return b64urlEncode(sum[:]), nil
	case PKCEPlain:
		return verifier, nil
	default:
		return "", fmt.Errorf("authflow: unsupported PKCE method %q", string(method))
	}
}

// EqualConstantTime compares two strings without leaking their contents through
// timing.
func EqualConstantTime(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
