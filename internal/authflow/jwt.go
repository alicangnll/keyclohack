package authflow

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	// algES256 is the only JWS algorithm the engine signs and verifies.
	algES256 = "ES256"
)

// SigningKey is an in-memory ES256 (ECDSA P-256) signing key used for client
// assertions and DPoP proofs. The private key is never serialized.
type SigningKey struct {
	key *ecdsa.PrivateKey
	// Kid is the optional JWS key id.
	Kid string
}

// GenerateSigningKey creates a fresh P-256 signing key.
func GenerateSigningKey() (*SigningKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("authflow: generate signing key: %w", err)
	}
	return &SigningKey{key: key}, nil
}

// NewSigningKey wraps an existing P-256 private key.
func NewSigningKey(key *ecdsa.PrivateKey, kid string) (*SigningKey, error) {
	if key == nil {
		return nil, errors.New("authflow: nil signing key")
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("authflow: only P-256 signing keys are supported")
	}
	return &SigningKey{key: key, Kid: strings.TrimSpace(kid)}, nil
}

// PublicKey returns the key's public half.
func (k *SigningKey) PublicKey() *ecdsa.PublicKey {
	if k == nil || k.key == nil {
		return nil
	}
	return &k.key.PublicKey
}

// PublicJWK returns the RFC 7517 public JWK representation.
func (k *SigningKey) PublicJWK() map[string]any {
	if k == nil || k.key == nil {
		return nil
	}
	return ecPublicJWK(&k.key.PublicKey)
}

// Thumbprint returns the RFC 7638 JWK SHA-256 thumbprint.
func (k *SigningKey) Thumbprint() (string, error) {
	return ecJWKThumbprint(k.PublicJWK())
}

// String implements fmt.Stringer without exposing private key material.
func (k *SigningKey) String() string {
	if k == nil || k.key == nil {
		return "SigningKey{<nil>}"
	}
	thumbprint, _ := k.Thumbprint()
	return fmt.Sprintf("SigningKey{alg:%s kid:%q thumbprint:%s}", algES256, k.Kid, thumbprint)
}

// Sign creates a compact JWS over claims. The alg header is forced to ES256; a
// caller-supplied alg that disagrees is rejected.
func (k *SigningKey) Sign(header, claims map[string]any) (string, error) {
	if k == nil || k.key == nil {
		return "", errors.New("authflow: no signing key configured")
	}
	merged := make(map[string]any, len(header)+2)
	for key, value := range header {
		merged[key] = value
	}
	if raw, ok := merged["alg"]; ok {
		if alg, _ := raw.(string); !strings.EqualFold(strings.TrimSpace(alg), algES256) {
			return "", fmt.Errorf("authflow: signing key only supports %s, not %v", algES256, raw)
		}
	}
	merged["alg"] = algES256
	return signJWTES256(k.key, merged, claims)
}

// signJWTES256 signs header and claims as a compact ES256 JWS.
func signJWTES256(key *ecdsa.PrivateKey, header, claims map[string]any) (string, error) {
	if key == nil {
		return "", errors.New("authflow: nil private key")
	}
	if claims == nil {
		return "", errors.New("authflow: nil claims")
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("authflow: encode JWT header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("authflow: encode JWT claims: %w", err)
	}
	signingInput := b64urlEncode(headerJSON) + "." + b64urlEncode(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", fmt.Errorf("authflow: sign JWT: %w", err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signingInput + "." + b64urlEncode(signature), nil
}

// parsedJWT is a decoded but not yet verified compact JWS.
type parsedJWT struct {
	Header       map[string]any
	Claims       map[string]any
	SigningInput string
	Signature    []byte
}

// parseJWT decodes header, claims and signature segments without verifying them.
func parseJWT(token string) (*parsedJWT, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("authflow: JWT must have three parts, got %d", len(parts))
	}
	headerBytes, err := b64urlDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("authflow: decode JWT header: %w", err)
	}
	header, err := decodeJSONObject(headerBytes)
	if err != nil {
		return nil, fmt.Errorf("authflow: decode JWT header JSON: %w", err)
	}
	claimsBytes, err := b64urlDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("authflow: decode JWT claims: %w", err)
	}
	claims, err := decodeJSONObject(claimsBytes)
	if err != nil {
		return nil, fmt.Errorf("authflow: decode JWT claims JSON: %w", err)
	}
	// An empty third segment is a valid compact JWS for alg=none; the
	// validator rejects it explicitly. Keep it as a nil signature so the
	// rejection reason is the algorithm, not the encoding.
	var signature []byte
	if strings.TrimSpace(parts[2]) != "" {
		signature, err = b64urlDecode(parts[2])
		if err != nil {
			return nil, fmt.Errorf("authflow: decode JWT signature: %w", err)
		}
	}
	return &parsedJWT{
		Header:       header,
		Claims:       claims,
		SigningInput: parts[0] + "." + parts[1],
		Signature:    signature,
	}, nil
}

// verifyES256 verifies a JOSE ES256 signature (r || s, 32 bytes each).
func verifyES256(publicKey *ecdsa.PublicKey, signingInput string, signature []byte) error {
	if publicKey == nil {
		return errors.New("authflow: nil public key")
	}
	if len(signature) != 64 {
		return fmt.Errorf("authflow: ES256 signature must be 64 bytes, got %d", len(signature))
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	digest := sha256.Sum256([]byte(signingInput))
	if !ecdsa.Verify(publicKey, digest[:], r, s) {
		return errors.New("authflow: JWT signature verification failed")
	}
	return nil
}

// ecPublicJWK renders a P-256 public key as an RFC 7517 JWK.
func ecPublicJWK(publicKey *ecdsa.PublicKey) map[string]any {
	if publicKey == nil || publicKey.Curve == nil {
		return nil
	}
	size := (publicKey.Curve.Params().BitSize + 7) / 8
	x := make([]byte, size)
	y := make([]byte, size)
	publicKey.X.FillBytes(x)
	publicKey.Y.FillBytes(y)
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   b64urlEncode(x),
		"y":   b64urlEncode(y),
	}
}

// parseECPublicJWK parses a P-256 public JWK. Embedded private key material and
// symmetric keys are rejected outright.
func parseECPublicJWK(jwk map[string]any) (*ecdsa.PublicKey, error) {
	if jwk == nil {
		return nil, errors.New("authflow: missing JWK")
	}
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
		if _, ok := jwk[private]; ok {
			return nil, fmt.Errorf("authflow: JWK must not contain private key material (%q)", private)
		}
	}
	kty := jsonString(jwk, "kty")
	if !strings.EqualFold(kty, "EC") {
		return nil, fmt.Errorf("authflow: only EC JWKs are supported, got kty %q", kty)
	}
	if crv := jsonString(jwk, "crv"); !strings.EqualFold(crv, "P-256") {
		return nil, fmt.Errorf("authflow: only P-256 JWKs are supported, got crv %q", crv)
	}
	xBytes, err := b64urlDecode(jsonString(jwk, "x"))
	if err != nil || len(xBytes) == 0 || len(xBytes) > 32 {
		return nil, errors.New("authflow: JWK has an invalid x coordinate")
	}
	yBytes, err := b64urlDecode(jsonString(jwk, "y"))
	if err != nil || len(yBytes) == 0 || len(yBytes) > 32 {
		return nil, errors.New("authflow: JWK has an invalid y coordinate")
	}
	publicKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	if !publicKey.Curve.IsOnCurve(publicKey.X, publicKey.Y) {
		return nil, errors.New("authflow: JWK point is not on the P-256 curve")
	}
	return publicKey, nil
}

// ecJWKThumbprint computes the RFC 7638 SHA-256 JWK thumbprint.
func ecJWKThumbprint(jwk map[string]any) (string, error) {
	if _, err := parseECPublicJWK(jwk); err != nil {
		return "", err
	}
	type ecThumbprint struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	canonical, err := json.Marshal(ecThumbprint{Crv: "P-256", Kty: "EC", X: jsonString(jwk, "x"), Y: jsonString(jwk, "y")})
	if err != nil {
		return "", fmt.Errorf("authflow: encode JWK thumbprint: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return b64urlEncode(sum[:]), nil
}
