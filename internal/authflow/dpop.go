package authflow

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// DPoPProofType is the RFC 9449 JWT typ header value.
	DPoPProofType = "dpop+jwt"
	// defaultDPoPMaxAge is how old a proof may be by default.
	defaultDPoPMaxAge = 5 * time.Minute
	// defaultDPoPClockSkew tolerates small clock differences.
	defaultDPoPClockSkew = 60 * time.Second
)

// ProofError describes an invalid DPoP proof. It never contains proof secrets.
type ProofError struct {
	Reason string
}

// Error implements error.
func (e *ProofError) Error() string {
	if e == nil {
		return "authflow: invalid DPoP proof"
	}
	return "authflow: invalid DPoP proof: " + e.Reason
}

// proofErrorf builds a ProofError.
func proofErrorf(format string, args ...any) error {
	return &ProofError{Reason: fmt.Sprintf(format, args...)}
}

// DPoPKey is an in-memory P-256 key used to create DPoP proofs. The private key
// is never serialized; only the public JWK is embedded in proofs.
type DPoPKey struct {
	key *ecdsa.PrivateKey
}

// GenerateDPoPKey creates a fresh P-256 DPoP key.
func GenerateDPoPKey() (*DPoPKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("authflow: generate DPoP key: %w", err)
	}
	return &DPoPKey{key: key}, nil
}

// NewDPoPKey wraps an existing P-256 private key.
func NewDPoPKey(key *ecdsa.PrivateKey) (*DPoPKey, error) {
	if key == nil {
		return nil, errors.New("authflow: nil DPoP key")
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("authflow: DPoP keys must use P-256")
	}
	return &DPoPKey{key: key}, nil
}

// PublicKey returns the key's public half.
func (k *DPoPKey) PublicKey() *ecdsa.PublicKey {
	if k == nil || k.key == nil {
		return nil
	}
	return &k.key.PublicKey
}

// PublicJWK returns the public JWK embedded in proofs.
func (k *DPoPKey) PublicJWK() map[string]any {
	if k == nil || k.key == nil {
		return nil
	}
	return ecPublicJWK(&k.key.PublicKey)
}

// Thumbprint returns the RFC 7638 JWK thumbprint used for token binding.
func (k *DPoPKey) Thumbprint() (string, error) {
	return ecJWKThumbprint(k.PublicJWK())
}

// String implements fmt.Stringer without exposing private key material.
func (k *DPoPKey) String() string {
	if k == nil || k.key == nil {
		return "DPoPKey{<nil>}"
	}
	thumbprint, _ := k.Thumbprint()
	return "DPoPKey{alg:ES256 thumbprint:" + thumbprint + "}"
}

// DPoPProofOptions configures one proof.
type DPoPProofOptions struct {
	// HTM is the HTTP method of the request the proof is bound to.
	HTM string
	// HTU is the HTTP target URI of the request.
	HTU string
	// AccessToken, when set, adds the ath (access token hash) claim.
	AccessToken string
	// Nonce, when set, adds the server-provided DPoP nonce claim.
	Nonce string
	// JTI overrides the random proof identifier (tests only).
	JTI string
	// Now overrides the engine clock (tests only).
	Now time.Time
}

// Proof creates a signed RFC 9449 DPoP proof JWT.
func (k *DPoPKey) Proof(opts DPoPProofOptions) (string, error) {
	if k == nil || k.key == nil {
		return "", errors.New("authflow: no DPoP key configured")
	}
	htm := strings.ToUpper(strings.TrimSpace(opts.HTM))
	if htm == "" {
		return "", errors.New("authflow: DPoP proof requires an HTTP method (htm)")
	}
	htu, err := NormalizeHTU(opts.HTU)
	if err != nil {
		return "", err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	jti := strings.TrimSpace(opts.JTI)
	if jti == "" {
		jti, err = randomToken(16)
		if err != nil {
			return "", err
		}
	}
	claims := map[string]any{
		"jti": jti,
		"htm": htm,
		"htu": htu,
		"iat": now.Unix(),
	}
	if token := strings.TrimSpace(opts.AccessToken); token != "" {
		claims["ath"] = AccessTokenHash(token)
	}
	if nonce := strings.TrimSpace(opts.Nonce); nonce != "" {
		claims["nonce"] = nonce
	}
	header := map[string]any{
		"typ": DPoPProofType,
		"alg": algES256,
		"jwk": k.PublicJWK(),
	}
	return signJWTES256(k.key, header, claims)
}

// AccessTokenHash returns base64url(SHA-256(access_token)), the RFC 9449 ath
// claim value.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return b64urlEncode(sum[:])
}

// NormalizeHTU normalizes an htu value for comparison per RFC 9449: the scheme
// and host are lower-cased, the default port and any query/fragment/userinfo are
// removed, and an empty path becomes "/". Path case is preserved.
func NormalizeHTU(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("authflow: empty htu")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", proofErrorf("invalid htu %q: %v", raw, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", proofErrorf("unsupported htu scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", proofErrorf("htu has no host")
	}
	if parsed.User != nil {
		return "", proofErrorf("htu must not contain userinfo")
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "" {
		authority += ":" + port
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + authority + path, nil
}

// DPoPValidationOptions configures proof validation.
type DPoPValidationOptions struct {
	// Method is the HTTP method the proof must be bound to.
	Method string
	// URL is the HTTP target URI the proof must be bound to.
	URL string
	// AccessToken, when set, requires a matching ath claim.
	AccessToken string
	// Nonce, when set, requires a matching nonce claim.
	Nonce string
	// Now overrides the validation clock (tests only).
	Now time.Time
	// MaxAge is the maximum accepted proof age (default 5 minutes).
	MaxAge time.Duration
	// MaxClockSkew allows for future/past clock differences (default 60s).
	MaxClockSkew time.Duration
}

// DPoPProof is a verified RFC 9449 proof.
type DPoPProof struct {
	JWK        map[string]any
	Thumbprint string
	HTM        string
	HTU        string
	JTI        string
	IssuedAt   time.Time
	ATH        string
	Nonce      string
}

// ValidateDPoPProof verifies a compact DPoP proof: typ/alg, embedded public JWK,
// ES256 signature, htm/htu binding, iat freshness, jti presence, ath and nonce.
// Replay detection (jti caching) is the caller's responsibility because the
// engine intentionally keeps no persistent state.
func ValidateDPoPProof(proof string, opts DPoPValidationOptions) (*DPoPProof, error) {
	expectedMethod := strings.TrimSpace(opts.Method)
	if expectedMethod == "" {
		return nil, errors.New("authflow: DPoP validation requires an expected HTTP method")
	}
	expectedURL, err := NormalizeHTU(opts.URL)
	if err != nil {
		return nil, err
	}
	parsed, err := parseJWT(proof)
	if err != nil {
		return nil, proofErrorf("malformed compact JWT: %v", err)
	}
	typ := jsonString(parsed.Header, "typ")
	if !strings.EqualFold(typ, DPoPProofType) {
		return nil, proofErrorf("unexpected typ header %q", typ)
	}
	alg := jsonString(parsed.Header, "alg")
	if alg != algES256 {
		return nil, proofErrorf("unsupported alg %q (only ES256 is accepted)", alg)
	}
	jwk := jsonObject(parsed.Header, "jwk")
	if jwk == nil {
		return nil, proofErrorf("missing jwk header")
	}
	publicKey, err := parseECPublicJWK(jwk)
	if err != nil {
		return nil, proofErrorf("invalid jwk header: %v", err)
	}
	if err := verifyES256(publicKey, parsed.SigningInput, parsed.Signature); err != nil {
		return nil, proofErrorf("signature verification failed")
	}
	jti := jsonString(parsed.Claims, "jti")
	if jti == "" {
		return nil, proofErrorf("missing jti claim")
	}
	htm := jsonString(parsed.Claims, "htm")
	if htm == "" {
		return nil, proofErrorf("missing htm claim")
	}
	if !strings.EqualFold(htm, expectedMethod) {
		return nil, proofErrorf("htm %q does not match the request method %q", htm, expectedMethod)
	}
	htu := jsonString(parsed.Claims, "htu")
	if htu == "" {
		return nil, proofErrorf("missing htu claim")
	}
	normalizedHTU, err := NormalizeHTU(htu)
	if err != nil {
		return nil, proofErrorf("invalid htu claim: %v", err)
	}
	if normalizedHTU != expectedURL {
		return nil, proofErrorf("htu %q does not match the request URL %q", normalizedHTU, expectedURL)
	}
	issuedSeconds, ok := jsonInt64(parsed.Claims, "iat")
	if !ok {
		return nil, proofErrorf("missing or invalid iat claim")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = defaultDPoPMaxAge
	}
	skew := opts.MaxClockSkew
	if skew <= 0 {
		skew = defaultDPoPClockSkew
	}
	issuedAt := time.Unix(issuedSeconds, 0)
	if issuedAt.After(now.Add(skew)) {
		return nil, proofErrorf("iat is in the future")
	}
	if now.Sub(issuedAt) > maxAge+skew {
		return nil, proofErrorf("proof is older than %s", maxAge)
	}
	result := &DPoPProof{
		JWK:      jwk,
		HTM:      htm,
		HTU:      normalizedHTU,
		JTI:      jti,
		IssuedAt: issuedAt,
		ATH:      jsonString(parsed.Claims, "ath"),
		Nonce:    jsonString(parsed.Claims, "nonce"),
	}
	if token := strings.TrimSpace(opts.AccessToken); token != "" {
		if !EqualConstantTime(result.ATH, AccessTokenHash(token)) {
			return nil, proofErrorf("ath claim does not match the presented access token")
		}
	}
	if nonce := strings.TrimSpace(opts.Nonce); nonce != "" {
		if !EqualConstantTime(result.Nonce, nonce) {
			return nil, proofErrorf("nonce claim does not match the server nonce")
		}
	}
	thumbprint, err := ecJWKThumbprint(jwk)
	if err != nil {
		return nil, proofErrorf("cannot compute JWK thumbprint: %v", err)
	}
	result.Thumbprint = thumbprint
	return result, nil
}
