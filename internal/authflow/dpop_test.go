package authflow

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDPoPProofRoundTrip(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	now := time.Unix(1700000000, 0)
	proof, err := key.Proof(DPoPProofOptions{
		HTM:         "POST",
		HTU:         "https://IDP.example:443/token?foo=bar#frag",
		AccessToken: "access-token-1",
		Nonce:       "server-nonce",
		JTI:         "jti-1",
		Now:         now,
	})
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	parsed, err := ValidateDPoPProof(proof, DPoPValidationOptions{
		Method:      "post",
		URL:         "https://idp.example/token",
		AccessToken: "access-token-1",
		Nonce:       "server-nonce",
		Now:         now,
	})
	if err != nil {
		t.Fatalf("ValidateDPoPProof: %v", err)
	}
	if parsed.JTI != "jti-1" || parsed.HTM != "POST" {
		t.Fatalf("proof = %+v", parsed)
	}
	if parsed.HTU != "https://idp.example/token" {
		t.Fatalf("htu = %q", parsed.HTU)
	}
	if parsed.ATH != AccessTokenHash("access-token-1") {
		t.Fatalf("ath = %q", parsed.ATH)
	}
	if parsed.Nonce != "server-nonce" {
		t.Fatalf("nonce = %q", parsed.Nonce)
	}
	thumbprint, err := key.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	if parsed.Thumbprint != thumbprint {
		t.Fatalf("thumbprint = %q, want %q", parsed.Thumbprint, thumbprint)
	}
	// Private key material must never appear in the proof.
	parts := strings.Split(proof, ".")
	header, err := b64urlDecode(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	for _, private := range []string{`"d":`, `"p":`, `"q":`} {
		if strings.Contains(string(header), private) {
			t.Fatalf("proof header contains private key material: %s", header)
		}
	}
	if strings.Contains(proof, "access-token-1") {
		t.Fatal("proof must not embed the access token")
	}
}

func TestValidateDPoPProofRejections(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	otherKey, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	now := time.Unix(1700000000, 0)
	validProof := func() string {
		proof, perr := key.Proof(DPoPProofOptions{HTM: "POST", HTU: "https://idp.example/token", JTI: "jti-1", Now: now})
		if perr != nil {
			t.Fatalf("Proof: %v", perr)
		}
		return proof
	}
	craft := func(header, claims map[string]any) string {
		proof, serr := signJWTES256(key.key, header, claims)
		if serr != nil {
			t.Fatalf("signJWTES256: %v", serr)
		}
		return proof
	}
	baseHeader := func() map[string]any {
		return map[string]any{"typ": DPoPProofType, "alg": algES256, "jwk": key.PublicJWK()}
	}
	baseClaims := func() map[string]any {
		return map[string]any{"jti": "jti-1", "htm": "POST", "htu": "https://idp.example/token", "iat": now.Unix()}
	}
	tamperSignature := func() string {
		parts := strings.Split(validProof(), ".")
		signature, _ := b64urlDecode(parts[2])
		signature[0] ^= 0xff
		parts[2] = b64urlEncode(signature)
		return strings.Join(parts, ".")
	}
	cases := []struct {
		name   string
		proof  string
		opts   DPoPValidationOptions
		substr string
	}{
		{
			name:   "method mismatch",
			proof:  validProof(),
			opts:   DPoPValidationOptions{Method: "GET", URL: "https://idp.example/token", Now: now},
			substr: "htm",
		},
		{
			name:   "url mismatch",
			proof:  validProof(),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/other", Now: now},
			substr: "htu",
		},
		{
			name:  "access token mismatch",
			proof: validProof(),
			opts: DPoPValidationOptions{
				Method: "POST", URL: "https://idp.example/token", Now: now, AccessToken: "another-token",
			},
			substr: "ath",
		},
		{
			name:  "required nonce missing",
			proof: validProof(),
			opts: DPoPValidationOptions{
				Method: "POST", URL: "https://idp.example/token", Now: now, Nonce: "expected-nonce",
			},
			substr: "nonce",
		},
		{
			name:   "stale proof",
			proof:  validProof(),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now.Add(time.Hour)},
			substr: "older than",
		},
		{
			name:   "future proof",
			proof:  validProof(),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now.Add(-time.Hour)},
			substr: "future",
		},
		{
			name:   "tampered signature",
			proof:  tamperSignature(),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "signature",
		},
		{
			name:   "alg none",
			proof:  unsignedJWT(t, baseHeader(), baseClaims()),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "alg",
		},
		{
			name:   "hs256 alg",
			proof:  craft(map[string]any{"typ": DPoPProofType, "alg": "HS256", "jwk": key.PublicJWK()}, baseClaims()),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "alg",
		},
		{
			name:   "wrong typ",
			proof:  craft(map[string]any{"typ": "JWT", "alg": algES256, "jwk": key.PublicJWK()}, baseClaims()),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "typ",
		},
		{
			name:   "missing jwk",
			proof:  craft(map[string]any{"typ": DPoPProofType, "alg": algES256}, baseClaims()),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "jwk",
		},
		{
			name: "jwk with private material",
			proof: craft(map[string]any{
				"typ": DPoPProofType, "alg": algES256,
				"jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "d": "AA"},
			}, baseClaims()),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "private",
		},
		{
			name: "missing jti",
			proof: craft(baseHeader(), map[string]any{
				"htm": "POST", "htu": "https://idp.example/token", "iat": now.Unix(),
			}),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "jti",
		},
		{
			name: "missing iat",
			proof: craft(baseHeader(), map[string]any{
				"jti": "jti-1", "htm": "POST", "htu": "https://idp.example/token",
			}),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "iat",
		},
		{
			name:   "symmetric jwk",
			proof:  craft(map[string]any{"typ": DPoPProofType, "alg": algES256, "jwk": map[string]any{"kty": "oct", "k": "AA"}}, baseClaims()),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "jwk",
		},
		{
			name: "proof signed by another key but claims the original jwk",
			proof: func() string {
				claims := baseClaims()
				otherProof, _ := signJWTES256(otherKey.key, map[string]any{"typ": DPoPProofType, "alg": algES256, "jwk": key.PublicJWK()}, claims)
				return otherProof
			}(),
			opts:   DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token", Now: now},
			substr: "signature",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			proof, err := ValidateDPoPProof(testCase.proof, testCase.opts)
			if err == nil {
				t.Fatalf("expected an error, got proof %+v", proof)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(testCase.substr)) {
				t.Fatalf("error %q does not mention %q", err, testCase.substr)
			}
			var proofErr *ProofError
			if !errors.As(err, &proofErr) {
				t.Fatalf("error %T is not a *ProofError: %v", err, err)
			}
		})
	}
}

func TestValidateDPoPOptionsValidation(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	proof, err := key.Proof(DPoPProofOptions{HTM: "POST", HTU: "https://idp.example/token"})
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	if _, err := ValidateDPoPProof(proof, DPoPValidationOptions{URL: "https://idp.example/token"}); err == nil {
		t.Fatal("missing expected method must be rejected")
	}
	if _, err := ValidateDPoPProof(proof, DPoPValidationOptions{Method: "POST", URL: "relative/path"}); err == nil {
		t.Fatal("relative expected URL must be rejected")
	}
	if _, err := ValidateDPoPProof("", DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token"}); err == nil {
		t.Fatal("empty proof must be rejected")
	}
	if _, err := ValidateDPoPProof("a.b", DPoPValidationOptions{Method: "POST", URL: "https://idp.example/token"}); err == nil {
		t.Fatal("malformed JWT must be rejected")
	}
	if _, err := key.Proof(DPoPProofOptions{HTU: "https://idp.example/token"}); err == nil {
		t.Fatal("proof without htm must be rejected")
	}
	if _, err := key.Proof(DPoPProofOptions{HTM: "POST", HTU: "ftp://idp.example/token"}); err == nil {
		t.Fatal("non-HTTP htu must be rejected")
	}
}

func TestNormalizeHTU(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"https://IDP.Example/token", "https://idp.example/token", false},
		{"https://idp.example:443/token", "https://idp.example/token", false},
		{"http://idp.example:80/token", "http://idp.example/token", false},
		{"http://idp.example:8080/token", "http://idp.example:8080/token", false},
		{"https://idp.example/token?foo=bar#frag", "https://idp.example/token", false},
		{"https://idp.example", "https://idp.example/", false},
		{"https://user:pass@idp.example/token", "", true},
		{"ftp://idp.example/token", "", true},
		{"/relative", "", true},
		{"", "", true},
	}
	for _, testCase := range cases {
		got, err := NormalizeHTU(testCase.in)
		if (err != nil) != testCase.wantErr {
			t.Fatalf("NormalizeHTU(%q) error = %v, wantErr %v", testCase.in, err, testCase.wantErr)
		}
		if !testCase.wantErr && got != testCase.want {
			t.Fatalf("NormalizeHTU(%q) = %q, want %q", testCase.in, got, testCase.want)
		}
	}
}

func TestAccessTokenHash(t *testing.T) {
	sum := sha256.Sum256([]byte("token-value"))
	want := b64urlEncode(sum[:])
	if got := AccessTokenHash("token-value"); got != want {
		t.Fatalf("AccessTokenHash = %q, want %q", got, want)
	}
}

func TestDPoPKeyThumbprintStable(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	first, err := key.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	second, err := key.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	if first != second || first == "" {
		t.Fatalf("thumbprint is not stable: %q != %q", first, second)
	}
	if strings.Contains(key.String(), "PRIVATE") || strings.Contains(key.String(), "d:") {
		t.Fatalf("DPoPKey.String leaked key material: %s", key.String())
	}
	if key.PublicJWK()["kty"] != "EC" || key.PublicJWK()["crv"] != "P-256" {
		t.Fatalf("public JWK = %v", key.PublicJWK())
	}
	if _, ok := key.PublicJWK()["d"]; ok {
		t.Fatal("public JWK must not contain private key material")
	}
}

// unsignedJWT builds an alg=none compact JWT for negative tests.
func unsignedJWT(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	header["alg"] = "none"
	headerJSON := mustJSON(t, header)
	claimsJSON := mustJSON(t, claims)
	return b64urlEncode(headerJSON) + "." + b64urlEncode(claimsJSON) + "."
}
