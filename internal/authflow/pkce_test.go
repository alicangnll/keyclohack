package authflow

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestGeneratePKCE(t *testing.T) {
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	if pkce.Method != PKCES256 {
		t.Fatalf("method = %q, want S256", pkce.Method)
	}
	if len(pkce.Verifier) != PKCEVerifierLength {
		t.Fatalf("verifier length = %d, want %d", len(pkce.Verifier), PKCEVerifierLength)
	}
	if err := pkce.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	sum := computeS256ForTest(pkce.Verifier)
	if pkce.Challenge != sum {
		t.Fatalf("challenge does not equal S256(verifier)")
	}
	if strings.Contains(pkce.Challenge, pkce.Verifier) {
		t.Fatal("challenge must not contain the verifier")
	}
	second, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	if second.Verifier == pkce.Verifier {
		t.Fatal("two generated verifiers must differ")
	}
}

// computeS256ForTest re-derives the RFC 7636 S256 challenge independently.
func computeS256ForTest(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64urlEncode(sum[:])
}

func TestRFC7636Vector(t *testing.T) {
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const wantChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	pkce, err := NewPKCE(verifier)
	if err != nil {
		t.Fatalf("NewPKCE: %v", err)
	}
	if pkce.Challenge != wantChallenge {
		t.Fatalf("challenge = %q, want %q", pkce.Challenge, wantChallenge)
	}
	plain, err := NewPKCEWithMethod(verifier, PKCEPlain)
	if err != nil {
		t.Fatalf("NewPKCEWithMethod(plain): %v", err)
	}
	if plain.Challenge != verifier {
		t.Fatalf("plain challenge = %q, want the verifier", plain.Challenge)
	}
	if _, err := NewPKCEWithMethod(verifier, PKCEMethod("S512")); err == nil {
		t.Fatal("unsupported method must be rejected")
	}
}

func TestValidateVerifier(t *testing.T) {
	cases := []struct {
		name     string
		verifier string
		wantErr  bool
	}{
		{"too short", strings.Repeat("a", PKCEMinVerifierLength-1), true},
		{"too long", strings.Repeat("a", PKCEMaxVerifierLength+1), true},
		{"invalid char", strings.Repeat("a", PKCEMinVerifierLength-1) + "!", true},
		{"space", strings.Repeat("a", PKCEMinVerifierLength-1) + " ", true},
		{"minimum", strings.Repeat("a", PKCEMinVerifierLength), false},
		{"maximum", strings.Repeat("a~._-0Z", 21)[:PKCEMaxVerifierLength], false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := ValidateVerifier(testCase.verifier)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("ValidateVerifier(%d chars) error = %v, wantErr %v", len(testCase.verifier), err, testCase.wantErr)
			}
		})
	}
}

func TestPKCEValidateDetectsTampering(t *testing.T) {
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	pkce.Challenge = "A" + pkce.Challenge[1:]
	if err := pkce.Validate(); err == nil {
		t.Fatal("tampered challenge must fail validation")
	}
	pkce, err = GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	pkce.Verifier = strings.Repeat("b", len(pkce.Verifier))
	if err := pkce.Validate(); err == nil {
		t.Fatal("tampered verifier must fail validation")
	}
}

func TestEqualConstantTime(t *testing.T) {
	if !EqualConstantTime("state-1", "state-1") {
		t.Fatal("equal strings must compare equal")
	}
	if EqualConstantTime("state-1", "state-2") {
		t.Fatal("different strings must not compare equal")
	}
	if EqualConstantTime("", "") != true {
		t.Fatal("equal empty strings must compare equal")
	}
}
