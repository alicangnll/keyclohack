package redact

import (
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func TestStringRedactsCredentialShapes(t *testing.T) {
	cases := []string{
		"Authorization: Bearer abcdefghijklmnop",
		"password=hunter2&client_secret=shh",
		"Cookie: KEYCLOAK_SESSION=very-secret",
		"access_token=abc123&refresh_token=def456",
	}
	for _, input := range cases {
		out := String(input)
		for _, secret := range []string{"abcdefghijklmnop", "hunter2", "shh", "very-secret", "abc123", "def456"} {
			if strings.Contains(out, secret) {
				t.Fatalf("secret %q leaked in %q", secret, out)
			}
		}
	}
}

func TestFindingRedactsRequestResponse(t *testing.T) {
	f := &model.Finding{
		ID: "x", Name: "x", Module: "m", Impact: "x",
		Evidence:  "Authorization: Bearer token-value",
		Request:   &model.HTTPEvidence{Headers: map[string]string{"Authorization": "Bearer token-value"}, Body: "password=p"},
		Response:  &model.HTTPEvidence{Headers: map[string]string{"Set-Cookie": "session=abc"}},
		Extracted: map[string]string{"token": "abc"},
	}
	out := Finding(f)
	if strings.Contains(out.Evidence, "token-value") || strings.Contains(out.Request.Body, "password=p") || strings.Contains(out.Response.Headers["Set-Cookie"], "abc") || strings.Contains(out.Extracted["token"], "abc") {
		t.Fatalf("secret leaked: %+v", out)
	}
}
