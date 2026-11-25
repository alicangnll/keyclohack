package checks

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

func headerResponse(csp string) *httpclient.Response {
	resp := &httpclient.Response{Status: 200, Header: http.Header{}}
	resp.Header.Set("Content-Security-Policy", csp)
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Header.Set("Referrer-Policy", "no-referrer")
	resp.Header.Set("Strict-Transport-Security", "max-age=31536000")
	return resp
}

func TestMissingSecurityHeadersCSPWildcard(t *testing.T) {
	missing := missingSecurityHeaders(headerResponse("frame-ancestors *"), false)
	found := false
	for _, m := range missing {
		if strings.Contains(m, "frame-ancestors") {
			found = true
		}
	}
	if !found {
		t.Fatalf("wildcard frame-ancestors was not flagged: %v", missing)
	}
}

func TestMissingSecurityHeadersGoodCSP(t *testing.T) {
	missing := missingSecurityHeaders(headerResponse("frame-src 'self'; frame-ancestors 'self'; object-src 'none';"), false)
	for _, m := range missing {
		if strings.Contains(m, "frame-ancestors") {
			t.Fatalf("restrictive CSP was wrongly flagged: %v", missing)
		}
	}
}
