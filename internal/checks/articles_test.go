package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourceMapExposure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("console.log('app')"))
		case "/static/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"version\":3,\"sources\":[\"src/app.ts\"],\"mappings\":\"AAAA\"}"))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><script src=\"/static/app.js\"></script><body>login</body></html>"))
		}
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	findings, err := (&sourceMapAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range findings {
		if strings.HasSuffix(f.Endpoint, "/static/app.js.map") {
			found = true
		}
	}
	if !found {
		t.Fatalf("source map was not reported: %+v", findings)
	}
}

func TestTransportCookieParser(t *testing.T) {
	cookie := "AUTH_SESSION_ID=abc;Version=1;Path=/realms/master/;Secure;HttpOnly;SameSite=None"
	if !hasCookieAttribute(cookie, "secure") || !hasCookieAttribute(cookie, "httponly") {
		t.Fatalf("cookie attributes were not parsed: %q", cookie)
	}
	if hasCookieAttribute(cookie, "samesite") {
		t.Fatalf("samesite must not be treated as a boolean attribute")
	}
}

func TestTransportPlaintextAndCookieFinding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/protocol/openid-connect/auth") {
			w.Header().Set("Set-Cookie", "AUTH_SESSION_ID=abc;Version=1;Path=/;Secure;HttpOnly;SameSite=None")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>login</html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	findings, err := (&transportSecurity{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := false
	for _, f := range findings {
		if f.ID == "core-transport-cookie-security-plaintext" {
			plaintext = true
		}
		if strings.Contains(f.ID, "-secure") || strings.Contains(f.ID, "-httponly") {
			t.Fatalf("well-formed cookie was flagged: %+v", f)
		}
	}
	if !plaintext {
		t.Fatalf("plaintext HTTP was not reported: %+v", findings)
	}
}

func TestVerboseErrorExposure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/protocol/openid-connect/auth") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("java.lang.NullPointerException: boom at org.keycloak.Foo.bar(Foo.java:42)"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	findings, err := (&verboseErrors{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("stack trace markers were not reported")
	}
}

func TestReverseProxyHeaderInjection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			host := "public.example.com"
			if value := r.Header.Get("X-Forwarded-Host"); value != "" {
				host = value
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"issuer\":\"https://" + host + "/realms/master\"}"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc := testChecksContext(t, server.URL)
	findings, err := (&reverseProxyHeaderInjection{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("X-Forwarded-Host reflection was not reported")
	}
}

func TestSecurityHeaderValues(t *testing.T) {
	resp := headerResponse("frame-ancestors 'self';")
	resp.Header.Set("X-XSS-Protection", "1; mode=block")
	resp.Header.Set("Referrer-Policy", "unsafe-url")
	resp.Header.Set("Strict-Transport-Security", "max-age=60")
	missing := missingSecurityHeaders(resp, true)
	joined := strings.Join(missing, " | ")
	for _, want := range []string{"X-XSS-Protection: 0", "strict Referrer-Policy", "max-age >= 15552000", "object-src"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %q", want, joined)
		}
	}
}
