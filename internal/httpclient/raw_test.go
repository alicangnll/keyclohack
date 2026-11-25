package httpclient

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRawAbsoluteFormPreservesAbsoluteRequestTarget proves the helper sends an
// absolute-form request target on the wire instead of the origin-form target
// net/http would normally use.
func TestRawAbsoluteFormPreservesAbsoluteRequestTarget(t *testing.T) {
	type captured struct {
		requestURI string
		host       string
		userAgent  string
		accept     string
	}
	var mu sync.Mutex
	var got captured
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = captured{
			requestURI: r.RequestURI,
			host:       r.Host,
			userAgent:  r.UserAgent(),
			accept:     r.Header.Get("Accept"),
		}
		mu.Unlock()
		w.Header().Set("X-Probe", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "canary-ok")
	}))
	defer srv.Close()

	absolute := srv.URL + "/kcw-rawtest"
	resp, err := RawAbsoluteForm(context.Background(), srv.URL, absolute, RawOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("RawAbsoluteForm: %v", err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}

	mu.Lock()
	capturedRequest := got
	mu.Unlock()

	if !strings.HasPrefix(capturedRequest.requestURI, "http://") {
		t.Fatalf("server saw a normalized request target %q, want an absolute-form URI", capturedRequest.requestURI)
	}
	if capturedRequest.requestURI != absolute {
		t.Fatalf("server saw request target %q, want %q", capturedRequest.requestURI, absolute)
	}
	if capturedRequest.userAgent != rawUserAgent {
		t.Fatalf("user-agent = %q, want %q", capturedRequest.userAgent, rawUserAgent)
	}
	if capturedRequest.accept != "*/*" {
		t.Fatalf("accept = %q, want %q", capturedRequest.accept, "*/*")
	}

	if resp.Status != http.StatusTeapot {
		t.Fatalf("status = %d, want %d", resp.Status, http.StatusTeapot)
	}
	if !strings.Contains(resp.StatusLine, "418") {
		t.Fatalf("status line %q does not carry the status code", resp.StatusLine)
	}
	if !strings.Contains(resp.Headers, "X-Probe: yes") {
		t.Fatalf("raw headers %q do not include X-Probe", resp.Headers)
	}
	if string(resp.Body) != "canary-ok" {
		t.Fatalf("body = %q, want canary-ok", string(resp.Body))
	}

	// The raw request text is the evidence that the request line was not
	// rewritten, and it must carry the target's Host, not the absolute URL host.
	wantHost := strings.TrimPrefix(srv.URL, "http://")
	if !strings.HasPrefix(resp.Request, "GET "+absolute+" HTTP/1.1") {
		t.Fatalf("raw request does not start with the absolute request line: %q", resp.Request)
	}
	if !strings.Contains(resp.Request, "Host: "+wantHost) {
		t.Fatalf("raw request missing Host header for the target: %q", resp.Request)
	}
	if !strings.Contains(resp.Request, "Connection: close") {
		t.Fatalf("raw request missing Connection: close: %q", resp.Request)
	}
}

// TestRawAbsoluteFormCapsResponseBody proves the 64 KiB body cap.
func TestRawAbsoluteFormCapsResponseBody(t *testing.T) {
	const payload = 128 << 10
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(bytes.Repeat([]byte("A"), payload))
	}))
	defer srv.Close()

	resp, err := RawAbsoluteForm(context.Background(), srv.URL, srv.URL+"/big", RawOptions{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("RawAbsoluteForm: %v", err)
	}
	if len(resp.Body) > rawMaxBodyBytes {
		t.Fatalf("body length = %d, want at most %d", len(resp.Body), rawMaxBodyBytes)
	}
	if len(resp.Body) != rawMaxBodyBytes {
		t.Fatalf("body length = %d, want exactly the %d byte cap", len(resp.Body), rawMaxBodyBytes)
	}
}

// TestRawAbsoluteFormHonorsTimeout proves a slow server cannot stall the helper.
func TestRawAbsoluteFormHonorsTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = io.WriteString(w, "late")
	}))
	defer srv.Close()

	start := time.Now()
	_, err := RawAbsoluteForm(context.Background(), srv.URL, srv.URL+"/slow", RawOptions{Timeout: 100 * time.Millisecond})
	if err == nil {
		t.Fatal("expected a timeout error from a slow server")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took %v, want well under 2s", elapsed)
	}
}

// TestRawAbsoluteFormHonorsCanceledContext proves a canceled parent context
// aborts the probe.
func TestRawAbsoluteFormHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := RawAbsoluteForm(ctx, "http://127.0.0.1:1", "http://127.0.0.1:1/x", RawOptions{Timeout: time.Second})
	if err == nil {
		t.Fatal("expected an error from a canceled context")
	}
}

// TestRawAbsoluteFormTLS proves https targets are dialed with TLS and that
// Insecure controls certificate verification.
func TestRawAbsoluteFormTLS(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-ok")
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // silence the expected failed handshake
	srv.StartTLS()
	defer srv.Close()

	resp, err := RawAbsoluteForm(context.Background(), srv.URL, srv.URL+"/tls", RawOptions{Timeout: 5 * time.Second, Insecure: true})
	if err != nil {
		t.Fatalf("RawAbsoluteForm with Insecure: %v", err)
	}
	if string(resp.Body) != "tls-ok" {
		t.Fatalf("body = %q, want tls-ok", string(resp.Body))
	}
	if _, err := RawAbsoluteForm(context.Background(), srv.URL, srv.URL+"/tls", RawOptions{Timeout: 5 * time.Second}); err == nil {
		t.Fatal("expected certificate verification to fail without Insecure")
	}
}
