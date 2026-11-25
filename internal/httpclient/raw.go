package httpclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// rawMaxBodyBytes caps how much of a raw probe response body is captured.
	rawMaxBodyBytes = 64 << 10
	// rawMaxHeadBytes caps how much of the raw response header block is read so
	// a hostile server cannot make the scanner allocate unbounded memory.
	rawMaxHeadBytes = 64 << 10
	// rawUserAgent is the fixed user agent of raw probes.
	rawUserAgent = "keyclohack"
	// rawDefaultTimeout bounds a probe when RawOptions.Timeout is not set.
	rawDefaultTimeout = 10 * time.Second
)

// RawOptions configures RawAbsoluteForm.
type RawOptions struct {
	// Insecure skips TLS certificate verification for https targets.
	Insecure bool
	// Timeout bounds the whole probe (dial, TLS handshake, write and read).
	// Zero selects a 10 second default; a shorter parent context deadline wins.
	Timeout time.Duration
}

// RawResponse is one captured raw HTTP/1.1 exchange.
type RawResponse struct {
	// Status is the numeric response status code.
	Status int
	// StatusLine is the response status line as received, e.g. "HTTP/1.1 502 Bad Gateway".
	StatusLine string
	// Headers holds the raw response header lines (without the status line).
	Headers string
	// Body is the response body, capped at 64 KiB.
	Body []byte
	// Request is the raw request text written to the target.
	Request string
}

// RawAbsoluteForm sends a single raw HTTP/1.1 GET request directly to targetURL
// using absoluteURL as the request target, e.g.:
//
//	GET http://127.0.0.1:1/kcw-nonce HTTP/1.1
//	Host: keycloak.example.com
//	User-Agent: keyclohack
//	Accept: */*
//	Connection: close
//
// This is deliberately not built on the shared http.Client: net/http rewrites
// the request target to origin-form and may route the request through the
// configured proxy, which would defeat an absolute-form request-line probe.
// Instead the helper dials the target host itself (TLS with SNI for https,
// optionally with certificate verification disabled) and writes the request
// line verbatim. The Host header is the target's host, not the absolute URL's
// host, so the target sees its own hostname while the request target points
// somewhere else.
//
// Responses are read with http.ReadResponse. Redirects are not followed, the
// body is capped at 64 KiB, and the parent context (or RawOptions.Timeout, when
// shorter) bounds the whole operation.
func RawAbsoluteForm(ctx context.Context, targetURL, absoluteURL string, opts RawOptions) (*RawResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	targetURL = strings.TrimSpace(targetURL)
	absoluteURL = strings.TrimSpace(absoluteURL)
	if targetURL == "" {
		return nil, errors.New("raw absolute-form: empty target url")
	}
	if absoluteURL == "" {
		return nil, errors.New("raw absolute-form: empty absolute request target")
	}
	// A request target cannot contain whitespace or bare CR/LF; refusing them
	// prevents request-line injection through a misconfigured probe URL.
	if strings.ContainsAny(absoluteURL, "\r\n\t ") {
		return nil, fmt.Errorf("raw absolute-form: invalid absolute request target %q", absoluteURL)
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("raw absolute-form: invalid target url %q: %w", targetURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("raw absolute-form: unsupported target scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("raw absolute-form: target url %q has no host", targetURL)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = rawDefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	var dialer net.Dialer
	tcpConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("raw absolute-form: dial %s: %w", addr, err)
	}

	deadline := func(c net.Conn) {
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
	}
	deadline(tcpConn)

	// rw is what the request is written to and the response read from; it is
	// the TLS connection for https targets and the plain TCP connection otherwise.
	var rw net.Conn = tcpConn
	if u.Scheme == "https" {
		tlsConn := tls.Client(tcpConn, &tls.Config{ //nolint:gosec // opt-in --insecure flag
			ServerName:         u.Hostname(),
			InsecureSkipVerify: opts.Insecure,
			MinVersion:         tls.VersionTLS12,
		})
		if herr := tlsConn.HandshakeContext(ctx); herr != nil {
			_ = tcpConn.Close()
			return nil, fmt.Errorf("raw absolute-form: tls handshake with %s: %w", addr, herr)
		}
		rw = tlsConn
	}
	defer rw.Close()
	deadline(rw)

	// Abort in-flight IO as soon as the context ends.
	done := make(chan struct{})
	defer close(done)
	go func(c net.Conn) {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}(tcpConn)

	var req strings.Builder
	req.WriteString("GET ")
	req.WriteString(absoluteURL)
	req.WriteString(" HTTP/1.1\r\n")
	req.WriteString("Host: ")
	req.WriteString(u.Host)
	req.WriteString("\r\n")
	req.WriteString("User-Agent: ")
	req.WriteString(rawUserAgent)
	req.WriteString("\r\n")
	req.WriteString("Accept: */*\r\n")
	req.WriteString("Connection: close\r\n\r\n")
	rawRequest := req.String()
	if _, err := io.WriteString(rw, rawRequest); err != nil {
		return nil, fmt.Errorf("raw absolute-form: write request to %s: %w", addr, err)
	}

	// Read at most the header budget plus the body budget so a hostile server
	// cannot stream unbounded data into memory while the status line is parsed.
	limited := io.LimitReader(rw, rawMaxHeadBytes+rawMaxBodyBytes)
	var headBuf bytes.Buffer
	reader := bufio.NewReaderSize(io.TeeReader(limited, &headBuf), 8<<10)
	httpReq := &http.Request{Method: http.MethodGet}
	var httpResp *http.Response
	for {
		httpResp, err = http.ReadResponse(reader, httpReq)
		if err != nil {
			return nil, fmt.Errorf("raw absolute-form: read response from %s: %w", addr, err)
		}
		if httpResp.StatusCode < 100 || httpResp.StatusCode > 199 {
			break
		}
		// Skip provisional 1xx responses and try the final response next.
		_ = httpResp.Body.Close()
		headBuf.Reset()
	}
	defer httpResp.Body.Close()

	rawHead := append([]byte(nil), headBuf.Bytes()...)
	body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, rawMaxBodyBytes))
	if readErr != nil && len(body) == 0 {
		return nil, fmt.Errorf("raw absolute-form: read response body from %s: %w", addr, readErr)
	}

	statusLine, headers := splitRawResponseHead(rawHead)
	if statusLine == "" {
		statusLine = strings.TrimSpace(httpResp.Proto + " " + httpResp.Status)
	}
	if headers == "" {
		headers = serializeHeaders(httpResp.Header)
	}
	return &RawResponse{
		Status:     httpResp.StatusCode,
		StatusLine: statusLine,
		Headers:    headers,
		Body:       body,
		Request:    rawRequest,
	}, nil
}

// splitRawResponseHead extracts the raw status line and header lines from the
// bytes consumed while http.ReadResponse parsed the response head.
func splitRawResponseHead(raw []byte) (statusLine, headers string) {
	if len(raw) == 0 {
		return "", ""
	}
	sep := bytes.Index(raw, []byte("\r\n"))
	if sep < 0 {
		if i := bytes.IndexByte(raw, '\n'); i >= 0 {
			return strings.TrimSpace(string(raw[:i])), ""
		}
		return strings.TrimSpace(string(raw)), ""
	}
	statusLine = strings.TrimSpace(string(raw[:sep]))
	rest := raw[sep+2:]
	if i := bytes.Index(rest, []byte("\r\n\r\n")); i >= 0 {
		headers = string(rest[:i])
	} else if i := bytes.Index(rest, []byte("\n\n")); i >= 0 {
		headers = string(rest[:i])
	} else {
		headers = strings.TrimRight(string(rest), "\r\n")
	}
	return statusLine, headers
}

// serializeHeaders renders a header map in a stable order for evidence.
func serializeHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var b strings.Builder
	for k, vals := range h {
		for _, v := range vals {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	return b.String()
}
