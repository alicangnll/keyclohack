package authflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultTimeout bounds each engine HTTP request.
	DefaultTimeout = 15 * time.Second
	// DefaultUserAgent identifies the engine in flow requests.
	DefaultUserAgent = "keyclohack-authflow/1.0"
	// DefaultPollInterval is the RFC 8628 polling interval fallback.
	DefaultPollInterval = 5 * time.Second
	// maxResponseBytes caps how much of an engine response is read.
	maxResponseBytes = 2 << 20
	// maxPollAttempts bounds device-flow polling loops.
	maxPollAttempts = 1000
)

// Transport performs a single HTTP request. Implementations must not follow
// redirects: the engine treats every 3xx as a terminal protocol response.
type Transport interface {
	Do(ctx context.Context, req *Request) (*Response, error)
}

// TransportFunc adapts a function to Transport.
type TransportFunc func(ctx context.Context, req *Request) (*Response, error)

// Do implements Transport.
func (f TransportFunc) Do(ctx context.Context, req *Request) (*Response, error) {
	if f == nil {
		return nil, errors.New("authflow: nil transport function")
	}
	return f(ctx, req)
}

// Request is one outgoing HTTP request built by the engine.
type Request struct {
	Method string
	URL    string
	Header http.Header
	// Form, when non-nil, is encoded as an application/x-www-form-urlencoded
	// request body.
	Form url.Values
}

// Response is a fully read HTTP response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Text returns the response body as text.
func (r *Response) Text() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// HeaderValue returns a response header value (case-insensitive).
func (r *Response) HeaderValue(key string) string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get(key)
}

// JSONObject decodes the response body as a JSON object.
func (r *Response) JSONObject() (map[string]any, error) {
	if r == nil {
		return nil, errors.New("authflow: nil response")
	}
	return decodeJSONObject(r.Body)
}

// HTTPTransport adapts a *http.Client. Redirects are never followed, so a
// protocol 3xx response cannot forward credentials to another host.
type HTTPTransport struct {
	client *http.Client
}

// NewHTTPTransport wraps client. A nil client creates a default *http.Client
// with DefaultTimeout. Redirect following is always disabled.
func NewHTTPTransport(client *http.Client) *HTTPTransport {
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	clone := *client
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &HTTPTransport{client: &clone}
}

// Do implements Transport.
func (t *HTTPTransport) Do(ctx context.Context, req *Request) (*Response, error) {
	if req == nil {
		return nil, errors.New("authflow: nil request")
	}
	if t == nil || t.client == nil {
		return nil, errors.New("authflow: no HTTP client configured")
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Form != nil {
		body = strings.NewReader(req.Form.Encode())
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return nil, fmt.Errorf("authflow: build request: %w", err)
	}
	if req.Form != nil && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for key, values := range req.Header {
		for _, value := range values {
			httpReq.Header.Add(key, value)
		}
	}
	resp, err := t.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("authflow: read response: %w", err)
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: data}, nil
}

// Options configures a Client.
type Options struct {
	// Transport performs engine HTTP requests. Nil uses an HTTPTransport with a
	// default, redirect-disabled *http.Client.
	Transport Transport
	// Clock returns the current time (tests may override it).
	Clock func() time.Time
	// Sleep waits for d or until ctx is done (tests may override it).
	Sleep func(ctx context.Context, d time.Duration) error
	// UserAgent is sent on every request.
	UserAgent string
}

// Client executes OAuth/OIDC flow requests through an injectable Transport.
// It holds no tokens and no persistent state.
type Client struct {
	transport Transport
	clock     func() time.Time
	sleep     func(ctx context.Context, d time.Duration) error
	userAgent string
}

// New creates an engine client.
func New(opts Options) *Client {
	transport := opts.Transport
	if transport == nil {
		transport = NewHTTPTransport(nil)
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	userAgent := strings.TrimSpace(opts.UserAgent)
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}
	return &Client{transport: transport, clock: clock, sleep: sleep, userAgent: userAgent}
}

// Now returns the engine clock's current time.
func (c *Client) Now() time.Time {
	if c == nil || c.clock == nil {
		return time.Now()
	}
	return c.clock()
}

func (c *Client) wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if c == nil || c.sleep == nil {
		return sleepContext(ctx, d)
	}
	return c.sleep(ctx, d)
}

// postForm sends an explicit form POST to a flow endpoint. It is only ever
// called from a flow method the caller invoked.
func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values, header http.Header) (*Response, error) {
	if c == nil || c.transport == nil {
		return nil, errors.New("authflow: no transport configured")
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, errors.New("authflow: empty endpoint")
	}
	if form == nil {
		form = url.Values{}
	}
	if header == nil {
		header = http.Header{}
	}
	if header.Get("User-Agent") == "" && c.userAgent != "" {
		header.Set("User-Agent", c.userAgent)
	}
	if header.Get("Accept") == "" {
		header.Set("Accept", "application/json")
	}
	resp, err := c.transport.Do(ctx, &Request{Method: http.MethodPost, URL: endpoint, Header: header, Form: form})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("authflow: transport returned a nil response")
	}
	return resp, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// OAuthError is an OAuth 2.0 error response. It never carries token values.
type OAuthError struct {
	StatusCode  int
	Code        string
	Description string
	URI         string
}

// Error implements error.
func (e *OAuthError) Error() string {
	if e == nil {
		return "authflow: oauth error"
	}
	var b strings.Builder
	status := e.StatusCode
	if status > 0 {
		fmt.Fprintf(&b, "authflow: oauth error (HTTP %d)", status)
	} else {
		b.WriteString("authflow: oauth error")
	}
	if e.Code != "" {
		fmt.Fprintf(&b, ": %s", e.Code)
	}
	if e.Description != "" {
		fmt.Fprintf(&b, " (%s)", truncateText(e.Description, 200))
	}
	return b.String()
}

// oauthErrorFromResponse builds an OAuthError from an error response body.
// A nil result means the response does not describe an OAuth error.
func oauthErrorFromResponse(resp *Response) *OAuthError {
	if resp == nil {
		return nil
	}
	obj, err := decodeJSONObject(resp.Body)
	if err != nil {
		return nil
	}
	code := jsonString(obj, "error")
	if code == "" && resp.Status < 400 {
		return nil
	}
	if code == "" {
		code = "http_" + strings.ToLower(http.StatusText(resp.Status))
		code = strings.ReplaceAll(strings.TrimSpace(code), " ", "_")
	}
	return &OAuthError{
		StatusCode:  resp.Status,
		Code:        code,
		Description: truncateText(jsonString(obj, "error_description"), 200),
		URI:         jsonString(obj, "error_uri"),
	}
}

// truncateText shortens s to at most max runes, appending an ellipsis marker.
func truncateText(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "..."
}
