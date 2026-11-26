// Package httpclient is the shared HTTP layer for keyclohack modules.
package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

const (
	defaultUA        = "keyclohack/1.0"
	maxResponseBytes = 4 * 1024 * 1024
	evidenceBodyMax  = 4096
)

// Options configures a Client.
type Options struct {
	Timeout         time.Duration
	Retries         int
	Insecure        bool
	Proxy           string
	Headers         []string
	UserAgent       string
	FollowRedirects bool
	MaxRedirects    int
	RateLimit       float64
	CacheTTL        time.Duration
	MaxBodyBytes    int64
	Verbose         bool
	Debug           bool
	Log             *slog.Logger
	// ValidateURL is called before every request and every redirect. Returning
	// an error aborts the request without sending it. Used by the engagement
	// scope guard; nil disables the check.
	ValidateURL func(rawURL string) error
}

// Request is a prepared request.
type Request struct {
	Method          string
	URL             string
	Header          http.Header
	Body            []byte
	Form            url.Values
	JSON            any
	FollowRedirects *bool
	NoCache         bool
	NoRateLimit     bool
	MaxBodyBytes    int64
}

// Option mutates a Request.
type Option func(*Request)

// WithHeader sets a header.
func WithHeader(key, value string) Option {
	return func(r *Request) {
		if r.Header == nil {
			r.Header = http.Header{}
		}
		r.Header.Set(key, value)
	}
}

// WithHeaders sets multiple headers.
func WithHeaders(h map[string]string) Option {
	return func(r *Request) {
		if r.Header == nil {
			r.Header = http.Header{}
		}
		for k, v := range h {
			r.Header.Set(k, v)
		}
	}
}

// WithBody sets a raw request body.
func WithBody(body []byte) Option {
	return func(r *Request) { r.Body = body }
}

// WithForm encodes url.Values as the body.
func WithForm(form url.Values) Option {
	return func(r *Request) { r.Form = form }
}

// WithJSON encodes v as a JSON body.
func WithJSON(v any) Option {
	return func(r *Request) { r.JSON = v }
}

// WithFollowRedirects overrides redirect handling for one request.
func WithFollowRedirects(follow bool) Option {
	return func(r *Request) { r.FollowRedirects = &follow }
}

// WithNoCache bypasses the response cache.
func WithNoCache() Option {
	return func(r *Request) { r.NoCache = true }
}

// WithoutRateLimit bypasses the client rate limiter.
func WithoutRateLimit() Option {
	return func(r *Request) { r.NoRateLimit = true }
}

// WithMaxBodyBytes overrides the response body limit for one request. Used for
// large JavaScript bundles that embed Keycloak adapter configuration.
func WithMaxBodyBytes(n int64) Option {
	return func(r *Request) { r.MaxBodyBytes = n }
}

// WithBasicAuth sets HTTP basic authentication.
func WithBasicAuth(user, pass string) Option {
	return func(r *Request) {
		if r.Header == nil {
			r.Header = http.Header{}
		}
		r.Header.Set("Authorization", "Basic "+basicAuth(user, pass))
	}
}

func basicAuth(user, pass string) string {
	return base64Encode(user + ":" + pass)
}

// CapturedRequest is the request as sent (for evidence).
type CapturedRequest struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
}

// Response is a fully read HTTP response.
type Response struct {
	Status    int
	Header    http.Header
	Body      []byte
	URL       string
	Duration  time.Duration
	Request   *CapturedRequest
	Redirects int
	Cached    bool
	Attempts  int
}

// Text returns the response body as a string.
func (r *Response) Text() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// Location returns the Location header.
func (r *Response) Location() string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get("Location")
}

// ContentType returns the Content-Type header value.
func (r *Response) ContentType() string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get("Content-Type")
}

// IsJSON reports whether the response looks like JSON.
func (r *Response) IsJSON() bool {
	return strings.Contains(strings.ToLower(r.ContentType()), "json")
}

// JSONBody decodes the body into v.
func (r *Response) JSONBody(v any) error {
	if r == nil {
		return errors.New("nil response")
	}
	return json.Unmarshal(r.Body, v)
}

// Evidence converts request and response into report evidence.
func (r *Response) Evidence() (*model.HTTPEvidence, *model.HTTPEvidence) {
	if r == nil {
		return nil, nil
	}
	var reqEv *model.HTTPEvidence
	if r.Request != nil {
		reqEv = &model.HTTPEvidence{
			Method:  r.Request.Method,
			URL:     r.Request.URL,
			Headers: model.HeadersToMap(r.Request.Header),
			Body:    model.Truncate(string(r.Request.Body), evidenceBodyMax),
		}
	}
	respEv := &model.HTTPEvidence{
		Status:  r.Status,
		URL:     r.URL,
		Headers: model.HeadersToMap(r.Header),
		Body:    model.Truncate(string(r.Body), evidenceBodyMax),
	}
	return reqEv, respEv
}

// Stats are lifetime client counters.
type Stats struct {
	Requests  int64
	Retries   int64
	Errors    int64
	CacheHits int64
}

type cacheEntry struct {
	expires  time.Time
	status   int
	header   http.Header
	body     []byte
	finalURL string
}

// Client is a concurrency-safe HTTP client with cookie jar, retries, rate
// limiting and an optional response cache.
type Client struct {
	opts    Options
	hc      *http.Client
	jar     http.CookieJar
	limiter *limiter
	log     *slog.Logger

	mu    sync.Mutex
	cache map[string]cacheEntry

	requests  atomic.Int64
	retries   atomic.Int64
	errors    atomic.Int64
	cacheHits atomic.Int64
}

type redirectCtxKey struct{}

// New creates a Client.
func New(opts Options) (*Client, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.MaxRedirects <= 0 {
		opts.MaxRedirects = 5
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = maxResponseBytes
	}
	if opts.UserAgent == "" {
		opts.UserAgent = defaultUA
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	c := &Client{opts: opts, jar: jar, log: opts.Log}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: opts.Insecure}, //nolint:gosec // explicit --insecure flag
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	if opts.Proxy != "" {
		proxyURL, perr := url.Parse(opts.Proxy)
		if perr != nil {
			return nil, fmt.Errorf("invalid proxy %q: %w", opts.Proxy, perr)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	c.hc = &http.Client{
		Transport:     transport,
		Jar:           jar,
		Timeout:       opts.Timeout,
		CheckRedirect: c.checkRedirect,
	}
	if opts.RateLimit > 0 {
		c.limiter = newLimiter(opts.RateLimit)
	}
	if opts.CacheTTL > 0 {
		c.cache = make(map[string]cacheEntry)
	}
	return c, nil
}

// Fork returns a client with the same options but an empty cookie jar. Use it
// for multi-step flows that must not leak session state into other modules.
func (c *Client) Fork() *Client {
	clone, err := New(c.opts)
	if err != nil {
		return c
	}
	return clone
}

// Jar exposes the cookie jar.
func (c *Client) Jar() http.CookieJar { return c.jar }

// Stats returns a snapshot of client counters.
func (c *Client) Stats() Stats {
	return Stats{
		Requests:  c.requests.Load(),
		Retries:   c.retries.Load(),
		Errors:    c.errors.Load(),
		CacheHits: c.cacheHits.Load(),
	}
}

// CloseIdleConnections closes idle keep-alive connections.
func (c *Client) CloseIdleConnections() {
	if c.hc != nil && c.hc.Transport != nil {
		if tr, ok := c.hc.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	follow, max := c.opts.FollowRedirects, c.opts.MaxRedirects
	if v, ok := req.Context().Value(redirectCtxKey{}).(*redirectSetting); ok && v != nil {
		follow = v.follow
	}
	if !follow {
		return http.ErrUseLastResponse
	}
	if len(via) >= max {
		return http.ErrUseLastResponse
	}
	if c.opts.ValidateURL != nil {
		if err := c.opts.ValidateURL(req.URL.String()); err != nil {
			return err
		}
	}
	return nil
}

type redirectSetting struct{ follow bool }

// Do executes an HTTP request with retries, rate limiting and caching.
func (c *Client) Do(ctx context.Context, method, rawURL string, opts ...Option) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req := &Request{Method: strings.ToUpper(method), URL: rawURL}
	for _, opt := range opts {
		opt(req)
	}
	if err := finalizeRequest(req); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(req.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid url %q: %w", req.URL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported url scheme %q", parsed.Scheme)
	}
	if c.opts.ValidateURL != nil {
		if err := c.opts.ValidateURL(req.URL); err != nil {
			return nil, err
		}
	}

	// Cache lookup.
	cacheKey := req.Method + " " + req.URL
	if c.cache != nil && req.Method == http.MethodGet && !req.NoCache && req.Header.Get("Authorization") == "" {
		if entry, ok := c.cacheGet(cacheKey); ok {
			c.cacheHits.Add(1)
			return &Response{
				Status:   entry.status,
				Header:   entry.header,
				Body:     entry.body,
				URL:      entry.finalURL,
				Request:  captureRequest(req),
				Cached:   true,
				Attempts: 1,
			}, nil
		}
	}

	var lastErr error
	attempts := c.opts.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	start := time.Now()
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.limiter != nil && !req.NoRateLimit {
			if err := c.limiter.wait(ctx); err != nil {
				return nil, err
			}
		}
		resp, err := c.doOnce(ctx, req)
		c.requests.Add(1)
		if err != nil {
			lastErr = err
			c.errors.Add(1)
			if attempt < attempts {
				c.retries.Add(1)
				c.backoff(ctx, attempt, nil)
				continue
			}
			return nil, err
		}
		if attempt < attempts && shouldRetryStatus(resp.Status) {
			c.retries.Add(1)
			c.backoff(ctx, attempt, resp.Header)
			continue
		}
		resp.Duration = time.Since(start)
		resp.Attempts = attempt
		if c.cache != nil && req.Method == http.MethodGet && !req.NoCache && resp.Status < 400 && req.Header.Get("Authorization") == "" {
			c.cacheSet(cacheKey, resp)
		}
		if c.opts.Debug {
			c.log.Debug("http", "method", req.Method, "url", req.URL, "status", resp.Status,
				"duration", resp.Duration.String(), "bytes", len(resp.Body))
		}
		return resp, nil
	}
	return nil, lastErr
}

func (c *Client) doOnce(ctx context.Context, req *Request) (*Response, error) {
	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, vv := range req.Header {
		for _, v := range vv {
			httpReq.Header.Add(k, v)
		}
	}
	if httpReq.Header.Get("User-Agent") == "" {
		httpReq.Header.Set("User-Agent", c.opts.UserAgent)
	}
	if httpReq.Header.Get("Accept") == "" {
		httpReq.Header.Set("Accept", "*/*")
	}
	if httpReq.Header.Get("Accept-Language") == "" {
		httpReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	if redirect := req.FollowRedirects; redirect != nil {
		httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), redirectCtxKey{}, &redirectSetting{follow: *redirect}))
	}
	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit := c.opts.MaxBodyBytes
	if req.MaxBodyBytes > 0 {
		limit = req.MaxBodyBytes
	}
	const absoluteMaxBody = 64 << 20
	if limit > absoluteMaxBody {
		limit = absoluteMaxBody
	}
	limited := io.LimitReader(resp.Body, limit)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	return &Response{
		Status:  resp.StatusCode,
		Header:  resp.Header.Clone(),
		Body:    body,
		URL:     resp.Request.URL.String(),
		Request: captureRequest(req),
	}, nil
}

func (c *Client) cacheGet(key string) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.cache[key]
	if !ok {
		return cacheEntry{}, false
	}
	if time.Now().After(entry.expires) {
		delete(c.cache, key)
		return cacheEntry{}, false
	}
	return entry, true
}

func (c *Client) cacheSet(key string, resp *Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache[key] = cacheEntry{
		expires:  time.Now().Add(c.opts.CacheTTL),
		status:   resp.Status,
		header:   resp.Header.Clone(),
		body:     append([]byte(nil), resp.Body...),
		finalURL: resp.URL,
	}
}

func (c *Client) backoff(ctx context.Context, attempt int, header http.Header) {
	if header != nil {
		if ra := header.Get("Retry-After"); ra != "" {
			if secs, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil && secs > 0 {
				if secs > 5 {
					secs = 5
				}
				sleepCtx(ctx, time.Duration(secs)*time.Second)
				return
			}
		}
	}
	d := time.Duration(attempt*attempt) * 250 * time.Millisecond
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	sleepCtx(ctx, d)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func shouldRetryStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func captureRequest(req *Request) *CapturedRequest {
	if req == nil {
		return nil
	}
	cr := &CapturedRequest{Method: req.Method, URL: req.URL, Header: req.Header.Clone()}
	if len(req.Body) > 0 {
		cr.Body = append([]byte(nil), req.Body...)
	}
	return cr
}

func finalizeRequest(req *Request) error {
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	switch {
	case req.Form != nil:
		req.Body = []byte(req.Form.Encode())
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case req.JSON != nil:
		data, err := json.Marshal(req.JSON)
		if err != nil {
			return fmt.Errorf("marshal json body: %w", err)
		}
		req.Body = data
		req.Header.Set("Content-Type", "application/json")
	}
	if req.URL == "" {
		return errors.New("empty request url")
	}
	return nil
}

// Get is a Do convenience for GET requests.
func (c *Client) Get(ctx context.Context, rawURL string, opts ...Option) (*Response, error) {
	return c.Do(ctx, http.MethodGet, rawURL, opts...)
}

// Post is a Do convenience for POST requests.
func (c *Client) Post(ctx context.Context, rawURL string, opts ...Option) (*Response, error) {
	return c.Do(ctx, http.MethodPost, rawURL, opts...)
}

// PostForm posts url.Values as a form.
func (c *Client) PostForm(ctx context.Context, rawURL string, form url.Values, opts ...Option) (*Response, error) {
	opts = append([]Option{WithForm(form)}, opts...)
	return c.Do(ctx, http.MethodPost, rawURL, opts...)
}

// PostJSON posts v as JSON.
func (c *Client) PostJSON(ctx context.Context, rawURL string, v any, opts ...Option) (*Response, error) {
	opts = append([]Option{WithJSON(v)}, opts...)
	return c.Do(ctx, http.MethodPost, rawURL, opts...)
}

// limiter is a simple concurrency-safe rate limiter.
type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newLimiter(rps float64) *limiter {
	if rps <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / rps)
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	return &limiter{interval: interval}
}

func (l *limiter) wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
