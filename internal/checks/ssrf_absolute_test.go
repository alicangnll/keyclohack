package checks

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

// ssrfTestContext builds a module.Context for the SSRF module tests.
func ssrfTestContext(t *testing.T, serverURL, oobURL string) *module.Context {
	t.Helper()
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	tgt, err := target.New(serverURL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.OOBURL = oobURL
	return &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
}

// ssrfRecorder records requests seen by a fake server.
type ssrfRecorder struct {
	mu       sync.Mutex
	absolute []string
	origin   int
}

func (r *ssrfRecorder) addAbsolute(requestURI string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.absolute = append(r.absolute, requestURI)
}

func (r *ssrfRecorder) addOrigin() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.origin++
}

func (r *ssrfRecorder) absoluteTargets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.absolute))
	copy(out, r.absolute)
	return out
}

func isAbsoluteRequestURI(uri string) bool {
	return strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://")
}

// ssrfOpenProxyServer is a fake open forward proxy: origin-form requests get a
// normal page, while absolute-form requests are forwarded with net/http to the
// request target, exactly like a proxy that accepts absolute-form request lines.
func ssrfOpenProxyServer(t *testing.T) (*httptest.Server, *ssrfRecorder) {
	t.Helper()
	rec := &ssrfRecorder{}
	forwarder := &http.Client{Timeout: 2 * time.Second}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAbsoluteRequestURI(r.RequestURI) {
			rec.addOrigin()
			_, _ = io.WriteString(w, "keycloak")
			return
		}
		rec.addAbsolute(r.RequestURI)
		fwd, err := forwarder.Get(r.RequestURI)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "upstream connect error: "+err.Error()+" (connection refused)")
			return
		}
		defer fwd.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(fwd.Body, 1<<20))
		w.WriteHeader(fwd.StatusCode)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func TestSSRFAbsoluteCanaryConfirmsLoopbackForwarding(t *testing.T) {
	proxy, rec := ssrfOpenProxyServer(t)

	var oobMu sync.Mutex
	oobHits := 0
	oob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oobMu.Lock()
		oobHits++
		oobMu.Unlock()
		_, _ = io.WriteString(w, "oob")
	}))
	defer oob.Close()

	tc := ssrfTestContext(t, proxy.URL, oob.URL)
	findings, err := (&ssrfAbsolute{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want exactly 1 (deduplicated canary confirmation)", len(findings))
	}
	f := findings[0]
	if f.Severity != model.High {
		t.Fatalf("severity = %s, want high", f.Severity)
	}
	if f.Confidence != model.Certain {
		t.Fatalf("confidence = %s, want certain", f.Confidence)
	}
	nonce := f.Extracted["nonce"]
	if nonce == "" {
		t.Fatalf("finding has no nonce: %#v", f.Extracted)
	}
	port := f.Extracted["canary_port"]
	if port == "" || port == "0" {
		t.Fatalf("finding has no canary port: %#v", f.Extracted)
	}
	canaryURL := "http://127.0.0.1:" + port + "/kcw-" + nonce
	if f.Request == nil || f.Request.URL != canaryURL {
		t.Fatalf("request evidence url = %#v, want %q", f.Request, canaryURL)
	}
	if !strings.Contains(f.Evidence, nonce) || !strings.Contains(f.Evidence, "canary") {
		t.Fatalf("evidence does not describe the canary callback: %q", f.Evidence)
	}
	if f.Extracted["canary_callback"] == "" {
		t.Fatalf("meaningful callback request line not recorded: %#v", f.Extracted)
	}

	// Both raw probes (differential closed-loopback and canary) must have been
	// delivered as absolute-form request lines.
	targets := rec.absoluteTargets()
	if len(targets) != 2 {
		t.Fatalf("proxy saw %d absolute-form requests, want 2: %v", len(targets), targets)
	}
	wantDifferential := "http://127.0.0.1:1/kcw-" + nonce
	foundDifferential, foundCanary := false, false
	for _, uri := range targets {
		switch uri {
		case wantDifferential:
			foundDifferential = true
		case canaryURL:
			foundCanary = true
		}
	}
	if !foundDifferential {
		t.Fatalf("differential absolute-form request %q not observed: %v", wantDifferential, targets)
	}
	if !foundCanary {
		t.Fatalf("canary absolute-form request %q not observed: %v", canaryURL, targets)
	}

	// Deduplication: with the canary confirmed, no OOB probe may be emitted.
	oobMu.Lock()
	hits := oobHits
	oobMu.Unlock()
	if hits != 0 {
		t.Fatalf("OOB collaborator received %d probe(s) even though the canary confirmed SSRF", hits)
	}

	// The canary listener must be closed after Run returns.
	conn, dialErr := net.DialTimeout("tcp", "127.0.0.1:"+port, 250*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		t.Fatalf("canary listener on port %s is still open after Run", port)
	}
}

func TestSSRFAbsoluteNormalServerNoFinding(t *testing.T) {
	rec := &ssrfRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAbsoluteRequestURI(r.RequestURI) {
			rec.addAbsolute(r.RequestURI)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Bad Request")
			return
		}
		rec.addOrigin()
		_, _ = io.WriteString(w, "keycloak")
	}))
	defer srv.Close()

	tc := ssrfTestContext(t, srv.URL, "")
	findings, err := (&ssrfAbsolute{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("a server that rejects absolute-form requests produced findings: %#v", findings)
	}
	if len(rec.absoluteTargets()) < 2 {
		t.Fatalf("expected the differential and canary probes to be sent, saw %v", rec.absoluteTargets())
	}
}

func TestSSRFAbsoluteDifferentialProxyError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAbsoluteRequestURI(r.RequestURI) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "upstream connect error: connection refused")
			return
		}
		_, _ = io.WriteString(w, "keycloak")
	}))
	defer srv.Close()

	tc := ssrfTestContext(t, srv.URL, "")
	findings, err := (&ssrfAbsolute{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want exactly 1 tentative differential finding", len(findings))
	}
	f := findings[0]
	if f.Severity != model.Medium {
		t.Fatalf("severity = %s, want medium", f.Severity)
	}
	if f.Confidence != model.Tentative {
		t.Fatalf("confidence = %s, want tentative", f.Confidence)
	}
	if f.Extracted["proxy_signal"] == "" {
		t.Fatalf("proxy signal not recorded: %#v", f.Extracted)
	}
	if !strings.Contains(f.Evidence, "GET http://127.0.0.1:1/kcw-") {
		t.Fatalf("evidence does not include the raw absolute-form request line: %q", f.Evidence)
	}
}

func TestSSRFAbsoluteOOBProbeInfoFinding(t *testing.T) {
	rec := &ssrfRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAbsoluteRequestURI(r.RequestURI) {
			rec.addAbsolute(r.RequestURI)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Bad Request")
			return
		}
		_, _ = io.WriteString(w, "keycloak")
	}))
	defer srv.Close()

	var oobMu sync.Mutex
	oobHits := 0
	oob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oobMu.Lock()
		oobHits++
		oobMu.Unlock()
		_, _ = io.WriteString(w, "oob")
	}))
	defer oob.Close()

	tc := ssrfTestContext(t, srv.URL, oob.URL)
	findings, err := (&ssrfAbsolute{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want exactly 1 informational OOB finding", len(findings))
	}
	f := findings[0]
	if f.Severity != model.Info {
		t.Fatalf("severity = %s, want info (unconfirmed OOB probe)", f.Severity)
	}
	if f.Confidence != model.Tentative {
		t.Fatalf("confidence = %s, want tentative", f.Confidence)
	}
	nonce := f.Extracted["nonce"]
	oobURL := f.Extracted["oob_url"]
	if nonce == "" || !strings.HasPrefix(oobURL, oob.URL+"/kcw-"+nonce) {
		t.Fatalf("OOB probe metadata is wrong: %#v", f.Extracted)
	}
	if !strings.Contains(f.Evidence, nonce) || !strings.Contains(f.Evidence, "verify") {
		t.Fatalf("OOB evidence must ask the operator to verify the nonce: %q", f.Evidence)
	}
	// The probe must have reached the target as an absolute-form request line
	// pointing at the OOB collaborator.
	foundOOB := false
	for _, uri := range rec.absoluteTargets() {
		if uri == oobURL {
			foundOOB = true
		}
	}
	if !foundOOB {
		t.Fatalf("target did not receive the absolute-form OOB probe %q: %v", oobURL, rec.absoluteTargets())
	}
	// The target rejected the request, so the collaborator itself must not have
	// been contacted; the finding is informational, not a confirmation.
	oobMu.Lock()
	hits := oobHits
	oobMu.Unlock()
	if hits != 0 {
		t.Fatalf("OOB collaborator received %d request(s); the unconfirmed finding must not claim a callback", hits)
	}
}

func TestSSRFProxySignal(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{name: "502", status: http.StatusBadGateway, body: "", want: true},
		{name: "503", status: http.StatusServiceUnavailable, body: "", want: true},
		{name: "504", status: http.StatusGatewayTimeout, body: "", want: true},
		{name: "connection refused body", status: http.StatusOK, body: "dial tcp: connection refused", want: true},
		{name: "upstream connect error body", status: http.StatusInternalServerError, body: "upstream connect error or disconnect/reset", want: true},
		{name: "bad gateway body", status: http.StatusOK, body: "Bad gateway", want: true},
		{name: "no route body", status: http.StatusOK, body: "no route to host", want: true},
		{name: "proxy error body", status: http.StatusOK, body: "Proxy error: denied", want: true},
		{name: "normal 400", status: http.StatusBadRequest, body: "Bad Request", want: false},
		{name: "normal 404", status: http.StatusNotFound, body: "Not Found", want: false},
		{name: "normal 421", status: http.StatusMisdirectedRequest, body: "Misdirected Request", want: false},
		{name: "normal 200", status: http.StatusOK, body: "keycloak", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ssrfProxySignal(tt.status, []byte(tt.body)) != ""
			if got != tt.want {
				t.Fatalf("ssrfProxySignal(%d, %q) = %v, want %v", tt.status, tt.body, got, tt.want)
			}
		})
	}
}

func TestSSRFLoopbackHost(t *testing.T) {
	tests := map[string]bool{
		"localhost":   true,
		"LOCALHOST":   true,
		"127.0.0.1":   true,
		"127.0.0.5":   true,
		"::1":         true,
		"[::1]":       true,
		"10.0.0.5":    false,
		"example.com": false,
		"":            false,
	}
	for host, want := range tests {
		if got := ssrfLoopbackHost(host); got != want {
			t.Fatalf("ssrfLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}
