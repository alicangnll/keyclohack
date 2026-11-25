package checks

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

const (
	// ssrfProbeClosedPort is a port that is closed on any normal host. An
	// absolute-form request routed through a target-side forward proxy makes the
	// proxy connect to this loopback port and fail, which is the differential
	// signal this module looks for.
	ssrfProbeClosedPort = 1
	// ssrfProbeTimeout bounds each raw probe so a hanging target cannot stall
	// the module.
	ssrfProbeTimeout = 8 * time.Second
	// ssrfCanaryWait is how long the loopback canary listener waits for a
	// callback after the probe was written.
	ssrfCanaryWait = 2 * time.Second
)

// ssrfAbsolute probes whether the target's HTTP front end forwards absolute-form
// request targets ("GET http://internal-host/path HTTP/1.1") instead of
// rejecting them or normalizing them to origin-form ("GET /path HTTP/1.1").
//
// The probe is unauthenticated and read-only. It sends one normal origin-form
// baseline GET through the shared client and then a small bounded number of raw
// HTTP/1.1 requests through internal/httpclient.RawAbsoluteForm. The raw helper
// is used on purpose: the shared client's net/http transport rewrites the
// request target to origin-form, and it can also route the probe through the
// configured --proxy, both of which would hide a target-side proxy behaviour.
//
// Detection has three tiers, strongest last:
//   - OOB: if Options.OOBURL is configured, an absolute-form request for
//     OOBURL/kcw-<nonce> is sent and an informational finding asks the operator
//     to verify the collaborator callback (never claims confirmation).
//   - Differential: an absolute-form request for a closed loopback port
//     (http://127.0.0.1:1/kcw-<nonce>) that comes back as a proxy-style failure
//     (502/503/504 or a proxy error page) while the normal baseline works is a
//     tentative indicator of a forward proxy.
//   - Local canary: when the target host itself is loopback (local demo/lab),
//     a listener on 127.0.0.1:0 is started and an absolute-form probe for its
//     URL is sent to the target. A callback proves end-to-end forwarding and is
//     reported as a confirmed High finding.
//
// Only the strongest single finding is reported (deduplication): confirmation
// overrides the tentative differential signal, which overrides the OOB note.
type ssrfAbsolute struct{ module.Base }

// Info implements module.Module.
func (m *ssrfAbsolute) Info() module.Info {
	return module.Info{
		ID:       "core-absolute-url-request-line-ssrf",
		Name:     "Absolute-form request line reached a forward proxy (SSRF)",
		Severity: model.High,
		Category: "ssrf",
		Tags:     []string{"ssrf", "proxy", "active", "network", "keycloak"},
		Description: "The target's HTTP front end accepts absolute-form request targets such as " +
			"\"GET http://127.0.0.1:1/ HTTP/1.1\" and, instead of rejecting or normalizing them to " +
			"origin-form paths, may forward them as an HTTP proxy. A raw socket is used so the request " +
			"target is not rewritten by the scanner's HTTP client and no configured --proxy is used.",
		Impact: "An unauthenticated attacker can make the Keycloak host (or the reverse proxy in front of it) " +
			"issue attacker-controlled requests to internal services, loopback-only admin interfaces or " +
			"cloud metadata endpoints (SSRF), potentially leading to credential theft or internal network access.",
		Remediation: "Reject absolute-form request lines at the edge and origin (for example return 400 when the " +
			"request target starts with http:// or https://), or normalize the request line to a path-only target " +
			"before routing. Never run a forward HTTP proxy in front of Keycloak. Restrict egress from the Keycloak " +
			"host and proxy to the destinations they actually need, and block loopback, link-local and cloud " +
			"metadata ranges.",
		References: []string{
			"https://www.rfc-editor.org/rfc/rfc9112#section-3.2.2",
			"https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
		},
		Source: "native",
	}
}

// ssrfModules returns the native absolute-form SSRF probe module.
func ssrfModules() []module.Module {
	return []module.Module{&ssrfAbsolute{}}
}

// Run implements module.Module.
func (m *ssrfAbsolute) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tc == nil || tc.Target == nil {
		return nil, nil
	}
	targetURL := strings.TrimSpace(tc.Target.BaseURL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(tc.Target.InputURL)
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, nil
	}
	hostHeader := u.Host

	nonce, err := ssrfNonce()
	if err != nil {
		return nil, fmt.Errorf("ssrf probe nonce: %w", err)
	}

	timeout := 10 * time.Second
	insecure := false
	oobURL := ""
	if tc.Options != nil {
		if d := tc.Options.Timeout(); d > 0 {
			timeout = d
		}
		insecure = tc.Options.Insecure
		oobURL = strings.TrimSpace(tc.Options.OOBURL)
	}
	rawOpts := httpclient.RawOptions{Insecure: insecure, Timeout: timeout}

	// Baseline: one normal origin-form GET through the shared client. It is the
	// control that separates a proxy-side failure from a broken target: if the
	// plain request already fails with 5xx, a 5xx on the probe proves nothing.
	baselineURL := strings.TrimRight(targetURL, "/") + "/"
	baselineStatus, baselineErr := ssrfBaseline(ctx, tc, baselineURL)
	baselineHealthy := baselineErr == nil && baselineStatus > 0 && baselineStatus < 500
	baselineDetail := fmt.Sprintf("baseline origin-form GET %s returned HTTP %d", baselineURL, baselineStatus)
	if baselineErr != nil {
		baselineDetail = fmt.Sprintf("baseline origin-form GET %s failed: %v", baselineURL, baselineErr)
	}

	// Differential probe: ask the target to fetch a closed loopback port.
	differentialURL := fmt.Sprintf("http://127.0.0.1:%d/kcw-%s", ssrfProbeClosedPort, nonce)
	differential, differentialErr := ssrfRawProbe(ctx, targetURL, differentialURL, rawOpts)
	differentialSignal := ""
	if differential != nil {
		differentialSignal = ssrfProxySignal(differential.Status, differential.Body)
	}
	differentialHit := differentialErr == nil && differentialSignal != "" && baselineHealthy

	// Local canary: only meaningful when the target shares the scanner's
	// loopback interface (local demo, lab or test deployment).
	var canary *ssrfCanary
	if ssrfLoopbackHost(u.Hostname()) {
		canary = ssrfRunLoopbackCanary(ctx, targetURL, nonce, rawOpts)
	}

	// Deduplicate: report only the strongest single finding.
	if canary != nil && canary.received {
		return []*model.Finding{ssrfCanaryFinding(tc, m.Info(), targetURL, hostHeader, nonce, canary, baselineDetail, baselineStatus)}, nil
	}
	if differentialHit {
		return []*model.Finding{ssrfDifferentialFinding(tc, m.Info(), targetURL, hostHeader, nonce, differential, differentialSignal, baselineDetail, baselineStatus)}, nil
	}
	if oobURL != "" {
		// Only reached when neither the canary nor the differential probe
		// confirmed forwarding, so the OOB note cannot duplicate those findings.
		return ssrfOOBFinding(ctx, tc, m.Info(), targetURL, hostHeader, oobURL, nonce, rawOpts), nil
	}
	return nil, nil
}

// ssrfBaseline performs the single normal origin-form control request.
func ssrfBaseline(ctx context.Context, tc *module.Context, baselineURL string) (int, error) {
	if tc.HTTP == nil {
		return 0, errors.New("no http client")
	}
	resp, err := tc.HTTP.Get(ctx, baselineURL,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	if err != nil {
		return 0, err
	}
	return resp.Status, nil
}

// ssrfRawProbe sends one raw absolute-form request against a bounded context.
func ssrfRawProbe(ctx context.Context, targetURL, absoluteURL string, opts httpclient.RawOptions) (*httpclient.RawResponse, error) {
	probeCtx, cancel := context.WithTimeout(ctx, ssrfProbeTimeout)
	defer cancel()
	return httpclient.RawAbsoluteForm(probeCtx, targetURL, absoluteURL, opts)
}

// ssrfCanary captures the outcome of a loopback canary probe.
type ssrfCanary struct {
	port        int
	probeURL    string
	received    bool
	requestLine string
	probe       *httpclient.RawResponse
	probeErr    error
}

// ssrfRunLoopbackCanary starts a one-shot HTTP-ish listener on 127.0.0.1:0,
// sends an absolute-form request for the listener URL to the target, and waits
// up to ssrfCanaryWait for a forwarded request to arrive.
func ssrfRunLoopbackCanary(ctx context.Context, targetURL, nonce string, opts httpclient.RawOptions) *ssrfCanary {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil
	}
	defer ln.Close() // always release the canary port, including on early return
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return nil
	}
	res := &ssrfCanary{
		port:     tcpAddr.Port,
		probeURL: fmt.Sprintf("http://127.0.0.1:%d/kcw-%s", tcpAddr.Port, nonce),
	}
	callbacks := make(chan string, 1)
	go func() {
		for {
			// The deadline makes the accept loop exit even if the module is not
			// able to close the listener promptly.
			_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(ssrfCanaryWait))
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go ssrfCanaryHandle(conn, nonce, callbacks)
		}
	}()

	res.probe, res.probeErr = ssrfRawProbe(ctx, targetURL, res.probeURL, opts)

	select {
	case line := <-callbacks:
		res.received = true
		res.requestLine = line
	case <-time.After(ssrfCanaryWait):
	case <-ctx.Done():
	}
	return res
}

// ssrfCanaryHandle answers one forwarded canary request and reports its request
// line when it carries the nonce.
func ssrfCanaryHandle(conn net.Conn, nonce string, callbacks chan<- string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ssrfCanaryWait))
	reader := bufio.NewReader(io.LimitReader(conn, 8<<10))
	var head strings.Builder
	for i := 0; i < 64; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		head.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	requestLine := strings.TrimSpace(strings.SplitN(head.String(), "\n", 2)[0])
	if strings.Contains(head.String(), nonce) {
		select {
		case callbacks <- requestLine:
		default:
		}
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
}

// ssrfNonce returns a random probe nonce used to correlate canary callbacks.
func ssrfNonce() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// ssrfLoopbackHost reports whether the target host is loopback (localhost,
// 127.0.0.0/8 or ::1).
func ssrfLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ssrfProxySignal describes the proxy-style failure signals in a probe
// response. An empty result means the response does not look like a
// target-side forward proxy failing to reach the requested upstream.
func ssrfProxySignal(status int, body []byte) string {
	var signals []string
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		signals = append(signals, "HTTP "+strconv.Itoa(status))
	}
	lower := strings.ToLower(string(body))
	for _, keyword := range []string{
		"connection refused",
		"upstream connect error",
		"bad gateway",
		"no route",
		"proxy error",
	} {
		if strings.Contains(lower, keyword) {
			signals = append(signals, "body contains "+strconv.Quote(keyword))
		}
	}
	return strings.Join(signals, ", ")
}

// ssrfCanaryFinding builds the confirmed High finding from a canary callback.
func ssrfCanaryFinding(tc *module.Context, info module.Info, targetURL, hostHeader, nonce string, canary *ssrfCanary, baselineDetail string, baselineStatus int) *model.Finding {
	f := tc.NewFinding(info)
	f.Name = "Confirmed SSRF: absolute-form request line forwarded to a loopback canary"
	f.Severity = model.High
	f.Confidence = model.Certain
	f.Realm = tc.Realm()
	f.Endpoint = targetURL
	f.Request = &model.HTTPEvidence{
		Method: http.MethodGet,
		URL:    canary.probeURL,
		Headers: map[string]string{
			"Host":       hostHeader,
			"User-Agent": "keyclohack",
			"Accept":     "*/*",
			"Connection": "close",
		},
	}
	if canary.probe != nil {
		f.Response = &model.HTTPEvidence{
			Status:  canary.probe.Status,
			URL:     canary.probeURL,
			Headers: ssrfHeadersToMap(canary.probe.Headers),
			Body:    ssrfSnippet(canary.probe.Body),
		}
	}
	probeLine := fmt.Sprintf("GET %s HTTP/1.1", canary.probeURL)
	responseDetail := "no response was returned to the scanner"
	if canary.probe != nil {
		responseDetail = fmt.Sprintf("the target answered the raw probe with %s", canary.probe.StatusLine)
	} else if canary.probeErr != nil {
		responseDetail = fmt.Sprintf("the raw probe failed after the request was written (%v)", canary.probeErr)
	}
	f.Evidence = fmt.Sprintf("sent raw absolute-form request line %q with Host: %s to %s and the loopback canary "+
		"http://127.0.0.1:%d received the forwarded request %q (nonce %s); %s; %s. "+
		"Port 127.0.0.1:%d is only reachable from the target host, so the target itself made the request.",
		probeLine, hostHeader, targetURL, canary.port, canary.requestLine, nonce, responseDetail, baselineDetail, canary.port)
	f.Extracted = map[string]string{
		"probe":            "absolute-form-request-line",
		"nonce":            nonce,
		"probe_url":        canary.probeURL,
		"canary_port":      strconv.Itoa(canary.port),
		"canary_callback":  canary.requestLine,
		"baseline_status":  strconv.Itoa(baselineStatus),
		"confidence_basis": "loopback canary callback",
	}
	return f
}

// ssrfDifferentialFinding builds the tentative Medium finding from the
// closed-loopback differential probe.
func ssrfDifferentialFinding(tc *module.Context, info module.Info, targetURL, hostHeader, nonce string, probe *httpclient.RawResponse, signal, baselineDetail string, baselineStatus int) *model.Finding {
	probeURL := fmt.Sprintf("http://127.0.0.1:%d/kcw-%s", ssrfProbeClosedPort, nonce)
	f := tc.NewFinding(info)
	f.Name = "Absolute-form request line reached a forward proxy (possible SSRF)"
	f.Severity = model.Medium
	f.Confidence = model.Tentative
	f.Realm = tc.Realm()
	f.Endpoint = targetURL
	f.Request = &model.HTTPEvidence{
		Method: http.MethodGet,
		URL:    probeURL,
		Headers: map[string]string{
			"Host":       hostHeader,
			"User-Agent": "keyclohack",
			"Accept":     "*/*",
			"Connection": "close",
		},
	}
	statusLine := "no status line"
	if probe != nil {
		statusLine = probe.StatusLine
		f.Response = &model.HTTPEvidence{
			Status:  probe.Status,
			URL:     probeURL,
			Headers: ssrfHeadersToMap(probe.Headers),
			Body:    ssrfSnippet(probe.Body),
		}
	}
	f.Evidence = fmt.Sprintf("a raw absolute-form request line %q with Host: %s sent to %s returned %s (%s), "+
		"while %s. Port 127.0.0.1:%d is closed on a normal host, so the failed upstream connection was made "+
		"from the target side, which indicates the front end treats absolute-form request targets as a proxy "+
		"request (possible SSRF). Tentative: an intermediate CDN or ingress or an unrelated 5xx can look the "+
		"same; confirm with a canary or OOB collaborator payload.",
		fmt.Sprintf("GET %s HTTP/1.1", probeURL), hostHeader, targetURL, statusLine, signal,
		baselineDetail, ssrfProbeClosedPort)
	f.Extracted = map[string]string{
		"probe":           "absolute-form-request-line",
		"nonce":           nonce,
		"probe_url":       probeURL,
		"proxy_signal":    signal,
		"baseline_status": strconv.Itoa(baselineStatus),
	}
	return f
}

// ssrfOOBFinding sends the configured out-of-band probe and returns an
// informational finding that asks the operator to verify the callback.
func ssrfOOBFinding(ctx context.Context, tc *module.Context, info module.Info, targetURL, hostHeader, oobURL, nonce string, opts httpclient.RawOptions) []*model.Finding {
	oobBase := strings.TrimRight(strings.TrimSpace(oobURL), "/")
	lower := strings.ToLower(oobBase)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		// The request target must be an absolute URL; skip an unusable OOB config
		// rather than sending a malformed request line.
		return nil
	}
	probeURL := oobBase + "/kcw-" + nonce
	probe, probeErr := ssrfRawProbe(ctx, targetURL, probeURL, opts)
	if probeErr != nil && probe == nil {
		// The probe never reached the target, so it is not worth a finding.
		return nil
	}
	f := tc.NewFinding(info)
	f.Name = "Absolute-form SSRF probe sent to OOB collaborator (verify callback)"
	f.Severity = model.Info
	f.Confidence = model.Tentative
	f.Realm = tc.Realm()
	f.Endpoint = targetURL
	f.Request = &model.HTTPEvidence{
		Method: http.MethodGet,
		URL:    probeURL,
		Headers: map[string]string{
			"Host":       hostHeader,
			"User-Agent": "keyclohack",
			"Accept":     "*/*",
			"Connection": "close",
		},
	}
	statusDetail := "no response was returned"
	if probe != nil {
		statusDetail = probe.StatusLine
		f.Response = &model.HTTPEvidence{
			Status:  probe.Status,
			URL:     probeURL,
			Headers: ssrfHeadersToMap(probe.Headers),
			Body:    ssrfSnippet(probe.Body),
		}
	}
	f.Evidence = fmt.Sprintf("sent raw absolute-form request line %q with Host: %s to %s (target answered %s); "+
		"nonce %s was embedded in the path. This only proves the probe was delivered: please verify the OOB "+
		"collaborator/interactsh log for a callback containing nonce %s, which would confirm SSRF. No differential "+
		"or local canary confirmation was observed, so this is an informational probe and was deduplicated against "+
		"those checks.",
		fmt.Sprintf("GET %s HTTP/1.1", probeURL), hostHeader, targetURL, statusDetail, nonce, nonce)
	f.Extracted = map[string]string{
		"probe":   "absolute-form-request-line",
		"nonce":   nonce,
		"oob_url": probeURL,
	}
	return []*model.Finding{f}
}

// ssrfHeadersToMap parses raw response header lines into a report-friendly map.
func ssrfHeadersToMap(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		if prev, exists := out[key]; exists && prev != "" {
			out[key] = prev + ", " + value
			continue
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ssrfSnippet returns a short, single-line-safe body snippet for evidence.
func ssrfSnippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	const max = 400
	if len(s) > max {
		s = s[:max] + "... [truncated]"
	}
	return s
}
