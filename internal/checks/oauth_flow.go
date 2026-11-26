package checks

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/authflow"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

const (
	// oauthFlowCanaryHost is the reserved RFC 2606 .invalid domain used for
	// every unregistered redirect_uri probe. It can never resolve, and no
	// redirect is ever followed, so a probe cannot send traffic to a third
	// party even if the server accepts it.
	oauthFlowCanaryHost = "keyclohack.invalid"

	oauthFlowMaxRealms   = 3
	oauthFlowMaxClients  = 3
	oauthFlowMaxFindings = 24
)

// oauthFlowHardening audits OAuth 2.0 / OpenID Connect flow capabilities and
// authorization-endpoint redirect hardening. It is read-only: discovery is a
// plain GET, every probe is a GET, no login form is submitted, no authorization
// code is exchanged, no token is requested and no client is registered.
//
// The capability-drift part compares the advertised endpoints, grant types,
// PKCE methods, PAR requirements, device/CIBA enablement, token exchange and
// DPoP advertisement, and reports only Info/Low/Medium drift because metadata
// alone cannot prove exploitability.
//
// The redirect-hardening part sends a control redirect_uri on the reserved
// .invalid domain first; a client is only tested further when that control is
// rejected, which keeps the check conservative. A fresh cookie jar is used for
// every probe and redirects are never followed.
type oauthFlowHardening struct{ module.Base }

// Info implements module.Module.
func (m *oauthFlowHardening) Info() module.Info {
	return module.Info{
		ID:   "core-oauth-flow-hardening",
		Name: "OAuth/OIDC flow capability drift and authorization-endpoint hardening",
		Description: "Reads each realm's OIDC discovery / RFC 8414 metadata and reports capability drift (PAR advertised but not required, PKCE plain, " +
			"device and CIBA enablement, token exchange, DPoP advertisement) plus read-only authorization-endpoint redirect hardening gaps: missing " +
			"redirect_uri enforcement, fragment-bearing redirect URIs, userinfo parser confusion and unregistered same-origin paths. Probes are plain " +
			"GETs with a reserved .invalid redirect URI; no login is submitted, no code is exchanged and no state is changed.",
		Severity: model.Medium,
		Category: "oauth",
		Tags:     []string{"keycloak", "oauth", "oidc", "config", "active"},
		References: []string{
			"https://www.rfc-editor.org/rfc/rfc6749",
			"https://www.rfc-editor.org/rfc/rfc7636",
			"https://www.rfc-editor.org/rfc/rfc8628",
			"https://www.rfc-editor.org/rfc/rfc9126",
			"https://www.rfc-editor.org/rfc/rfc8693",
			"https://www.rfc-editor.org/rfc/rfc9449",
			"https://www.rfc-editor.org/rfc/rfc9700",
		},
		Remediation: "Register exact HTTPS redirect URIs for every client and reject unregistered values before starting any login flow, including " +
			"fragment-bearing and userinfo-confused variants. Require authorization code + S256 PKCE for public clients, require PAR where request " +
			"tampering matters, disable unused device/CIBA/token-exchange capabilities, and enforce DPoP binding where it is advertised.",
		Impact: "Unenforced redirect URIs can divert an authorization code or token to an attacker-controlled destination, and over-broad flow " +
			"capabilities (PAR not required, PKCE plain, device/CIBA/token exchange for public clients) widen the pre-authentication attack surface. " +
			"Capability drift alone is a hardening observation and does not prove exploitability.",
		Source: "native",
	}
}

// oauthFlowDiscovery is one realm's fetched authorization server metadata.
type oauthFlowDiscovery struct {
	Realm    string
	Endpoint string
	Document *authflow.Discovery
	Response *httpclient.Response
}

// Run implements module.Module.
func (m *oauthFlowHardening) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > oauthFlowMaxRealms {
		realms = realms[:oauthFlowMaxRealms]
	}
	var findings []*model.Finding
	for _, realm := range realms {
		if len(findings) >= oauthFlowMaxFindings {
			break
		}
		discovery := m.fetchDiscovery(ctx, tc, realm)
		if discovery == nil || discovery.Document == nil {
			// No discovery metadata: skip the realm entirely rather than probing
			// guessed endpoints.
			continue
		}
		findings = append(findings, m.capabilityFindings(tc, discovery)...)
		if len(findings) >= oauthFlowMaxFindings {
			break
		}
		authEndpoint := strings.TrimSpace(discovery.Document.AuthorizationEndpoint)
		if authEndpoint == "" {
			// Endpoint absent: capability drift already reported where relevant.
			continue
		}
		findings = append(findings, m.probeFindings(ctx, tc, discovery.Realm, authEndpoint)...)
	}
	if len(findings) > oauthFlowMaxFindings {
		findings = findings[:oauthFlowMaxFindings]
	}
	return findings, nil
}

// fetchDiscovery reads OIDC discovery first and falls back to RFC 8414
// authorization server metadata. It returns nil when neither document exists.
func (m *oauthFlowHardening) fetchDiscovery(ctx context.Context, tc *module.Context, realm string) *oauthFlowDiscovery {
	endpoints := []string{tc.Target.WellKnownURL(realm), tc.Target.OAuthMetadataURL(realm)}
	seen := map[string]bool{}
	for _, endpoint := range endpoints {
		endpoint = strings.TrimSpace(endpoint)
		if endpoint == "" || seen[endpoint] {
			continue
		}
		seen[endpoint] = true
		resp, err := tc.HTTP.Get(ctx, endpoint,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(true),
			httpclient.WithHeader("Accept", "application/json"))
		if err != nil || resp == nil || resp.Status != http.StatusOK {
			continue
		}
		document, err := authflow.ParseDiscovery(resp.Body)
		if err != nil {
			continue
		}
		return &oauthFlowDiscovery{Realm: realm, Endpoint: endpoint, Document: document, Response: resp}
	}
	return nil
}

// capabilityFindings converts discovery capability-drift signals into report
// findings. Severity is capped at Medium by the authflow signal type.
func (m *oauthFlowHardening) capabilityFindings(tc *module.Context, discovery *oauthFlowDiscovery) []*model.Finding {
	signals := authflow.AnalyzeDiscovery(discovery.Document)
	if len(signals) == 0 {
		return nil
	}
	info := m.Info()
	findings := make([]*model.Finding, 0, len(signals))
	for _, signal := range signals {
		f := tc.NewFinding(info)
		f.ID = info.ID + "-" + oauthFlowIDSegment(discovery.Realm, "realm") + "-" + signal.Code
		f.Name = signal.Title
		f.Severity = oauthFlowSeverity(signal.Level)
		f.Confidence = oauthFlowConfidence(signal.Confidence)
		f.Realm = discovery.Realm
		f.Endpoint = discovery.Endpoint
		f.Description = signal.Detail
		f.Evidence = signal.Evidence
		if recommendation := strings.TrimSpace(signal.Recommendation); recommendation != "" {
			f.Remediation = recommendation
		}
		// Metadata responses are attached without body or cookies: the report
		// must never carry tokens or session material.
		f.Request = &model.HTTPEvidence{Method: http.MethodGet, URL: discovery.Endpoint}
		if discovery.Response != nil {
			f.Response = &model.HTTPEvidence{Status: discovery.Response.Status, URL: discovery.Endpoint}
		}
		findings = append(findings, f)
	}
	return findings
}

// oauthFlowProbeCase is one read-only authorization-endpoint probe.
type oauthFlowProbeCase struct {
	key         string
	title       string
	description string
	severity    model.Severity
	confidence  model.Confidence
	// redirectURI is sent verbatim; an empty value omits the parameter.
	redirectURI string
}

// probeFindings sends conservative GET probes to the authorization endpoint. A
// client is only evaluated when a control redirect_uri on the reserved .invalid
// domain is rejected first.
func (m *oauthFlowHardening) probeFindings(ctx context.Context, tc *module.Context, realm, authEndpoint string) []*model.Finding {
	clients := oauthFlowProbeClients(tc)
	if len(clients) == 0 {
		return nil
	}
	var findings []*model.Finding
	info := m.Info()
	for _, clientID := range clients {
		if len(findings) >= oauthFlowMaxFindings {
			break
		}
		nonce := oauthBypassNonce()
		control := oauthFlowControlURI(nonce)
		resp, probeURL, err := oauthFlowProbe(ctx, tc, authEndpoint, clientID, control, nonce)
		if err != nil || resp == nil {
			continue
		}
		verdict, detail := oauthBypassClassify(resp, control, authEndpoint)
		switch verdict {
		case oauthBypassVerdictRejected:
			// Hardened baseline: continue with the narrower probes.
		case oauthBypassVerdictAcceptedRedirect, oauthBypassVerdictAcceptedLogin:
			findings = append(findings, m.probeFinding(tc, info, realm, authEndpoint, clientID, oauthFlowControlCase(), control, probeURL, resp, verdict, detail))
			continue
		default:
			// Inconclusive response (WAF, 404, unrelated redirect): do not probe
			// this client further.
			continue
		}
		for _, testCase := range oauthFlowProbeCases(tc.Target.BaseURL, nonce) {
			if len(findings) >= oauthFlowMaxFindings {
				break
			}
			resp, probeURL, err := oauthFlowProbe(ctx, tc, authEndpoint, clientID, testCase.redirectURI, nonce)
			if err != nil || resp == nil {
				continue
			}
			verdict, detail := oauthBypassClassify(resp, testCase.redirectURI, authEndpoint)
			if verdict != oauthBypassVerdictAcceptedRedirect && verdict != oauthBypassVerdictAcceptedLogin {
				continue
			}
			findings = append(findings, m.probeFinding(tc, info, realm, authEndpoint, clientID, testCase, testCase.redirectURI, probeURL, resp, verdict, detail))
		}
	}
	return findings
}

// oauthFlowProbe sends one explicit GET authorization request. It uses a fresh
// cookie jar, never follows redirects and never submits credentials.
func oauthFlowProbe(ctx context.Context, tc *module.Context, authEndpoint, clientID, redirectURI, state string) (*httpclient.Response, string, error) {
	probe := tc.Fork()
	if probe == nil {
		return nil, "", fmt.Errorf("oauth flow hardening: no HTTP client available")
	}
	defer probe.CloseIdleConnections()
	query := url.Values{}
	query.Set("client_id", clientID)
	query.Set("response_type", "code")
	query.Set("scope", "openid")
	query.Set("state", state)
	if redirectURI != "" {
		query.Set("redirect_uri", redirectURI)
	}
	// A syntactically valid S256 challenge keeps PKCE-enforcing clients from
	// rejecting the probe before redirect_uri validation happens. The verifier is
	// intentionally discarded: the probe never exchanges a code.
	pkce, err := authflow.GeneratePKCE()
	if err != nil {
		return nil, "", err
	}
	query.Set("code_challenge", pkce.Challenge)
	query.Set("code_challenge_method", string(pkce.Method))
	separator := "?"
	if strings.Contains(authEndpoint, "?") {
		separator = "&"
	}
	probeURL := authEndpoint + separator + query.Encode()
	resp, err := probe.Get(ctx, probeURL,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
	if err != nil {
		return nil, probeURL, err
	}
	return resp, probeURL, nil
}

// oauthFlowControlCase is the unregistered .invalid control probe. An accepted
// control means the client does not enforce a redirect URI allowlist.
func oauthFlowControlCase() oauthFlowProbeCase {
	return oauthFlowProbeCase{
		key:        "unregistered-redirect-uri",
		title:      "Authorization endpoint accepts an arbitrary unregistered redirect_uri",
		severity:   model.Medium,
		confidence: model.Firm,
		description: "The authorization endpoint started a login flow for a redirect_uri on the reserved keyclohack.invalid domain, which cannot be " +
			"registered in a real client, so redirect_uri validation does not appear to enforce a client allowlist. The probe only requests the login " +
			"page: no credentials are submitted, no code or token is issued and redirects are not followed. Confirm the client's registered allowlist " +
			"with an admin token before rating it exploitable.",
	}
}

// oauthFlowProbeCases builds the narrower redirect-hardening probes.
func oauthFlowProbeCases(baseURL, nonce string) []oauthFlowProbeCase {
	canary := "https://" + oauthFlowCanaryHost + "/kcw-flow-cb"
	host, origin := oauthFlowTargetParts(baseURL)
	cases := []oauthFlowProbeCase{
		{
			key:        "missing-redirect-uri",
			title:      "Authorization endpoint does not require a redirect_uri",
			severity:   model.Low,
			confidence: model.Firm,
			description: "The authorization endpoint started a login flow for an authorization code request that carried no redirect_uri. Keycloak " +
				"normally rejects such requests as invalid, so this suggests the client accepts a missing redirect URI or the endpoint is fronted by a " +
				"component that drops redirect_uri enforcement. No login is submitted and no code is issued.",
		},
		{
			key:         "fragment-redirect-uri",
			title:       "Authorization endpoint accepts a redirect_uri containing a fragment",
			severity:    model.Low,
			confidence:  model.Firm,
			redirectURI: canary + "#kcw-flow-fragment-" + nonce,
			description: "The authorization endpoint accepted a redirect_uri that ends in a URL fragment. Fragments are never sent to the authorization " +
				"server by browsers, so a strict validator must treat such a URI as unregistered; accepting it indicates fragment stripping or " +
				"normalization before redirect_uri matching.",
		},
	}
	if host != "" {
		cases = append(cases, oauthFlowProbeCase{
			key:         "userinfo-redirect-uri",
			title:       "Authorization endpoint accepts a redirect_uri with userinfo parser confusion",
			severity:    model.Low,
			confidence:  model.Firm,
			redirectURI: "https://" + host + "@" + oauthFlowCanaryHost + "/kcw-flow-cb",
			description: "The authorization endpoint accepted a redirect_uri whose host is the reserved keyclohack.invalid domain with the target host " +
				"placed in the userinfo part. A validator that compares the wrong URL component can treat this value as same-origin while a browser " +
				"would connect to keyclohack.invalid instead.",
		})
	}
	if origin != "" {
		cases = append(cases, oauthFlowProbeCase{
			key:         "origin-path-redirect-uri",
			title:       "Authorization endpoint accepts an unregistered redirect path on the target origin",
			severity:    model.Low,
			confidence:  model.Tentative,
			redirectURI: origin + "/kcw-flow-unregistered-" + nonce,
			description: "The authorization endpoint accepted a redirect_uri on the target origin with a path that this scanner did not register. The " +
				"client may intentionally use a wildcard same-origin redirect pattern; verify its registered allowlist before treating this as a bypass.",
		})
	}
	return cases
}

// oauthFlowProbeClients returns the already-enumerated OIDC client ids to probe.
// The probe is skipped when discovery/enumeration found no clients.
func oauthFlowProbeClients(tc *module.Context) []string {
	if tc == nil || tc.Target == nil {
		return nil
	}
	out := make([]string, 0, oauthFlowMaxClients)
	seen := map[string]bool{}
	for _, clientID := range tc.Target.Clients {
		clientID = strings.TrimSpace(clientID)
		if clientID == "" || seen[clientID] {
			continue
		}
		seen[clientID] = true
		out = append(out, clientID)
		if len(out) >= oauthFlowMaxClients {
			break
		}
	}
	return out
}

// oauthFlowTargetParts returns the host[:port] and origin of the target base URL.
func oauthFlowTargetParts(baseURL string) (host, origin string) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", ""
	}
	return parsed.Host, strings.ToLower(parsed.Scheme) + "://" + parsed.Host
}

// oauthFlowControlURI is a redirect_uri on the reserved .invalid domain.
func oauthFlowControlURI(nonce string) string {
	return "https://" + oauthFlowCanaryHost + "/kcw-flow-control-" + nonce
}

// probeFinding builds the report entry for one accepted authorization probe.
func (m *oauthFlowHardening) probeFinding(tc *module.Context, info module.Info, realm, authEndpoint, clientID string, testCase oauthFlowProbeCase, candidate, probeURL string, resp *httpclient.Response, verdict oauthBypassVerdict, detail string) *model.Finding {
	f := tc.NewFinding(info)
	f.ID = info.ID + "-" + oauthFlowIDSegment(realm, "realm") + "-" + oauthFlowIDSegment(clientID, "client") + "-" + testCase.key
	f.Name = testCase.title
	f.Severity = testCase.severity
	f.Confidence = testCase.confidence
	f.Realm = realm
	f.Endpoint = authEndpoint
	f.Description = testCase.description
	f.Evidence = oauthFlowProbeEvidence(clientID, candidate, resp, verdict, detail)
	f.Request = &model.HTTPEvidence{Method: http.MethodGet, URL: probeURL}
	f.Response = oauthFlowSafeResponseEvidence(resp)
	return f
}

// oauthFlowProbeEvidence summarizes a probe without copying response bodies or
// cookies.
func oauthFlowProbeEvidence(clientID, candidate string, resp *httpclient.Response, verdict oauthBypassVerdict, detail string) string {
	redirect := "redirect_uri omitted"
	if candidate != "" {
		redirect = fmt.Sprintf("redirect_uri=%q", candidate)
	}
	parts := []string{
		fmt.Sprintf("client_id=%q", clientID),
		redirect,
		fmt.Sprintf("status=%d", resp.Status),
		"method=GET",
	}
	switch verdict {
	case oauthBypassVerdictAcceptedRedirect:
		parts = append(parts, "acceptance=Location targets the candidate")
	case oauthBypassVerdictAcceptedLogin:
		parts = append(parts, "acceptance=login flow started")
	}
	if detail != "" {
		parts = append(parts, detail)
	}
	if location := strings.TrimSpace(resp.Location()); location != "" {
		parts = append(parts, fmt.Sprintf("location=%q", model.Truncate(location, 200)))
	}
	return strings.Join(parts, "; ")
}

// oauthFlowSafeResponseEvidence keeps only status, URL, Location and
// Content-Type: no bodies, no Set-Cookie and no authentication headers.
func oauthFlowSafeResponseEvidence(resp *httpclient.Response) *model.HTTPEvidence {
	if resp == nil {
		return nil
	}
	evidence := &model.HTTPEvidence{Status: resp.Status, URL: resp.URL}
	headers := map[string]string{}
	if location := strings.TrimSpace(resp.Location()); location != "" {
		headers["Location"] = location
	}
	if contentType := strings.TrimSpace(resp.ContentType()); contentType != "" {
		headers["Content-Type"] = contentType
	}
	if len(headers) > 0 {
		evidence.Headers = headers
	}
	return evidence
}

// oauthFlowSeverity maps an authflow signal level to a report severity. The
// authflow type cannot express High or Critical, so this check cannot make a
// critical claim from metadata alone.
func oauthFlowSeverity(level authflow.Level) model.Severity {
	switch level {
	case authflow.LevelMedium:
		return model.Medium
	case authflow.LevelLow:
		return model.Low
	default:
		return model.Info
	}
}

// oauthFlowConfidence maps authflow confidence to report confidence.
func oauthFlowConfidence(confidence authflow.Confidence) model.Confidence {
	switch confidence {
	case authflow.ConfidenceTentative:
		return model.Tentative
	default:
		return model.Firm
	}
}

// oauthFlowIDSegment converts a realm or client id into a safe, stable finding
// id segment, appending a short deterministic hash when sanitization is lossy.
func oauthFlowIDSegment(value, fallback string) string {
	segment := sanitizeID(value)
	if segment == "" {
		return fallback
	}
	if segment == value {
		return segment
	}
	sum := fnv.New32a()
	_, _ = sum.Write([]byte(value))
	return fmt.Sprintf("%s-%06x", segment, sum.Sum32()&0xffffff)
}
