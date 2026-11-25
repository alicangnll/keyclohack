package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// verboseErrors detects development/debug error pages that expose Java stack
// traces, internal package names or filesystem paths. Production Keycloak pages
// are intentionally generic; this is a hardening check, not an exploit.
type verboseErrors struct{ module.Base }

func (m *verboseErrors) Info() module.Info {
	return module.Info{
		ID:          "core-verbose-error-pages",
		Name:        "Verbose error pages expose stack traces",
		Description: "A Keycloak error response contains Java stack-trace/internal-path markers (org.keycloak, java.lang, Caused by, at org.), which leaks implementation details and may indicate development/debug mode on a production endpoint.",
		Severity:    model.Low,
		Category:    "exposure",
		Tags:        []string{"keycloak", "error", "debug", "exposure", "misconfig"},
		Remediation: "Run Keycloak in production mode (kc.sh start, not start-dev), do not enable debug/stack traces, and ensure the reverse proxy returns generic 4xx/5xx pages without backend exception details.",
		Source:      "native",
	}
}

func (m *verboseErrors) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realm := tc.Realm()
	issuer := realmIssuer(tc.Target, realm)
	nonce := fmt.Sprintf("kcw-%d", len(realm))
	authURL := tc.Target.Endpoint(realm, "authorization")
	var findings []*model.Finding
	if authURL != "" {
		q := url.Values{
			"client_id":     {"keyclohack-unknown-" + nonce},
			"redirect_uri":  {"not-a-valid-uri-" + nonce},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		resp, err := tc.HTTP.Get(ctx, authURL+"?"+q.Encode(),
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false))
		if err == nil && resp != nil {
			if evidence, ok := stackTraceEvidence(resp.Text()); ok {
				f := tc.NewFinding(m.Info())
				f.ID = "core-verbose-error-pages-auth-" + nonce
				f.Realm = realm
				f.Endpoint = resp.URL
				f.Confidence = model.Firm
				f.Evidence = "authorization error page: " + evidence
				f.Request, f.Response = resp.Evidence()
				findings = append(findings, f)
			}
		}
	}
	// Malformed dynamic-client-registration and token requests exercise error
	// serialization without creating a client or minting a token.
	for _, endpoint := range []string{
		tc.Target.RealmPath(realm, "clients-registrations/openid-connect"),
		tc.Target.Endpoint(realm, "token"),
	} {
		if endpoint == "" {
			continue
		}
		body, _ := json.Marshal(map[string]any{"keycloak": nonce, "<invalid-json": true})
		resp, err := tc.HTTP.Post(ctx, endpoint,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Content-Type", "application/json"),
			httpclient.WithBody(body))
		if err != nil || resp == nil {
			continue
		}
		if evidence, ok := stackTraceEvidence(resp.Text()); ok {
			f := tc.NewFinding(m.Info())
			f.ID = "core-verbose-error-pages-" + mapURLHash(endpoint)
			f.Realm = realm
			f.Endpoint = endpoint
			f.Confidence = model.Firm
			f.Evidence = "error response: " + evidence
			f.Request, f.Response = resp.Evidence()
			findings = append(findings, f)
		}
	}
	_ = issuer
	return findings, nil
}

// stackTraceEvidence requires strong stack-trace markers to avoid matching the
// generic Keycloak error page wording.
func stackTraceEvidence(body string) (string, bool) {
	lower := strings.ToLower(body)
	parts := []string{"java.lang.", "org.keycloak.", "caused by:", " at org.", "at java.", "stacktrace", "exception:"}
	for _, marker := range parts {
		if idx := strings.Index(lower, marker); idx >= 0 {
			start := idx - 80
			if start < 0 {
				start = 0
			}
			end := idx + 180
			if end > len(body) {
				end = len(body)
			}
			return strings.TrimSpace(body[start:end]), true
		}
	}
	return "", false
}
