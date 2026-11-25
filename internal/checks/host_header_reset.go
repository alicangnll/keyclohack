package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// hostHeaderResetPoisoning checks the CVE-like pattern described in public
// Keycloak bug-bounty writeups: a reverse proxy trusts X-Forwarded-Host (or a
// related forwarded host header) and Keycloak uses it to build the
// reset-credentials form action. A poisoned form action means the reset email
// link and its issuer/audience are generated for the attacker host, enabling
// token replay and account takeover. The check is read-only: it never submits
// the reset form and never causes email to be sent.
type hostHeaderResetPoisoning struct{ module.Base }

func (m *hostHeaderResetPoisoning) Info() module.Info {
	return module.Info{
		ID:          "core-host-header-reset-poisoning",
		Name:        "Host header poisoning of password-reset form",
		Description: "A reset-credentials form action was generated with an attacker-controlled forwarded host. The same poisoned host is used in the emailed reset link and its issuer/audience claims; replaying the link with the same header can let an attacker reset an account password. This check does not submit the reset form or send mail.",
		Severity:    model.High,
		Category:    "auth",
		Tags:        []string{"keycloak", "host-header", "password-reset", "account-takeover", "active"},
		Remediation: "Do not trust client-supplied X-Forwarded-*/Forwarded headers. Configure --proxy-headers and --proxy-trusted-addresses for the exact reverse proxy, strip forwarded headers at the edge, and pin the public hostname/issuer used in generated URLs and emails.",
		References: []string{
			"https://www.keycloak.org/server/reverseproxy",
			"https://hun33er.medium.com/how-ai-helped-me-bypass-a-fixed-host-header-injection-leading-to-account-takeover-61107d8c2d21",
		},
		Source: "native",
	}
}

const resetPoisonCanary = "keyclohack-reset.invalid"

var resetPoisonVariants = []struct {
	name    string
	headers map[string]string
}{
	{"X-Forwarded-Host", map[string]string{"X-Forwarded-Host": resetPoisonCanary}},
	{"X-Forwarded-Server", map[string]string{"X-Forwarded-Server": resetPoisonCanary}},
	{"X-Original-Host", map[string]string{"X-Original-Host": resetPoisonCanary}},
	{"X-Host", map[string]string{"X-Host": resetPoisonCanary}},
	{"X-Forwarded-For", map[string]string{"X-Forwarded-For": resetPoisonCanary}},
	{"Forwarded-Host", map[string]string{"Forwarded-Host": resetPoisonCanary}},
	{"Forwarded", map[string]string{"Forwarded": "host=" + resetPoisonCanary + ";proto=https"}},
}

func (m *hostHeaderResetPoisoning) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	var findings []*model.Finding
	for _, realm := range realms {
		if tc.Target.Discovery(realm) == nil {
			continue
		}
		resetURL := tc.Target.RealmPath(realm, "login-actions/reset-credentials") + "?client_id=account"
		baseline, err := tc.HTTP.Get(ctx, resetURL,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(true))
		if err != nil || baseline == nil || baseline.Status != 200 {
			continue
		}
		baselineActions := formActionValues(baseline.Text())
		baselinePoisoned := containsHost(baselineActions, resetPoisonCanary)
		if baselinePoisoned {
			continue
		}
		var vulnerable []string
		var firstAction string
		var firstResp *httpclient.Response
		for _, variant := range resetPoisonVariants {
			opts := []httpclient.Option{
				httpclient.WithNoCache(),
				httpclient.WithFollowRedirects(true),
			}
			for key, value := range variant.headers {
				opts = append(opts, httpclient.WithHeader(key, value))
			}
			resp, err := tc.HTTP.Get(ctx, resetURL, opts...)
			if err != nil || resp == nil || resp.Status != 200 {
				continue
			}
			actions := formActionValues(resp.Text())
			if !containsHost(actions, resetPoisonCanary) {
				continue
			}
			vulnerable = append(vulnerable, variant.name)
			if firstAction == "" {
				firstAction = strings.Join(actions, ", ")
				firstResp = resp
			}
		}
		if len(vulnerable) == 0 {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.ID = "core-host-header-reset-poisoning-" + realm
		f.Realm = realm
		f.Endpoint = resetURL
		f.Confidence = model.Firm
		f.Evidence = fmt.Sprintf("reset-credentials form action reflected attacker host via %s; still no reset form was submitted and no email was sent; action=%q",
			strings.Join(vulnerable, ", "), firstAction)
		if firstResp != nil {
			f.Request, f.Response = firstResp.Evidence()
		}
		findings = append(findings, f)
	}
	return findings, nil
}

func formActionValues(body string) []string {
	lower := strings.ToLower(body)
	var actions []string
	for offset := 0; ; {
		start := strings.Index(lower[offset:], "<form")
		if start < 0 {
			break
		}
		start += offset
		end := strings.Index(lower[start:], ">")
		if end < 0 {
			break
		}
		end += start
		attrs := selfAttrs(body[start : end+1])
		if action := attrs["action"]; action != "" {
			actions = append(actions, htmlUnescape(action))
		}
		offset = end + 1
	}
	return actions
}

func containsHost(values []string, host string) bool {
	for _, value := range values {
		lower := strings.ToLower(value)
		if strings.Contains(lower, host) {
			return true
		}
	}
	return false
}
