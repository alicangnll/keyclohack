package vuln

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// cve2026127227 grades CVE-2026-127227, the reusable post-broker-login
// completion state that lets an attacker with a valid linked identity at an
// external identity provider finish a brokered login as any local user whose
// username they know. Fixed in Keycloak 26.8.3 (commit af9472e7, which also
// fixes CVE-2026-114461).
//
// The check is version-gated and evidence-driven; it never completes a login,
// never submits a victim username and never uses any account beyond an
// anonymous unauthenticated browser flow:
//   - it re-requests the login page and looks for enabled identity-provider
//     login links (/broker/{alias}/login), proving the brokering precondition;
//   - it probes GET /realms/{realm}/login-actions/reset-credentials and
//     accepts HTTP 200 with the reset choose-user form (or a non-redirecting
//     302 with the same form) as "Forgot password enabled".
//
// Without both preconditions the issue is unreachable regardless of version,
// so only version + preconditions together produce the critical finding.
type cve2026127227 struct{ module.Base }

// The vendor shipped the fix on 26.8.3 plus maintained-line backports: upstream
// 26.6.10 and the Red Hat build of Keycloak 26.4.19 (RH-SSO 7.6.15 is a separate
// product version line). A release at or above the fix version of its own line is
// patched; everything else below 26.8.3 is in range.
var cve2026127227FixLines = []struct {
	line string // "major.minor" prefix; "" matches every release
	fix  *version.Version
}{
	{"", version.MustParse("26.8.3")},
	{"26.6", version.MustParse("26.6.10")},
	{"26.4", version.MustParse("26.4.19")},
}

// cve2026127227Patched reports whether the detected release carries the fix.
func cve2026127227Patched(ver *version.Version) bool {
	if ver == nil {
		return false
	}
	for _, line := range cve2026127227FixLines {
		if line.line != "" && !strings.HasPrefix(ver.String(), line.line+".") {
			continue
		}
		if ver.GreaterOrEqual(line.fix) {
			return true
		}
	}
	return false
}

func (m *cve2026127227) Info() module.Info {
	return module.Info{
		ID:       "core-cve-2026-127227",
		Name:     "CVE-2026-127227: account takeover via reusable post-broker-login completion state",
		Severity: model.Critical,
		Category: "cve",
		CVEs:     []string{"CVE-2026-127227"},
		CVSS:     9.6,
		Affected: []string{"<26.8.3"},
		Tags:     []string{"keycloak", "cve", "cve2026", "broker", "account-takeover"},
		Description: "An attacker with a valid, locally linked account at an identity provider can complete a " +
			"brokered login as any local user of a Keycloak realm up to 26.8.2 without the victim's password or MFA. " +
			"After the provider's post-broker-login flow completes, the auth-session completion flag survives a " +
			"selected-user change made through the reset-credentials flow, and the after-post-broker-login endpoint " +
			"finishes the login for whichever user is selected at replay time. Fixed in 26.8.3 by commit af9472e7 " +
			"(the same commit fixes CVE-2026-114461). The check is version-gated and confirms only the preconditions: " +
			"an enabled identity-provider login link on the realm login page and the reset-credentials (Forgot " +
			"password) flow reachable. No login is completed and no victim username is submitted.",
		Impact: "A remote attacker holding any valid external-provider account that is linked (or able to " +
			"first-broker-login) can impersonate any local user of the realm, including realm administrators, " +
			"bypassing password and MFA controls entirely.",
		Remediation: "Upgrade to Keycloak 26.8.3 or later (Red Hat build of Keycloak 26.4.19, RH-SSO 7.6.15). " +
			"As mitigation, disable unused identity-provider brokering, require a completing post-broker-login " +
			"flow only where needed, and consider disabling Forgot password on high-privilege realms until upgraded.",
		References: []string{
			"https://github.com/dinosn/CVE-2026-127227",
			"https://github.com/Snizi/CVE-2026-127227-Exploitation-Guide",
			"https://github.com/keycloak/keycloak/issues/56244",
			"https://github.com/keycloak/keycloak/commit/af9472e700d3d63fef7aa6cbebf183c7a19e2890",
			"https://bugzilla.redhat.com/show_bug.cgi?id=2572646",
			"https://access.redhat.com/security/cve/CVE-2026-127227",
		},
		Authors: []string{"keyclohack"},
		Source:  "native",
	}
}

type pblProbe struct {
	preconditions  []string
	resetStatus    int
	resetReachable bool
	idpAliases     []string
	resp           *httpclient.Response
}

// Run performs the safe precondition probe. Findings:
//   - version >= the line's fix version: no finding (fixed).
//   - version in range + both preconditions: critical/tentative. The check
//     observes the precondition surfaces only; it never exercises the
//     post-broker-login completion flow against the scanned target, so the
//     finding is version-correlated, not a directly observed takeover
//     (docs/MODULES.md: certain is reserved for directly observed behaviour).
//   - version in range + preconditions partially confirmable: high/tentative
//     depending on what failed.
//   - version unknown: conditional probe only; finding only when both
//     preconditions are positively confirmed (critical, tentative).
func (m *cve2026127227) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	client := tc.Fork()
	if client == nil {
		client = tc.HTTP
	}
	fl := newFlow(ctx, client)
	probe := m.probe(tc, fl)

	ver := tc.Target.Version
	if cve2026127227Patched(ver) {
		return nil, nil
	}
	inRange := ver != nil // every unpatched release below the line's fix is in range

	both := len(probe.idpAliases) > 0 && probe.resetReachable
	idpOnly := len(probe.idpAliases) > 0 && !probe.resetReachable
	resetOnly := len(probe.idpAliases) == 0 && probe.resetReachable

	switch {
	case both:
		info := m.Info()
		f := tc.NewFinding(info)
		f.Realm = tc.Realm()
		// Tentative: the probe confirms the precondition surfaces and the
		// version is inside the affected range, but the reusable
		// post-broker-login completion state itself was never exercised
		// against this target. Lab-confirmed on 26.8.2 is evidence for the
		// version, not for this host.
		f.Confidence = model.Tentative
		attachEvidence(f, probe.resp)
		f.Evidence = m.evidence(ver, probe, "both takeover preconditions are served (version-correlated: "+
			"enabled identity-provider login link + reachable reset-credentials flow on an affected release; the "+
			"post-broker-login completion flow itself was not exercised against this target). On affected builds "+
			"(all releases below 26.8.3, plus pre-backport 26.6.x/26.4.x) a linked attacker can redirect the brokered "+
			"login to any local user; the active check stops here and does not log in.")
		return []*model.Finding{f}, nil
	case inRange && idpOnly:
		// Brokering confirmed, reset flow not reachable: the lab-measured variant A
		// needs both preconditions. The vendor states a domain-renaming variant
		// reaches the same completion flag without Forgot password, but that path is
		// not lab-verified here — grade high/tentative instead of critical.
		f := tc.NewFinding(infoForUnconfirmed(m.Info()))
		f.Realm = tc.Realm()
		f.Confidence = model.Tentative
		attachEvidence(f, probe.resp)
		f.Evidence = m.evidence(ver, probe, "an enabled identity-provider login link was served but the "+
			"reset-credentials probe did not confirm Forgot password (HTTP "+itoa(probe.resetStatus)+"). The vendor "+
			"states a domain-renaming variant reaches the same completion flag without it; confirm the realm "+
			"configuration manually.")
		return []*model.Finding{f}, nil
	case inRange && resetOnly:
		f := tc.NewFinding(infoForUnconfirmed(m.Info()))
		f.Realm = tc.Realm()
		f.Confidence = model.Tentative
		attachEvidence(f, probe.resp)
		f.Evidence = m.evidence(ver, probe, "the reset-credentials (Forgot password) flow is reachable but no "+
			"identity-provider login link was found on the login page (a hidden alias or auto-redirect broker may "+
			"still exist). Version alone is inside the affected range.")
		return []*model.Finding{f}, nil
	case inRange:
		// Version inside the range but neither precondition positively
		// confirmed (or the probes failed); report a tentative version-only hit.
		affected, known := tc.Affected(m.Info())
		if !known || !affected {
			return nil, nil
		}
		return m.versionFallback(tc, probe, "")
	}
	// Version unknown: only the positively-confirmed case above produces a
	// finding; stay silent otherwise (matches the 10770 module's policy).
	return nil, nil
}

func (m *cve2026127227) versionFallback(tc *module.Context, probe pblProbe, reason string) ([]*model.Finding, error) {
	info := m.Info()
	info.Name = "CVE-2026-127227: version inside affected range (preconditions unconfirmed)"
	info.Severity = model.High
	f := tc.NewFinding(info)
	f.Realm = tc.Realm()
	f.Confidence = model.Tentative
	f.Endpoint = tc.Target.WellKnownURL(tc.Realm())
	detail := "detected Keycloak " + tc.Target.VersionString() + " is inside the affected range for CVE-2026-127227"
	if reason != "" {
		detail += ", but the precondition probe was inconclusive: " + reason
	} else {
		detail += ", but neither takeover precondition could be positively confirmed remotely (no identity-provider " +
			"login link on the login page and no reachable reset-credentials flow)"
	}
	detail += ". A linked external-provider account can complete a brokered login as any local user on affected builds."
	f.Evidence = detail
	attachEvidence(f, probe.resp)
	return []*model.Finding{f}, nil
}

// probe exercises the two precondition surfaces with an anonymous flow.
func (m *cve2026127227) probe(tc *module.Context, fl *checkFlow) pblProbe {
	out := pblProbe{resetStatus: 0}
	authEP := authEndpointFor(tc)
	if authEP == "" || fl.remaining() < 2 {
		return out
	}
	query := url.Values{
		"client_id":             {"account"},
		"redirect_uri":          {realmIssuer(tc) + "/account/"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {randState()},
		"code_challenge":        {func() string { _, c := pkceS256(); return c }()},
		"code_challenge_method": {"S256"},
	}
	login, err := fl.get(authEP+"?"+query.Encode(), false)
	if err != nil || login == nil {
		return out
	}
	out.resp = login
	body := login.Text()
	out.idpAliases = brokerAliases(body)
	// A 302 login redirect (default IdP / organization broker) hides the login
	// page; probe reset-credentials regardless below.
	reset := probeResetCredentials(fl, tc)
	out.resetStatus = reset.status
	out.resetReachable = reset.reachable
	return out
}

type resetProbe struct {
	status    int
	reachable bool
	reason    string
	resp      *httpclient.Response
}

// probeResetCredentials mirrors the PoC/lab access pattern: GET the
// reset-credentials entry point with the tab_id/client_data of a fresh
// authorization request. Keycloak answers 200 with the choose-user form when
// Forgot password is enabled and 302 to the login page when it is not.
func probeResetCredentials(fl *checkFlow, tc *module.Context) resetProbe {
	out := resetProbe{}
	if fl.remaining() < 1 {
		out.reason = "request budget exhausted"
		return out
	}
	resetURL := strings.TrimRight(realmIssuer(tc), "/") + "/login-actions/reset-credentials"
	resp, err := fl.get(resetURL, false)
	if err != nil || resp == nil {
		out.reason = "reset-credentials probe request failed"
		return out
	}
	out.resp = resp
	out.status = resp.Status
	if resp.Status == 200 {
		body := resp.Text()
		form := firstForm(body)
		if form == nil || form.Action == "" {
			out.reason = "reset-credentials page returned HTTP 200 without a form"
			return out
		}
		// The page must identify itself as the reset-credentials choose-user form.
		// A misconfigured theme can serve the ordinary login page here; accepting
		// any username/password form would false-positive (a plain kc-form-login
		// with an authenticate action is NOT the reset form).
		if resetFormMarker(body, form) {
			out.reachable = true
			return out
		}
		out.reason = "reset-credentials page did not render the choose-user reset form " +
			"(action=" + truncateForReason(form.Action) + ")"
		return out
	}
	if resp.Status >= 300 && resp.Status < 400 && resp.Location() != "" {
		location := resp.Location()
		if len(location) > 120 {
			location = location[:120] + "..."
		}
		out.reason = "reset-credentials redirected (Forgot password likely disabled): " + location
		return out
	}
	out.reason = fmt.Sprintf("reset-credentials probe returned HTTP %d", resp.Status)
	return out
}

// resetFormMarker reports whether the page renders the reset-credentials
// choose-user form: either the theme's kc-reset-password-form element or a form
// action that targets the reset-credentials handler.
func resetFormMarker(body string, form *htmlForm) bool {
	if strings.Contains(body, "kc-reset-password-form") {
		return true
	}
	action := strings.ToLower(form.Action)
	if strings.Contains(action, "reset-credentials") {
		return true
	}
	// SPA themes render no server-side form; the kcContext reset URL counts.
	return strings.Contains(htmlUnescapeJS(body), "login-actions/reset-credentials") &&
		formFieldNamed(form, "username")
}

func truncateForReason(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func htmlUnescapeJS(s string) string {
	return strings.NewReplacer("&amp;", "&", "&#38;", "&").Replace(s)
}

func formFieldNamed(form *htmlForm, name string) bool {
	if form == nil {
		return false
	}
	if _, ok := form.Fields[name]; ok {
		return true
	}
	_, ok := form.Hidden[name]
	return ok
}

// brokerAliases extracts identity-provider aliases from enabled IdP login
// links on a login page (/broker/{alias}/login?...). Empty when the login page
// was never rendered (redirect) or no IdP link exists.
func brokerAliases(body string) []string {
	if body == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, anchor := range anchorTagRe.FindAllString(body, -1) {
		href, ok := tagAttr(anchor, "href")
		if !ok {
			continue
		}
		if idx := strings.Index(href, "/broker/"); idx >= 0 {
			rest := href[idx+len("/broker/"):]
			alias := rest
			if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
				alias = rest[:cut]
			}
			alias, err := url.PathUnescape(alias)
			if err != nil || alias == "" || seen[alias] {
				continue
			}
			seen[alias] = true
			out = append(out, alias)
		}
	}
	return out
}

func (m *cve2026127227) evidence(ver *version.Version, probe pblProbe, conclusion string) string {
	var b strings.Builder
	if ver != nil {
		b.WriteString("Keycloak " + ver.String())
	} else {
		b.WriteString("Keycloak version not detected")
	}
	b.WriteString(": ")
	b.WriteString(conclusion)
	if len(probe.idpAliases) > 0 {
		b.WriteString(" (identity-provider login link(s): " + strings.Join(probe.idpAliases, ", ") +
			"; reset-credentials HTTP " + itoa(probe.resetStatus) + ")")
	} else {
		b.WriteString(" (no identity-provider login link; reset-credentials HTTP " + itoa(probe.resetStatus) + ")")
	}
	return b.String()
}

// infoForUnconfirmed downgrades the finding name/severity for the
// reset-only case: without a confirmed broker the takeover path is not
// demonstrated, so this becomes high/tentative instead of critical.
func infoForUnconfirmed(base module.Info) module.Info {
	out := base
	out.Name = "CVE-2026-127227: affected version, brokering unconfirmed"
	out.Severity = model.High
	return out
}

func itoa(v int) string { return fmt.Sprintf("%d", v) }
