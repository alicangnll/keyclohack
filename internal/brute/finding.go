package brute

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// moduleID is the stable id of the built-in brute force module. The engine
// enables it with --brute and reads Result.AccessToken for authenticated
// checks.
const moduleID = "core-brute"

// tokenValueRe matches JSON token values so they can be removed from report
// evidence. Tokens are returned to the engine for authenticated checks, never
// persisted in findings.
var tokenValueRe = regexp.MustCompile(`(?i)("(?:access|refresh|id)_token"\s*:\s*")[^"]+(")`)

func redactTokenEvidence(ev *model.HTTPEvidence) *model.HTTPEvidence {
	if ev == nil {
		return nil
	}
	ev.Body = tokenValueRe.ReplaceAllString(ev.Body, "${1}[redacted]${2}")
	return ev
}

// newCredentialFinding builds the critical finding for a confirmed valid
// credential pair. The password is included deliberately: it is the evidence.
func newCredentialFinding(realm, client, username, password, tokenURL string, resp *httpclient.Response) *model.Finding {
	info := module.Info{
		ID:       moduleID,
		Name:     "Valid credentials found",
		Severity: model.Critical,
		Category: "auth",
		Tags:     []string{"auth", "brute-force", "credentials"},
		Description: fmt.Sprintf("The Keycloak token endpoint accepted a direct grant (resource owner password) "+
			"for realm %q and client %q: username %q with password %q. The returned access token was not used by "+
			"the brute force module, but it can be used to authenticate further checks.", realm, client, username, password),
		Impact: "An attacker holding these credentials can obtain access tokens for the realm and may be able to " +
			"access the account console or admin API depending on the account's roles.",
		Remediation: "Remove or rotate the guessed password immediately, enforce a strong password policy, " +
			"enable and tune Keycloak brute-force detection, and avoid exposing the direct grant flow for " +
			"administrative clients. Prefer disabling the resource owner password credentials grant for public clients.",
		References: []string{
			"https://www.keycloak.org/docs/latest/server_admin/#brute-force-protection",
			"https://owasp.org/www-community/attacks/Password_Spraying_Attack",
			"https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
		},
	}
	f := module.NewFinding(info)
	f.Confidence = model.Certain
	f.Realm = realm
	f.Endpoint = tokenURL
	if resp != nil {
		f.Request, f.Response = resp.Evidence()
		f.Response = redactTokenEvidence(f.Response)
	}
	f.Evidence = fmt.Sprintf("realm=%q client_id=%q username=%q password=%q", realm, client, username, password)
	f.Extracted = map[string]string{
		"realm":     realm,
		"client_id": client,
		"username":  username,
		"password":  password,
	}
	return f
}

// newPendingActionFinding reports credentials that Keycloak verified but did
// not exchange for tokens because a required action (for example
// UPDATE_PASSWORD or CONFIGURE_TOTP) is pending.
func newPendingActionFinding(realm, client, username, password, tokenURL, action string, resp *httpclient.Response) *model.Finding {
	info := module.Info{
		ID:          moduleID + "-pending-action",
		Name:        "Valid credentials found (pending required action)",
		Severity:    model.Critical,
		Category:    "auth",
		Tags:        []string{"auth", "brute-force", "credentials"},
		Description: fmt.Sprintf("The Keycloak token endpoint for realm %q and client %q verified username %q and password %q, but refused token issuance because a required action is pending (%q). The password is valid.", realm, client, username, password, action),
		Impact:      "An attacker who knows a valid password can often complete or bypass the pending required action (for example by configuring MFA) and take over the account, or reuse the credential against other services.",
		Remediation: "Rotate the guessed password, enforce strong password and MFA policies, enable brute-force detection, and review why the account still has pending required actions.",
		References: []string{
			"https://www.keycloak.org/docs/latest/server_admin/#requiring-user-actions",
			"https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
		},
	}
	f := module.NewFinding(info)
	f.Confidence = model.Certain
	f.Realm = realm
	f.Endpoint = tokenURL
	if resp != nil {
		f.Request, f.Response = resp.Evidence()
		f.Response = redactTokenEvidence(f.Response)
	}
	f.Evidence = fmt.Sprintf("realm=%q client_id=%q username=%q password=%q required_action=%q", realm, client, username, password, action)
	f.Extracted = map[string]string{
		"realm":           realm,
		"client_id":       client,
		"username":        username,
		"password":        password,
		"required_action": action,
	}
	return f
}

// newEnumFinding builds the low/info finding for a username enumeration signal.
// It reports only distinguishable responses; callers must not use it when the
// token endpoint responds uniformly.
func newEnumFinding(realm, client, tokenURL string, severity model.Severity, candidates []string, probed int, distinguishing string, resp *httpclient.Response) *model.Finding {
	name := "Username enumeration possible"
	if severity == model.Info {
		name = "Inconsistent token endpoint error responses (possible username enumeration)"
	}
	info := module.Info{
		ID:       moduleID,
		Name:     name,
		Severity: severity,
		Category: "auth",
		Tags:     []string{"auth", "user-enumeration", "recon"},
		Description: fmt.Sprintf("The token endpoint for realm %q (client %q) returned differing error responses for different usernames. "+
			"%d of %d probed usernames produced a response that differed from the majority: %s. "+
			"These are candidate usernames only; differing responses can also be caused by disabled or locked accounts, "+
			"external identity providers, or custom error handling.",
			realm, client, len(candidates), probed, strings.Join(candidates, ", ")),
		Impact: "Distinguishable authentication errors let an attacker build a list of valid usernames for " +
			"targeted password guessing and phishing.",
		Remediation: "Return a single generic error (for example \"Invalid user credentials\") for every failed " +
			"login, independent of whether the user exists or is disabled, and enable Keycloak brute-force detection.",
		References: []string{
			"https://owasp.org/www-community/attacks/Username_enumeration",
			"https://www.keycloak.org/docs/latest/server_admin/#brute-force-protection",
		},
	}
	f := module.NewFinding(info)
	f.ID = "brute-user-enumeration"
	f.Confidence = model.Tentative
	f.Realm = realm
	f.Endpoint = tokenURL
	if resp != nil {
		f.Request, f.Response = resp.Evidence()
		f.Response = redactTokenEvidence(f.Response)
	}
	f.Evidence = fmt.Sprintf("realm=%q client_id=%q candidate_usernames=%q distinguishing_response=%q",
		realm, client, strings.Join(candidates, ", "), distinguishing)
	f.Extracted = map[string]string{
		"realm":                 realm,
		"client_id":             client,
		"candidate_usernames":   strings.Join(candidates, ", "),
		"distinguishing_signal": distinguishing,
	}
	return f
}
