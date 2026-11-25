package brute

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// runEnum probes each username once with a bogus password and compares the
// token endpoint error responses. A finding is only reported when responses are
// distinguishable across usernames; uniform responses are explicitly treated
// as inconclusive (a server that says "invalid user credentials" for both
// existing and unknown users leaks nothing).
func (p *prober) runEnum(users, clients []string) error {
	var best *model.Finding
	probed := 0

	for _, client := range clients {
		if p.stop || !p.hasBudget() {
			break
		}
		sigs := make(map[string]string, len(users))
		outs := make(map[string]*probeOutcome, len(users))
		skipClient := false

		for _, user := range users {
			if p.stop || !p.hasBudget() || skipClient {
				break
			}
			out, err := p.probe(client, user, enumCanaryPassword)
			if err != nil {
				return err
			}
			if out == nil {
				p.stop = true
				break
			}
			if out.RateLimited {
				p.res.RateLimited = true
				p.note("target is persistently rate limiting the token endpoint (HTTP 429); stopping user enumeration")
				p.stop = true
				break
			}
			if out.TransportErr != nil {
				continue
			}
			if msg := lockoutMessage(out.Token, true); msg != "" {
				p.res.Locked = true
				p.note("account lockout/brute-force protection signal during user enumeration: " + msg)
				if p.opts.StopOnLockout {
					p.note("stop_on_lockout is enabled; stopping user enumeration")
					p.stop = true
					break
				}
			}

			code := strings.ToLower(strings.TrimSpace(out.Token.Error))
			switch {
			case code == "invalid_client":
				p.invalidClients++
				p.note(fmt.Sprintf("client %q was rejected by the token endpoint (invalid_client); skipping client", client))
				skipClient = true
				continue
			case code == "unsupported_grant_type" || (code == "unauthorized_client" && directGrantDisabledDescription(out.Token.ErrorDescription)):
				p.directGrantDisabled = true
				p.note(fmt.Sprintf("client %q does not allow the direct grant (%s); skipping client", client, code))
				skipClient = true
				continue
			case out.Status == http.StatusNotFound:
				return fmt.Errorf("brute: token endpoint %s returned HTTP 404 (not found)", p.tokenURL)
			case out.Status == http.StatusMethodNotAllowed:
				return fmt.Errorf("brute: token endpoint %s rejected POST with HTTP 405", p.tokenURL)
			case out.Status >= http.StatusInternalServerError:
				p.note(fmt.Sprintf("token endpoint returned HTTP %d during user enumeration; skipping probe", out.Status))
				continue
			case out.Status == http.StatusOK && out.Token.AccessToken != "":
				p.note(fmt.Sprintf("unexpected token success for enumeration probe of username %q; not treated as a credential finding", user))
				continue
			}

			probed++
			sigs[user] = enumSignature(out, user)
			outs[user] = out
		}

		if p.stop || len(sigs) < 2 {
			continue
		}
		f, candidates := p.buildEnumFinding(client, users, sigs, outs)
		if f == nil {
			continue
		}
		if best == nil || f.Severity > best.Severity {
			best = f
		}
		if f.Severity >= model.Low {
			// A clear (majority-based) distinction was found; no need to keep
			// hammering other clients.
			p.note(fmt.Sprintf("username enumeration signal on client %q; candidate usernames: %s",
				client, strings.Join(candidates, ", ")))
			p.stop = true
			break
		}
	}

	if best != nil {
		p.res.Finding = best
	}
	return nil
}

// enumSignature reduces one probe response to a comparable signature. The
// probed username is masked out so a server echoing it is not misread as a
// distinguishing signal.
func enumSignature(out *probeOutcome, username string) string {
	if out == nil {
		return ""
	}
	desc := strings.ToLower(strings.TrimSpace(out.Token.ErrorDescription))
	if username != "" {
		desc = strings.ReplaceAll(desc, strings.ToLower(username), "{user}")
	}
	desc = strings.Join(strings.Fields(desc), " ")
	return fmt.Sprintf("status=%d error=%s description=%s",
		out.Status, strings.ToLower(strings.TrimSpace(out.Token.Error)), desc)
}

// buildEnumFinding groups the probes by signature and reports usernames whose
// response differs from the majority. It returns nil when all responses are
// identical.
func (p *prober) buildEnumFinding(client string, users []string, sigs map[string]string, outs map[string]*probeOutcome) (*model.Finding, []string) {
	counts := make(map[string]int, len(sigs))
	for _, sig := range sigs {
		counts[sig]++
	}
	if len(counts) < 2 {
		return nil, nil
	}

	// Pick the majority signature (deterministic: lexicographically smallest on
	// ties) as the baseline.
	modal := ""
	modalCount := -1
	for sig, count := range counts {
		if count > modalCount || (count == modalCount && sig < modal) {
			modal, modalCount = sig, count
		}
	}

	var candidates []string
	var candidateOut *probeOutcome
	var distinguishing string
	for _, user := range users {
		sig, ok := sigs[user]
		if !ok || sig == modal {
			continue
		}
		candidates = append(candidates, user)
		if candidateOut == nil {
			candidateOut = outs[user]
			distinguishing = sig
		}
	}
	if len(candidates) == 0 || candidateOut == nil {
		return nil, nil
	}

	severity := model.Low
	if 2*len(candidates) > len(sigs) {
		// Too many outliers to be a reliable majority-based signal; report it
		// as informational rather than claiming which usernames are valid.
		severity = model.Info
	}
	return newEnumFinding(p.realm, client, p.tokenURL, severity, candidates, len(sigs), distinguishing, candidateOut.Response), candidates
}
