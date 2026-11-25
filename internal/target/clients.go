package target

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

// ClientInfo describes an OIDC client discovered during enumeration.
type ClientInfo struct {
	ID           string `json:"id"`
	Realm        string `json:"realm"`
	Exists       bool   `json:"exists"`
	Public       bool   `json:"public"`
	Type         string `json:"type,omitempty"` // public | confidential | restricted
	DirectGrant  bool   `json:"direct_grant"`
	StandardFlow bool   `json:"standard_flow"`
	Evidence     string `json:"evidence,omitempty"`
}

// ClientCandidates returns candidate client ids for a realm: built-in Keycloak
// clients, a custom wordlist and client ids harvested from the application's
// login redirect / HTML. OIDC scopes are deliberately not used as candidates
// (they are not clients and would create false positives).
func (t *Target) ClientCandidates(opts *config.Options, realm string) []string {
	var candidates []string
	if opts != nil {
		candidates = append(candidates, opts.ClientIDs...)
	}
	candidates = append(candidates, builtinClients...)
	if opts != nil {
		candidates = append(candidates, readLines(opts.ClientWordlist)...)
	}
	if suggested := t.Metadata("suggested_clients"); suggested != "" {
		candidates = append(candidates, strings.Split(suggested, ",")...)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(candidates))
	for _, id := range candidates {
		id = strings.TrimSpace(id)
		if id == "" || seen[strings.ToLower(id)] {
			continue
		}
		seen[strings.ToLower(id)] = true
		out = append(out, id)
		if len(out) >= 40 {
			break
		}
	}
	return out
}

// EnumerateClients discovers the clients of one realm. The token endpoint's
// authorization-code grant is used as the existence oracle: existing public
// clients answer invalid_grant ("Code not valid"), confidential clients answer
// unauthorized_client ("Client secret not provided") and unknown clients answer
// invalid_client. Direct-grant capability is then probed with one bogus
// password grant for public clients.
func EnumerateClients(ctx context.Context, t *Target, realm string, opts *config.Options) []ClientInfo {
	authEP := t.Endpoint(realm, "authorization")
	tokenURL := t.Endpoint(realm, "token")
	issuer := issuerForRealm(t, realm)
	if tokenURL == "" && authEP == "" {
		return nil
	}
	candidates := t.ClientCandidates(opts, realm)
	tracker := t.Progress()
	if tracker != nil {
		tracker.StartPhase("Client enumeration ("+realm+")", len(candidates))
		tracker.SetDetail("probing %d candidate client ids", len(candidates))
	}
	var out []ClientInfo
	for index, id := range candidates {
		if tracker != nil {
			tracker.SetDetail("client=%s | found=%d | %d/%d", id, len(out), index+1, len(candidates))
		}
		exists, public, evidence := clientExistence(ctx, t, tokenURL, authEP, issuer, id)
		// Secondary oracle: the token endpoint can return invalid_client for a
		// client that exists but has a disabled grant or a redirect-URI mismatch.
		// The authorization endpoint error differential (Client not found vs
		// Invalid parameter: redirect_uri) reveals those clients.
		if !exists && tokenURL != "" && authEP != "" {
			if authExists, known, authEvidence := clientExistsViaAuth(ctx, t, authEP, issuer, id); authExists && known {
				exists = true
				public = false
				evidence = "authorization-endpoint oracle: " + authEvidence
			}
		}
		if !exists {
			if tracker != nil {
				tracker.Advance(1)
			}
			continue
		}
		info := ClientInfo{ID: id, Realm: realm, Exists: true, Public: public, Evidence: evidence}
		switch {
		case public:
			info.Type = "public"
		case strings.Contains(strings.ToLower(evidence), "confidential"):
			info.Type = "confidential"
		default:
			info.Type = "restricted"
		}
		if public {
			info.StandardFlow = true
			if tokenURL != "" {
				if direct, err := directGrantEnabled(ctx, t, tokenURL, id); err == nil {
					info.DirectGrant = direct
					if direct {
						info.Evidence += "; direct access grant accepted (invalid_grant on bogus user)"
					} else {
						info.Evidence += "; direct access grant not available"
					}
				}
			}
		}
		out = append(out, info)
		if tracker != nil {
			tracker.Advance(1)
		}
	}
	if tracker != nil {
		ids := make([]string, 0, len(out))
		for _, info := range out {
			ids = append(ids, info.ID)
		}
		tracker.Logf("Clients in %s (%d): %v", realm, len(out), ids)
		tracker.EndPhase()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// clientExistence uses the token endpoint with an invalid authorization code to
// learn whether a client exists and whether it is public or confidential.
func clientExistence(ctx context.Context, t *Target, tokenURL, authEP, issuer, clientID string) (exists, public bool, evidence string) {
	if tokenURL != "" {
		form := url.Values{
			"grant_type":   {"authorization_code"},
			"code":         {"keyclohack-invalid-code"},
			"redirect_uri": {issuer + "/"},
			"client_id":    {clientID},
		}
		resp, err := t.HTTP.PostForm(ctx, tokenURL, form,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Accept", "application/json"))
		if err != nil || resp == nil {
			return false, false, ""
		}
		var tokenErr struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(resp.Body, &tokenErr)
		desc := strings.ToLower(tokenErr.ErrorDescription)
		switch {
		case strings.EqualFold(tokenErr.Error, "invalid_grant"):
			return true, true, "public client (authorization-code grant reached the client)"
		case strings.EqualFold(tokenErr.Error, "unauthorized_client") && strings.Contains(desc, "secret"):
			return true, false, "confidential client (client secret required)"
		case strings.EqualFold(tokenErr.Error, "unauthorized_client"):
			return true, false, "restricted client (exists, authorization-code grant denied)"
		case strings.EqualFold(tokenErr.Error, "invalid_client"):
			return false, false, "token endpoint reports an unknown client"
		}
		return false, false, ""
	}
	// Fallback for realms without a usable token endpoint.
	exists, known, evidence := clientExistsViaAuth(ctx, t, authEP, issuer, clientID)
	return exists && known, true, evidence
}

// clientExistsViaAuth is a weaker fallback oracle based on the authorization
// endpoint; it is only used when no token endpoint is available.
func clientExistsViaAuth(ctx context.Context, t *Target, authEP, issuer, clientID string) (exists, known bool, evidence string) {
	q := url.Values{
		"client_id":     {clientID},
		"redirect_uri":  {issuer + "/account/"},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {"keyclohack-enum"},
	}
	resp, err := t.HTTP.Get(ctx, authEP+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	if err != nil || resp == nil {
		return false, false, ""
	}
	body := strings.ToLower(resp.Text())
	switch {
	case strings.Contains(body, "client not found"),
		strings.Contains(body, "invalid_client"),
		strings.Contains(body, "invalid parameter: client_id"):
		return false, true, "authorization endpoint reports an unknown client"
	case resp.Status == 200 && (strings.Contains(body, "kc-form-login") || strings.Contains(body, "password")):
		return true, true, "login page served for the client"
	case resp.Status >= 300 && resp.Status < 400:
		return true, true, "authorization endpoint redirected"
	}
	return false, false, ""
}

// directGrantEnabled asks the token endpoint for the password grant with a
// non-existing test user. invalid_grant means the grant is enabled; other
// errors mean it is not (or the client needs a secret).
func directGrantEnabled(ctx context.Context, t *Target, tokenURL, clientID string) (bool, error) {
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {clientID},
		"username":   {"keyclohack-probe-user"},
		"password":   {"keyclohack-probe-pass"},
		"scope":      {"openid"},
	}
	resp, err := t.HTTP.PostForm(ctx, tokenURL, form,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil {
		return false, err
	}
	var tokenErr struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(resp.Body, &tokenErr); err != nil {
		return false, nil
	}
	return strings.EqualFold(tokenErr.Error, "invalid_grant"), nil
}

func issuerForRealm(t *Target, realm string) string {
	if d := t.Discovery(realm); d != nil && d.Issuer != "" {
		return strings.TrimRight(d.Issuer, "/")
	}
	return strings.TrimRight(t.URL("/realms/"+url.PathEscape(realm)), "/")
}
