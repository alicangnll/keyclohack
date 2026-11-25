package checks

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

//go:embed wordlists/keycloak-seclists.txt
var seclistsKeycloakPaths string

// seclistsPaths probes the SecLists Keycloak identity/access-management path
// list. The list is read-only surface discovery: it does not send credentials,
// mutate state or exploit any endpoint.
type seclistsPaths struct{ module.Base }

func (m *seclistsPaths) Info() module.Info {
	return module.Info{
		ID:          "core-seclists-keycloak-paths",
		Name:        "SecLists Keycloak endpoint surface",
		Description: "Probes the SecLists Keycloak Identity and Access Management wordlist (25 admin/OIDC/SAML paths) with realm-aware placeholders and reports reachable administrative/API endpoints. Unauthenticated JSON admin responses are raised separately; 401/403 responses are useful surface information, not proof of a vulnerability.",
		Severity:    model.Info,
		Category:    "recon",
		Tags:        []string{"keycloak", "seclists", "paths", "recon", "surface"},
		References: []string{
			"https://github.com/danielmiessler/SecLists/blob/db925350dc6512707b51427caf1822aa31f73c0e/Discovery/Web-Content/Service-Specific/Keycloak-Identity-Access-Management.txt",
			"https://github.com/danielmiessler/SecLists/pull/960",
		},
		Remediation: "Restrict the admin REST API and management paths at the reverse proxy, keep the admin console off untrusted networks, and review any unauthenticated 2xx JSON responses as an authorization defect.",
		Source:      "native",
	}
}

func (m *seclistsPaths) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	paths := seclistsPathList()
	if len(paths) == 0 {
		return nil, nil
	}
	var findings []*model.Finding
	for _, realm := range realms {
		type pathState struct {
			path   string
			status int
			ctype  string
			admin  bool
		}
		var states []pathState
		var firstAdmin *httpclient.Response
		for _, rawPath := range paths {
			if ctx.Err() != nil {
				break
			}
			probePath := seclistsExpand(rawPath, realm)
			endpoint := tc.Target.URL(probePath)
			resp, err := tc.HTTP.Get(ctx, endpoint,
				httpclient.WithNoCache(),
				httpclient.WithFollowRedirects(false),
				httpclient.WithHeader("Accept", "application/json,text/html,application/xml"))
			if err != nil || resp == nil {
				continue
			}
			ctype := resp.Header.Get("Content-Type")
			admin := strings.HasPrefix(probePath, "/admin/")
			states = append(states, pathState{path: probePath, status: resp.Status, ctype: ctype, admin: admin})
			if admin && firstAdmin == nil {
				firstAdmin = resp
			}
		}
		if len(states) == 0 {
			continue
		}
		var reachable, adminReach, unauthJSON []string
		for _, state := range states {
			if state.status >= 200 && state.status < 400 {
				reachable = append(reachable, fmt.Sprintf("%s (%d)", state.path, state.status))
			}
			if state.admin && state.status != http.StatusNotFound {
				adminReach = append(adminReach, fmt.Sprintf("%s (%d)", state.path, state.status))
			}
			if state.admin && state.status >= 200 && state.status < 300 && strings.Contains(strings.ToLower(state.ctype), "json") {
				unauthJSON = append(unauthJSON, fmt.Sprintf("%s (%d, %s)", state.path, state.status, state.ctype))
			}
		}
		if len(reachable) == 0 && len(adminReach) == 0 {
			continue
		}
		evidence := fmt.Sprintf("realm=%s paths probed=%d; reachable(2xx/3xx)=%s; admin-surface=%s",
			realm, len(states), strings.Join(reachable, ", "), strings.Join(adminReach, ", "))
		f := tc.NewFinding(m.Info())
		f.ID = m.Info().ID + "-" + realm
		f.Realm = realm
		f.Endpoint = tc.Target.URL("/admin/realms/" + url.PathEscape(realm) + "/")
		f.Confidence = model.Firm
		f.Evidence = truncateEvidence(evidence, 900)
		if firstAdmin != nil {
			f.Request, f.Response = firstAdmin.Evidence()
		}
		f.Extracted = map[string]string{
			"reachable":     strings.Join(reachable, "\n"),
			"admin_surface": strings.Join(adminReach, "\n"),
			"wordlist":      "SecLists Keycloak-Identity-Access-Management.txt",
		}
		findings = append(findings, f)

		if len(unauthJSON) > 0 {
			h := tc.NewFinding(m.Info())
			h.ID = m.Info().ID + "-unauth-admin-" + realm
			h.Name = "Unauthenticated admin API JSON response"
			h.Severity = model.High
			h.Realm = realm
			h.Endpoint = tc.Target.URL("/admin/realms/" + url.PathEscape(realm) + "/")
			h.Confidence = model.Certain
			h.Evidence = truncateEvidence("unauthenticated admin-path JSON response(s): "+strings.Join(unauthJSON, ", "), 700)
			if firstAdmin != nil {
				h.Request, h.Response = firstAdmin.Evidence()
			}
			findings = append(findings, h)
		}
	}
	return findings, nil
}

func seclistsPathList() []string {
	var out []string
	for _, line := range strings.Split(seclistsKeycloakPaths, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func seclistsExpand(rawPath, realm string) string {
	const probeUser = "00000000-0000-0000-0000-000000000000"
	const probeClient = "account"
	const probeRole = "offline_access"
	path := strings.ReplaceAll(rawPath, "{realm-name}", url.PathEscape(realm))
	path = strings.ReplaceAll(path, "{user-id}", probeUser)
	path = strings.ReplaceAll(path, "{client-id}", probeClient)
	path = strings.ReplaceAll(path, "{role-name}", probeRole)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

func truncateEvidence(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "..."
}
