package checks

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// userAuthorizationAudit checks whether a supplied low-privilege user token can
// read administrative REST resources. It is a read-only authorization
// differential: GET only, no writes, no token storage and no data extraction.
type userAuthorizationAudit struct{ module.Base }

func (m *userAuthorizationAudit) Info() module.Info {
	return module.Info{
		ID:          "core-user-authorization-audit",
		Name:        "Low-privilege user token can read admin resources",
		Description: "With a supplied user token, issues read-only GET requests to admin REST endpoints and reports when the token can list realms, read realm configuration or list users. This is an authorization differential, not an exploit.",
		Severity:    model.High,
		Category:    "auth",
		Tags:        []string{"keycloak", "authorization", "user", "authenticated", "admin-api"},
		Remediation: "Ensure ordinary users do not hold realm-management/admin roles. Review role mappings, group role mappings, default roles and fine-grained admin permissions; remove unnecessary admin permissions from user-facing clients.",
		Source:      "native",
	}
}

func (m *userAuthorizationAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	token := strings.TrimSpace(tc.UserToken())
	if token == "" {
		return nil, nil
	}
	realm := tc.Realm()
	adminBase := strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms"
	checks := []struct {
		name     string
		endpoint string
	}{
		{"list-realms", adminBase},
		{"read-realm", adminBase + "/" + url.PathEscape(realm)},
		{"list-users", adminBase + "/" + url.PathEscape(realm) + "/users?max=2"},
	}
	var findings []*model.Finding
	for _, item := range checks {
		resp, err := tc.HTTP.Get(ctx, item.endpoint,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Authorization", "Bearer "+token))
		if err != nil || resp == nil || resp.Status != 200 {
			continue
		}
		f := tc.NewFinding(m.Info())
		f.ID = "core-user-admin-access-" + item.name
		f.Realm = realm
		f.Endpoint = item.endpoint
		f.Confidence = model.Firm
		f.Evidence = fmt.Sprintf("user token GET %s returned HTTP 200; response body length=%d", item.name, len(resp.Body))
		f.Extracted = map[string]string{"actor": "user", "endpoint": item.name, "http_status": "200"}
		findings = append(findings, f)
	}
	return findings, nil
}
