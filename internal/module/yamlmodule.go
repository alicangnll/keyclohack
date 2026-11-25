package module

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// YAMLModule is a declarative module loaded from a YAML file.
type YAMLModule struct {
	info     Info
	requests []yamlRequest
	source   string
}

// Info implements Module.
func (m *YAMLModule) Info() Info { return m.info }

// Source returns the file the module was loaded from.
func (m *YAMLModule) Source() string { return m.source }

// Run implements Module.
func (m *YAMLModule) Run(ctx context.Context, tc *Context) ([]*model.Finding, error) {
	if tc == nil || tc.HTTP == nil || tc.Target == nil {
		return nil, fmt.Errorf("module %s: missing scan context", m.info.ID)
	}
	// Skip declarative checks that cannot apply to the detected version.
	if len(m.info.Affected) > 0 && tc.Version() != nil {
		affected, known, err := version.CheckAny(m.info.Affected, tc.Version())
		if err == nil && known && !affected {
			return nil, nil
		}
	}
	vars := baseVars(tc)
	var findings []*model.Finding
	for i := range m.requests {
		req := &m.requests[i]
		rawPath := substitute(req.Path, vars)
		rawURL := rawPath
		if !strings.HasPrefix(rawPath, "http://") && !strings.HasPrefix(rawPath, "https://") {
			rawURL = tc.Target.URL(rawPath)
		}
		opts := make([]httpclient.Option, 0, len(req.Headers)+2)
		for k, v := range req.Headers {
			opts = append(opts, httpclient.WithHeader(k, substitute(v, vars)))
		}
		if req.Body != "" {
			opts = append(opts, httpclient.WithBody([]byte(substitute(req.Body, vars))))
		}
		if req.FollowRedirects != nil {
			opts = append(opts, httpclient.WithFollowRedirects(*req.FollowRedirects))
		}
		resp, err := tc.HTTP.Do(ctx, req.Method, rawURL, opts...)
		if err != nil {
			return findings, fmt.Errorf("%s: request %d: %w", m.info.ID, i+1, err)
		}
		extracted := extractAll(req.Extractors, resp)
		for k, v := range extracted {
			vars[k] = v
		}
		matched, why := matchRequest(req, resp)
		if !matched {
			continue
		}
		f := tc.NewFinding(m.info)
		f.Realm = tc.Realm()
		f.Endpoint = resp.URL
		f.Request, f.Response = resp.Evidence()
		f.Evidence = why
		if len(extracted) > 0 {
			f.Extracted = extracted
		}
		findings = append(findings, f)
	}
	return findings, nil
}

// baseVars returns template values available to YAML modules.
func baseVars(tc *Context) map[string]string {
	vars := map[string]string{
		"realm":       tc.Realm(),
		"url":         tc.Target.BaseURL,
		"base_url":    tc.Target.BaseURL,
		"origin":      originOf(tc.Target.BaseURL),
		"auth_prefix": tc.Target.AuthPrefix,
		"client_id":   "account",
		"username":    "keyclohack-probe-user",
		"password":    "keyclohack-probe-pass",
	}
	if len(tc.Target.Clients) > 0 {
		vars["client_id"] = tc.Target.Clients[0]
	}
	return vars
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	return u.Scheme + "://" + u.Host
}

// substitute replaces {{key}} placeholders with values from vars.
func substitute(s string, vars map[string]string) string {
	if s == "" {
		return s
	}
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{{"+k+"}}", v)
	}
	return s
}
