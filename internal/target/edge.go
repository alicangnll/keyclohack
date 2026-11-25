package target

import (
	"context"
	"net/url"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

// EdgeInfo describes the edge/reverse-proxy in front of Keycloak.
type EdgeInfo struct {
	Server string `json:"server,omitempty"`
	WAF    bool   `json:"waf"`
	Detail string `json:"detail,omitempty"`
}

var wafMarkers = []string{
	"application-gateway", "web application firewall", "cloudflare", "akamai",
	"imperva", "incapsula", "sucuri", "aws waf", "azure application gateway",
}

// DetectEdgeWAF sends one exploit-like probe and reports whether an edge WAF
// blocks it. The probe is non-destructive; it is the same payload the XSS
// checks use and is rejected before reaching application logic.
func (t *Target) DetectEdgeWAF(ctx context.Context) (EdgeInfo, error) {
	info := EdgeInfo{}
	authEP := t.Endpoint(t.Realm, "authorization")
	if authEP == "" {
		return info, nil
	}
	q := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {"javascript:alert(1)"},
		"response_mode": {"form_post"},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {"keyclohack-waf-probe"},
	}
	resp, err := t.HTTP.Get(ctx, authEP+"?"+q.Encode(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false))
	if err != nil || resp == nil {
		return info, err
	}
	info.Server = resp.Header.Get("Server")
	if resp.Status != 403 {
		return info, nil
	}
	body := strings.ToLower(resp.Text())
	server := strings.ToLower(info.Server)
	for _, marker := range wafMarkers {
		if strings.Contains(server, marker) || strings.Contains(body, marker) {
			info.WAF = true
			break
		}
	}
	if info.WAF {
		info.Detail = "exploit-like probe blocked with HTTP 403 by " + info.Server
	}
	return info, nil
}
