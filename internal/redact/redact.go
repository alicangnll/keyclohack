// Package redact removes credentials and tokens from reports before rendering.
package redact

import (
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

var (
	authHeaderRE = regexp.MustCompile("(?i)(authorization|proxy-authorization)(\\s*[:=]\\s*)([^\\r\\n]+)")
	bearerRE     = regexp.MustCompile("(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{8,}")
	secretRE     = regexp.MustCompile("(?i)(password|client_secret|secret|access_token|refresh_token|id_token|code_verifier|totp|otp)([\"']?\\s*[:=]\\s*[\"']?)([^&\"',;\\s}]+)")
	cookieRE     = regexp.MustCompile("(?i)((?:set-)?cookie\\s*[:=]\\s*)([^\\r\\n]+)")
)

// String redacts common credential shapes from free text and headers.
func String(value string) string {
	if value == "" {
		return value
	}
	out := authHeaderRE.ReplaceAllString(value, "${1}${2}<redacted>")
	out = bearerRE.ReplaceAllString(out, "${1} <redacted>")
	out = secretRE.ReplaceAllString(out, "${1}${2}<redacted>")
	out = cookieRE.ReplaceAllString(out, "${1}<redacted>")
	return out
}

// Report returns a shallow report copy whose findings have redacted credentials.
func Report(rep *model.Report) *model.Report {
	if rep == nil {
		return nil
	}
	copyReport := *rep
	copyReport.Findings = make([]*model.Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		copyReport.Findings = append(copyReport.Findings, Finding(f))
	}
	return &copyReport
}

// Finding returns a copy of f with credential-bearing strings redacted.
func Finding(f *model.Finding) *model.Finding {
	if f == nil {
		return nil
	}
	out := *f
	out.Evidence = String(out.Evidence)
	out.Description = String(out.Description)
	out.Impact = String(out.Impact)
	out.Remediation = String(out.Remediation)
	out.Name = String(out.Name)
	if out.Request != nil {
		req := *out.Request
		req.Body = String(req.Body)
		req.URL = String(req.URL)
		req.Headers = redactHeaders(req.Headers)
		out.Request = &req
	}
	if out.Response != nil {
		resp := *out.Response
		resp.Body = String(resp.Body)
		resp.URL = String(resp.URL)
		resp.Headers = redactHeaders(resp.Headers)
		out.Response = &resp
	}
	if out.Extracted != nil {
		extracted := make(map[string]string, len(out.Extracted))
		for k, v := range out.Extracted {
			lower := strings.ToLower(k)
			if strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "cookie") {
				extracted[k] = "<redacted>"
				continue
			}
			extracted[k] = String(v)
		}
		out.Extracted = extracted
	}
	return &out
}

func redactHeaders(headers map[string]string) map[string]string {
	if headers == nil {
		return nil
	}
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		lower := strings.ToLower(strings.TrimSpace(key))
		switch lower {
		case "authorization", "proxy-authorization", "cookie", "set-cookie":
			out[key] = "<redacted>"
		default:
			out[key] = String(value)
		}
	}
	return out
}
