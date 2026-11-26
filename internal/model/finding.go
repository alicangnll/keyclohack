package model

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Confidence describes how certain a finding is.
type Confidence string

const (
	Certain   Confidence = "certain"
	Firm      Confidence = "firm"
	Tentative Confidence = "tentative"
)

// HTTPEvidence is a captured HTTP request or response shown in reports.
type HTTPEvidence struct {
	Method  string            `json:"method,omitempty" yaml:"method,omitempty"`
	URL     string            `json:"url,omitempty" yaml:"url,omitempty"`
	Status  int               `json:"status,omitempty" yaml:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	Body    string            `json:"body,omitempty" yaml:"body,omitempty"`
}

// Finding is a single security issue (or informational observation).
type Finding struct {
	ID          string            `json:"id" yaml:"id"`
	Fingerprint string            `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
	Name        string            `json:"name" yaml:"name"`
	Severity    Severity          `json:"severity" yaml:"severity"`
	Module      string            `json:"module" yaml:"module"`
	Category    string            `json:"category" yaml:"category"`
	CVEs        []string          `json:"cves,omitempty" yaml:"cves,omitempty"`
	CVSS        float64           `json:"cvss,omitempty" yaml:"cvss,omitempty"`
	Confidence  Confidence        `json:"confidence" yaml:"confidence"`
	Description string            `json:"description,omitempty" yaml:"description,omitempty"`
	Impact      string            `json:"impact,omitempty" yaml:"impact,omitempty"`
	Remediation string            `json:"remediation,omitempty" yaml:"remediation,omitempty"`
	References  []string          `json:"references,omitempty" yaml:"references,omitempty"`
	Tags        []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
	Realm       string            `json:"realm,omitempty" yaml:"realm,omitempty"`
	Endpoint    string            `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Request     *HTTPEvidence     `json:"request,omitempty" yaml:"request,omitempty"`
	Response    *HTTPEvidence     `json:"response,omitempty" yaml:"response,omitempty"`
	Evidence    string            `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	Extracted   map[string]string `json:"extracted,omitempty" yaml:"extracted,omitempty"`
	Timestamp   time.Time         `json:"timestamp" yaml:"timestamp"`
}

// Validate ensures the finding carries the minimum required data.
func (f *Finding) Validate() error {
	if f.ID == "" {
		return fmt.Errorf("finding has no id")
	}
	if f.Name == "" {
		return fmt.Errorf("finding %s has no name", f.ID)
	}
	if f.Module == "" {
		return fmt.Errorf("finding %s has no module", f.ID)
	}
	if strings.TrimSpace(f.Impact) == "" {
		return fmt.Errorf("finding %s has no impact", f.ID)
	}
	if f.Category == "cve" && len(f.CVEs) == 0 {
		return fmt.Errorf("finding %s is CVE-scoped but has no CVE identifier", f.ID)
	}
	return nil
}

// Key returns a stable deduplication key.
func (f *Finding) Key() string {
	h := sha1.Sum([]byte(strings.Join([]string{
		f.Module, f.ID, f.Realm, f.Endpoint, strings.Join(f.CVEs, ","),
	}, "|")))
	return hex.EncodeToString(h[:])
}

// HasCVE reports whether the finding maps to the given CVE (case-insensitive).
func (f *Finding) HasCVE(cve string) bool {
	for _, c := range f.CVEs {
		if strings.EqualFold(c, cve) {
			return true
		}
	}
	return false
}

// Truncate shortens s to at most max bytes, appending an ellipsis marker.
func Truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "... [truncated]"
}

// HeadersToMap flattens http.Header-like data into a plain map.
func HeadersToMap(h map[string][]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = strings.Join(v, ", ")
	}
	return out
}
