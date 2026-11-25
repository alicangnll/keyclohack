package model

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Severity is the ordered severity of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// AllSeverities returns every severity from highest to lowest.
func AllSeverities() []Severity {
	return []Severity{Critical, High, Medium, Low, Info}
}

// ParseSeverity parses a severity name.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "informational", "none", "informative":
		return Info, nil
	case "low":
		return Low, nil
	case "medium", "moderate":
		return Medium, nil
	case "high":
		return High, nil
	case "critical":
		return Critical, nil
	}
	return Info, fmt.Errorf("unknown severity %q", s)
}

// ParseSeverities parses a list of severity names.
func ParseSeverities(list []string) ([]Severity, error) {
	var out []Severity
	for _, s := range list {
		sev, err := ParseSeverity(s)
		if err != nil {
			return nil, err
		}
		out = append(out, sev)
	}
	return out, nil
}

func (s Severity) String() string {
	if int(s) < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// Label returns the uppercase label used in reports.
func (s Severity) Label() string { return strings.ToUpper(s.String()) }

// Rank returns a sortable rank (critical = 4).
func (s Severity) Rank() int { return int(s) }

// AtLeast reports whether s is at least as severe as other.
func (s Severity) AtLeast(other Severity) bool { return s >= other }

// MarshalJSON encodes the severity as its lowercase name.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON decodes a severity from a name or number.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err == nil {
		sev, err := ParseSeverity(name)
		if err != nil {
			return err
		}
		*s = sev
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("invalid severity: %s", string(b))
	}
	if n < 0 || n > int(Critical) {
		return fmt.Errorf("invalid severity number: %d", n)
	}
	*s = Severity(n)
	return nil
}

// SeverityFromCVSS maps a CVSS v3 base score to a severity.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return Critical
	case score >= 7.0:
		return High
	case score >= 4.0:
		return Medium
	case score > 0:
		return Low
	default:
		return Info
	}
}
