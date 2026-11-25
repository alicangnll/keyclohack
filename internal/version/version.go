// Package version parses Keycloak version strings and version constraints.
package version

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var versionRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?([-._a-zA-Z0-9+]*)$`)

// Version is a loosely semver-compatible parsed version.
type Version struct {
	Major  int
	Minor  int
	Patch  int
	Build  int
	Suffix string
	Raw    string
}

// Parse parses a Keycloak style version. Common inputs: "26.0.7",
// "19.0.3.redhat-00001", "24.0.3", "999.0.0-SNAPSHOT".
func Parse(s string) (*Version, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return nil, fmt.Errorf("empty version")
	}
	m := versionRe.FindStringSubmatch(raw)
	if m == nil {
		return nil, fmt.Errorf("invalid version %q", s)
	}
	v := &Version{Raw: raw, Suffix: m[5]}
	var err error
	for i, dst := range []*int{&v.Major, &v.Minor, &v.Patch, &v.Build} {
		idx := i + 1
		if m[idx] == "" {
			continue
		}
		*dst, err = strconv.Atoi(m[idx])
		if err != nil {
			return nil, fmt.Errorf("invalid version %q: %w", s, err)
		}
	}
	return v, nil
}

// MustParse is Parse but panics on failure; intended for tests and constants.
func MustParse(s string) *Version {
	v, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return v
}

func (v *Version) String() string {
	if v == nil {
		return ""
	}
	if v.Raw != "" {
		return v.Raw
	}
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Suffix != "" {
		base += v.Suffix
	}
	return base
}

// Compare returns -1, 0 or 1 comparing v to o.
func (v *Version) Compare(o *Version) int {
	if v == nil && o == nil {
		return 0
	}
	if v == nil {
		return -1
	}
	if o == nil {
		return 1
	}
	for _, pair := range [][2]int{
		{v.Major, o.Major},
		{v.Minor, o.Minor},
		{v.Patch, o.Patch},
		{v.Build, o.Build},
	} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	// A release is newer than a pre-release of the same numbers.
	vs, os := strings.ToLower(v.Suffix), strings.ToLower(o.Suffix)
	vPre := strings.Contains(vs, "snapshot") || strings.Contains(vs, "alpha") || strings.Contains(vs, "beta") || strings.Contains(vs, "cr")
	oPre := strings.Contains(os, "snapshot") || strings.Contains(os, "alpha") || strings.Contains(os, "beta") || strings.Contains(os, "cr")
	switch {
	case vPre && !oPre:
		return -1
	case !vPre && oPre:
		return 1
	}
	return 0
}

// Less reports whether v < o.
func (v *Version) Less(o *Version) bool { return v.Compare(o) < 0 }

// GreaterOrEqual reports whether v >= o.
func (v *Version) GreaterOrEqual(o *Version) bool { return v.Compare(o) >= 0 }

var constraintRe = regexp.MustCompile(`(>=|<=|==|=|>|<)?\s*(\d+(?:\.\d+){0,3}(?:[-._a-zA-Z0-9+*]+)?)`)

// Constraint is one comparison inside a range expression.
type Constraint struct {
	Op  string
	Ver *Version
}

// Range is a parsed version range such as ">=26.0.0 <26.4.15".
type Range struct {
	Expr        string
	Constraints []Constraint
}

// ParseRange parses a version constraint expression. It accepts the formats
// commonly used in advisories: ">=26.0.0 <26.4.15", "< 18.0.0",
// "26.0.0 <= x < 26.4.15" and comma separated lists.
func ParseRange(expr string) (*Range, error) {
	norm := normalizeConstraints(expr)
	if norm == "" {
		return nil, fmt.Errorf("empty version range")
	}
	matches := constraintRe.FindAllStringSubmatch(norm, -1)
	if len(matches) == 0 {
		return nil, fmt.Errorf("no version constraint found in %q", expr)
	}
	r := &Range{Expr: strings.TrimSpace(expr)}
	for _, m := range matches {
		op := m[1]
		if op == "" {
			op = "="
		}
		if op == "==" {
			op = "="
		}
		ver, err := Parse(strings.TrimRight(m[2], "*"))
		if err != nil {
			return nil, fmt.Errorf("invalid version %q in range %q: %w", m[2], expr, err)
		}
		r.Constraints = append(r.Constraints, Constraint{Op: op, Ver: ver})
	}
	if len(r.Constraints) == 0 {
		return nil, fmt.Errorf("no version constraint found in %q", expr)
	}
	return r, nil
}

func normalizeConstraints(expr string) string {
	s := strings.ToLower(strings.TrimSpace(expr))
	s = strings.ReplaceAll(s, ",", " ")
	s = strings.ReplaceAll(s, "\u2013", "-")
	// "26.0.0 <= x < 26.4.15" -> ">= 26.0.0 < 26.4.15"
	leX := regexp.MustCompile(`(\d+(?:\.\d+){1,3})\s*<=\s*x\b`)
	s = leX.ReplaceAllString(s, ">= $1")
	// Drop any leftover standalone x placeholder.
	s = regexp.MustCompile(`\bx\b`).ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	return s
}

// Contains reports whether v satisfies every constraint.
func (r *Range) Contains(v *Version) bool {
	if r == nil || v == nil || len(r.Constraints) == 0 {
		return false
	}
	for _, c := range r.Constraints {
		cmp := v.Compare(c.Ver)
		switch c.Op {
		case ">=":
			if cmp < 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case "=":
			if cmp != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// CheckAny reports whether v is inside any of the given range expressions.
// It returns known=false when v is nil (version unknown).
func CheckAny(exprs []string, v *Version) (affected bool, known bool, err error) {
	if v == nil {
		return false, false, nil
	}
	for _, expr := range exprs {
		if strings.TrimSpace(expr) == "" {
			continue
		}
		r, perr := ParseRange(expr)
		if perr != nil {
			return false, true, perr
		}
		if r.Contains(v) {
			return true, true, nil
		}
	}
	return false, true, nil
}
