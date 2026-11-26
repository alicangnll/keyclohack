// Package cvedb embeds a Keycloak CVE advisory database and correlates it with
// a detected server version.
package cvedb

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/hakanyavuz/keyclohack/internal/version"
)

//go:embed cves.json extras.json meta.json
var dataFS embed.FS

// Advisory is one Keycloak security advisory.
type Advisory struct {
	GHSA        string   `json:"ghsa,omitempty"`
	CVE         string   `json:"cve"`
	Severity    string   `json:"severity,omitempty"`
	Score       float64  `json:"score,omitempty"`
	Vector      string   `json:"vector,omitempty"`
	Published   string   `json:"published,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Description string   `json:"description,omitempty"`
	Components  []string `json:"components,omitempty"`
	Ranges      []string `json:"ranges,omitempty"`
	Patched     []string `json:"patched,omitempty"`
	CWEs        []string `json:"cwes,omitempty"`
	URL         string   `json:"url,omitempty"`

	// Enrichment from the generated coverage metadata (access, exploitability,
	// active check and PoC status). These fields are not part of the advisory
	// JSON itself; they are loaded from meta.json.
	Auth             string   `json:"-"`
	AuthNote         string   `json:"-"`
	Exploitability   string   `json:"-"`
	ActiveCheck      string   `json:"-"`
	ActiveModules    []string `json:"-"`
	PublicPOC        bool     `json:"-"`
	POC              string   `json:"-"`
	SSVCExploitation string   `json:"-"`
	KEV              bool     `json:"-"`
	LabVerified      bool     `json:"-"`

	compiled []*Range
}

// Affected reports whether the given Keycloak version matches any advisory range.
func (a *Advisory) Affected(v *version.Version) bool {
	if a == nil || v == nil {
		return false
	}
	for _, r := range a.compiled {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

// ParsedRanges returns the advisory range expressions that parsed successfully.
func (a *Advisory) ParsedRanges() []string {
	if a == nil {
		return nil
	}
	out := make([]string, 0, len(a.compiled))
	for _, r := range a.compiled {
		out = append(out, r.expr)
	}
	return out
}

// Range is one advisory range expression, which may contain several OR'd
// intervals (Keycloak advisories list each maintained release line).
type Range struct {
	expr      string
	intervals []interval
}

type interval struct {
	constraints []constraint
}

type constraint struct {
	op  string
	ver *version.Version
}

// Contains reports whether v matches any interval of the range.
func (r *Range) Contains(v *version.Version) bool {
	if r == nil || v == nil {
		return false
	}
	for _, in := range r.intervals {
		ok := true
		for _, c := range in.constraints {
			if !c.matches(v) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (c constraint) matches(v *version.Version) bool {
	cmp := v.Compare(c.ver)
	switch c.op {
	case ">=":
		return cmp >= 0
	case ">":
		return cmp > 0
	case "<=":
		return cmp <= 0
	case "<":
		return cmp < 0
	case "=":
		return cmp == 0
	}
	return false
}

var atomRe = regexp.MustCompile(`(>=|<=|>|<|=)?\s*(\d+(?:\.\d+){0,3})`)

// ParseRange parses a GitHub advisory version range expression such as
// "org.keycloak:keycloak-services:>= 26.0.0, < 26.4.15" or "< 22.0.10, < 24.0.3".
// Comma separated bounds that belong to different release lines are treated as
// OR'd intervals, while a lower and an upper bound form one interval.
func ParseRange(expr string) (*Range, error) {
	cleaned := stripComponentPrefix(expr)
	if strings.TrimSpace(cleaned) == "" {
		return nil, fmt.Errorf("empty range %q", expr)
	}
	atoms := atomRe.FindAllStringSubmatch(cleaned, -1)
	if len(atoms) == 0 {
		return nil, fmt.Errorf("no version bound in range %q", expr)
	}
	r := &Range{expr: strings.TrimSpace(expr)}
	var cur interval
	hasLower, hasUpper := false, false
	flush := func() {
		if len(cur.constraints) > 0 {
			r.intervals = append(r.intervals, cur)
			cur = interval{}
			hasLower, hasUpper = false, false
		}
	}
	for _, atom := range atoms {
		op := atom[1]
		if op == "" {
			op = "="
		}
		ver, err := version.Parse(atom[2])
		if err != nil {
			return nil, fmt.Errorf("range %q: %w", expr, err)
		}
		lower := op == ">" || op == ">="
		upper := op == "<" || op == "<="
		equal := op == "="
		if equal {
			flush()
			cur.constraints = append(cur.constraints, constraint{op: op, ver: ver})
			flush()
			continue
		}
		if lower && (hasLower || hasUpper) {
			flush()
		}
		if upper && hasUpper {
			flush()
		}
		cur.constraints = append(cur.constraints, constraint{op: op, ver: ver})
		if lower {
			hasLower = true
		} else if upper {
			hasUpper = true
		}
	}
	flush()
	if len(r.intervals) == 0 {
		return nil, fmt.Errorf("no parsed interval in range %q", expr)
	}
	return r, nil
}

func stripComponentPrefix(expr string) string {
	expr = strings.TrimSpace(expr)
	idx := strings.IndexAny(expr, "<>=")
	if idx < 0 {
		return expr
	}
	return expr[idx:]
}

type loadResult struct {
	advisories []*Advisory
	err        error
}

var (
	loadOnce sync.Once
	loaded   loadResult
)

// Load parses and caches the embedded advisory database.
func Load() ([]*Advisory, error) {
	loadOnce.Do(func() {
		loaded.advisories, loaded.err = load()
	})
	return loaded.advisories, loaded.err
}

func load() ([]*Advisory, error) {
	byCVE := map[string]*Advisory{}
	for _, name := range []string{"cves.json", "extras.json"} {
		data, err := dataFS.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		var entries []*Advisory
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, entry := range entries {
			if entry == nil || strings.TrimSpace(entry.CVE) == "" {
				continue
			}
			entry.CVE = strings.ToUpper(strings.TrimSpace(entry.CVE))
			if existing, ok := byCVE[entry.CVE]; ok {
				mergeAdvisory(existing, entry)
				continue
			}
			byCVE[entry.CVE] = entry
		}
	}
	out := make([]*Advisory, 0, len(byCVE))
	if metaData, err := dataFS.ReadFile("meta.json"); err == nil {
		var meta map[string]struct {
			Auth             string   `json:"auth"`
			AuthNote         string   `json:"auth_note"`
			Exploitability   string   `json:"exploitability"`
			ActiveCheck      string   `json:"active_check"`
			ActiveModules    []string `json:"active_modules"`
			PublicPOC        bool     `json:"public_poc"`
			POC              string   `json:"poc"`
			SSVCExploitation string   `json:"ssvc_exploitation"`
			KEV              bool     `json:"kev"`
			LabVerified      bool     `json:"lab_verified"`
		}
		if json.Unmarshal(metaData, &meta) == nil {
			for cve, item := range meta {
				a := byCVE[strings.ToUpper(cve)]
				if a == nil {
					continue
				}
				a.Auth = item.Auth
				a.AuthNote = item.AuthNote
				a.Exploitability = item.Exploitability
				a.ActiveCheck = item.ActiveCheck
				a.ActiveModules = item.ActiveModules
				a.PublicPOC = item.PublicPOC
				a.POC = item.POC
				a.SSVCExploitation = item.SSVCExploitation
				a.KEV = item.KEV
				a.LabVerified = item.LabVerified
			}
		}
	}
	for _, a := range byCVE {
		for _, expr := range a.Ranges {
			r, err := ParseRange(expr)
			if err != nil {
				continue
			}
			a.compiled = append(a.compiled, r)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out, nil
}

func mergeAdvisory(dst, src *Advisory) {
	if dst.GHSA == "" {
		dst.GHSA = src.GHSA
	}
	if dst.Severity == "" {
		dst.Severity = src.Severity
	}
	if src.Score > dst.Score {
		dst.Score = src.Score
	}
	if src.Score > 0 && dst.Severity == "" {
		dst.Severity = src.Severity
	}
	if dst.Summary == "" {
		dst.Summary = src.Summary
	}
	if dst.Description == "" {
		dst.Description = src.Description
	}
	if dst.URL == "" {
		dst.URL = src.URL
	}
	if dst.Vector == "" {
		dst.Vector = src.Vector
	}
	dst.Ranges = appendUnique(dst.Ranges, src.Ranges...)
	dst.Patched = appendUnique(dst.Patched, src.Patched...)
	dst.CWEs = appendUnique(dst.CWEs, src.CWEs...)
}

func appendUnique(dst []string, values ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		dst = append(dst, v)
	}
	return dst
}

// Count returns the number of loaded advisories.
func Count() int {
	advisories, _ := Load()
	return len(advisories)
}
