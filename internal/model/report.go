package model

import (
	"sort"
	"time"
)

// TargetInfo is the normalized description of the scanned target.
type TargetInfo struct {
	URL           string   `json:"url" yaml:"url"`
	BaseURL       string   `json:"base_url" yaml:"base_url"`
	AuthPrefix    string   `json:"auth_prefix" yaml:"auth_prefix"`
	Realm         string   `json:"realm,omitempty" yaml:"realm,omitempty"`
	Realms        []string `json:"realms,omitempty" yaml:"realms,omitempty"`
	Clients       []string `json:"clients,omitempty" yaml:"clients,omitempty"`
	Version       string   `json:"version,omitempty" yaml:"version,omitempty"`
	VersionSource string   `json:"version_source,omitempty" yaml:"version_source,omitempty"`
	VersionHint   string   `json:"version_hint,omitempty" yaml:"version_hint,omitempty"`
	Server        string   `json:"server,omitempty" yaml:"server,omitempty"`
	Authenticated bool     `json:"authenticated" yaml:"authenticated"`
}

// ModuleRun records the execution of one module.
type ModuleRun struct {
	ID         string        `json:"id" yaml:"id"`
	Name       string        `json:"name" yaml:"name"`
	Findings   int           `json:"findings" yaml:"findings"`
	Duration   time.Duration `json:"-" yaml:"-"`
	DurationMS int64         `json:"duration_ms" yaml:"duration_ms"`
	Error      string        `json:"error,omitempty" yaml:"error,omitempty"`
	Skipped    string        `json:"skipped,omitempty" yaml:"skipped,omitempty"`
}

// Stats aggregates finding counts by severity.
type Stats struct {
	Total    int `json:"total" yaml:"total"`
	Critical int `json:"critical" yaml:"critical"`
	High     int `json:"high" yaml:"high"`
	Medium   int `json:"medium" yaml:"medium"`
	Low      int `json:"low" yaml:"low"`
	Info     int `json:"info" yaml:"info"`
}

// Report is the complete result of one scan.
type Report struct {
	Tool       string      `json:"tool" yaml:"tool"`
	Version    string      `json:"tool_version" yaml:"tool_version"`
	Target     TargetInfo  `json:"target" yaml:"target"`
	StartedAt  time.Time   `json:"started_at" yaml:"started_at"`
	FinishedAt time.Time   `json:"finished_at" yaml:"finished_at"`
	DurationMS int64       `json:"duration_ms" yaml:"duration_ms"`
	Findings   []*Finding  `json:"findings" yaml:"findings"`
	Modules    []ModuleRun `json:"modules" yaml:"modules"`
	Errors     []string    `json:"errors,omitempty" yaml:"errors,omitempty"`
	Stats      Stats       `json:"stats" yaml:"stats"`
}

// Finalize deduplicates, sorts and counts findings and fills timing fields.
func (r *Report) Finalize() {
	seen := make(map[string]struct{}, len(r.Findings))
	uniq := make([]*Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f == nil {
			continue
		}
		if f.Timestamp.IsZero() {
			f.Timestamp = time.Now()
		}
		k := f.Key()
		f.Fingerprint = k
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		uniq = append(uniq, f)
	}
	sort.SliceStable(uniq, func(i, j int) bool {
		if uniq[i].Severity != uniq[j].Severity {
			return uniq[i].Severity > uniq[j].Severity
		}
		return uniq[i].Name < uniq[j].Name
	})
	r.Findings = uniq
	r.Stats = Stats{Total: len(uniq)}
	for _, f := range uniq {
		switch f.Severity {
		case Critical:
			r.Stats.Critical++
		case High:
			r.Stats.High++
		case Medium:
			r.Stats.Medium++
		case Low:
			r.Stats.Low++
		case Info:
			r.Stats.Info++
		}
	}
	if !r.FinishedAt.IsZero() && !r.StartedAt.IsZero() {
		r.DurationMS = r.FinishedAt.Sub(r.StartedAt).Milliseconds()
	}
	for i := range r.Modules {
		r.Modules[i].DurationMS = r.Modules[i].Duration.Milliseconds()
	}
}

// HasFindingsAtOrAbove reports whether any finding is at least as severe as min.
func (r *Report) HasFindingsAtOrAbove(min Severity) bool {
	for _, f := range r.Findings {
		if f.Severity.AtLeast(min) {
			return true
		}
	}
	return false
}
