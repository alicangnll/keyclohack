// Package baseline compares two keyclohack reports by stable finding fingerprint.
package baseline

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

type Status string

const (
	New      Status = "NEW"
	Fixed    Status = "FIXED"
	Existing Status = "EXISTING"
	Changed  Status = "CHANGED"
)

type Diff struct {
	BaselineTarget string           `json:"baseline_target"`
	CurrentTarget  string           `json:"current_target"`
	New            []*model.Finding `json:"new"`
	Fixed          []*model.Finding `json:"fixed"`
	Existing       []*model.Finding `json:"existing"`
	Changed        []*model.Finding `json:"changed"`
}

func (d *Diff) Summary() map[Status]int {
	if d == nil {
		return map[Status]int{}
	}
	return map[Status]int{New: len(d.New), Fixed: len(d.Fixed), Existing: len(d.Existing), Changed: len(d.Changed)}
}

func (d *Diff) HasNew() bool { return d != nil && len(d.New) > 0 }

func Compare(baseline, current *model.Report) (*Diff, error) {
	if baseline == nil || current == nil {
		return nil, fmt.Errorf("baseline and current reports are required")
	}
	base := findMap(baseline)
	cur := findMap(current)
	out := &Diff{BaselineTarget: baseline.Target.URL, CurrentTarget: current.Target.URL}
	for key, currentFinding := range cur {
		old, ok := base[key]
		if !ok {
			out.New = append(out.New, currentFinding)
			continue
		}
		if old.Severity != currentFinding.Severity || old.Name != currentFinding.Name {
			out.Changed = append(out.Changed, currentFinding)
		} else {
			out.Existing = append(out.Existing, currentFinding)
		}
	}
	for key, old := range base {
		if _, ok := cur[key]; !ok {
			out.Fixed = append(out.Fixed, old)
		}
	}
	sortFindings(out.New)
	sortFindings(out.Fixed)
	sortFindings(out.Existing)
	sortFindings(out.Changed)
	return out, nil
}

func findMap(rep *model.Report) map[string]*model.Finding {
	out := make(map[string]*model.Finding, len(rep.Findings))
	for _, f := range rep.Findings {
		if f == nil {
			continue
		}
		key := f.Fingerprint
		if key == "" {
			key = f.Key()
		}
		out[key] = f
	}
	return out
}

func sortFindings(items []*model.Finding) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Severity != items[j].Severity {
			return items[i].Severity > items[j].Severity
		}
		return items[i].Name < items[j].Name
	})
}

func (d *Diff) JSON() ([]byte, error) { return json.MarshalIndent(d, "", "  ") }

func (d *Diff) Markdown() string {
	if d == nil {
		return ""
	}
	out := "# keyclohack baseline diff\n\n"
	out += "- Baseline: " + d.BaselineTarget + "\n"
	out += "- Current: " + d.CurrentTarget + "\n"
	s := d.Summary()
	out += fmt.Sprintf("- New: %d, Fixed: %d, Existing: %d, Changed: %d\n\n", s[New], s[Fixed], s[Existing], s[Changed])
	for _, item := range []struct {
		status Status
		items  []*model.Finding
	}{{New, d.New}, {Fixed, d.Fixed}, {Changed, d.Changed}, {Existing, d.Existing}} {
		if len(item.items) == 0 {
			continue
		}
		out += "## " + string(item.status) + "\n\n"
		for _, f := range item.items {
			out += fmt.Sprintf("- [%s] %s (%s, %s)\n", f.Severity, f.Name, f.Module, f.ID)
		}
		out += "\n"
	}
	return out
}
