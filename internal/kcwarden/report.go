package kcwarden

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/build"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// ToModelFindings converts kcwarden findings into keyclohack findings. The
// module of each finding is the dedicated kcwarden module when the auditor is
// registered, otherwise core-kcwarden-audit.
func ToModelFindings(findings []Finding) []*model.Finding {
	out := make([]*model.Finding, 0, len(findings))
	for _, finding := range findings {
		spec, ok := SpecForClass(finding.Auditor)
		moduleID := "core-kcwarden-audit"
		if ok {
			moduleID = spec.ID
		}
		info := module.Info{
			ID:          moduleID,
			Name:        "kcwarden: " + humanize(finding.Auditor),
			Severity:    finding.Severity,
			Category:    "misconfig",
			Tags:        []string{"kcwarden", "config", finding.Auditor},
			Description: finding.Long,
			References:  refs(finding.Reference),
			Source:      "native",
		}
		f := module.NewFinding(info)
		f.ID = finding.ID()
		f.Severity = finding.Severity
		f.Name = finding.Short
		f.Description = finding.Long
		f.Impact = finding.Long
		f.Evidence = evidenceString(finding)
		f.Confidence = model.Certain
		f.Realm = finding.Realm
		f.Endpoint = "realm:" + finding.EntityName
		f.Extracted = map[string]string{
			"auditor":     finding.Auditor,
			"entity_type": finding.EntityType,
			"entity_name": finding.EntityName,
		}
		out = append(out, f)
	}
	return out
}

// BuildOfflineReport builds a report for an exported realm configuration.
func BuildOfflineReport(export *Export, findings []Finding, targetURL, title string) *model.Report {
	now := time.Now()
	realm := RealmName(export)
	if targetURL == "" {
		targetURL = "offline:" + realm
	}
	rep := &model.Report{
		Tool:       "keyclohack",
		Version:    build.Version,
		Target:     model.TargetInfo{URL: targetURL, BaseURL: targetURL, Realm: realm, Authenticated: true},
		StartedAt:  now,
		FinishedAt: now,
		Findings:   ToModelFindings(findings),
	}
	groups := map[string][]*model.Finding{}
	for _, finding := range rep.Findings {
		groups[finding.Module] = append(groups[finding.Module], finding)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		name := key
		for _, f := range groups[key] {
			if f.Name != "" {
				name = f.Name
				break
			}
		}
		rep.Modules = append(rep.Modules, model.ModuleRun{ID: key, Name: name, Findings: len(groups[key])})
	}
	_ = title
	rep.Finalize()
	return rep
}

// findingID returns a stable unique ID for a kcwarden finding.
func (f Finding) ID() string {
	base := "kcw-" + strings.ToLower(f.Auditor)
	slug := strings.ToLower(f.EntityName)
	slug = strings.NewReplacer(" ", "-", "/", "-", ":", "-", "_", "-", ".", "-").Replace(slug)
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "entity"
	}
	details, _ := json.Marshal(f.Details)
	sum := sha1.Sum(details)
	return fmt.Sprintf("%s-%s-%s", base, slug, hex.EncodeToString(sum[:4]))
}

func evidenceString(f Finding) string {
	details, _ := json.MarshalIndent(f.Details, "", "  ")
	if len(details) == 0 || string(details) == "null" {
		return f.EntityType + "=" + f.EntityName
	}
	return f.EntityType + "=" + f.EntityName + " details=" + string(details)
}

func refs(reference string) []string {
	if strings.TrimSpace(reference) == "" {
		return nil
	}
	return []string{reference}
}

func humanize(class string) string {
	var b strings.Builder
	for i, r := range class {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}
