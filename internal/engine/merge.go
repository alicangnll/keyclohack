package engine

import (
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// mergeRealmFindings folds the same observation made for several realms into a
// single finding. This matters for discovery-level checks (for example the OIDC
// discovery PKCE warning) where the only difference is the realm path and the
// realm label. The merged finding keeps every affected realm and templates the
// realm segment in the endpoint as <REALM>.
func mergeRealmFindings(findings []*model.Finding) []*model.Finding {
	type group struct {
		finding  *model.Finding
		realms   []string
		endpoint string
		evidence string
	}
	groups := map[string]*group{}
	order := make([]string, 0, len(findings))

	for _, finding := range findings {
		if finding == nil {
			continue
		}
		realms := splitRealmNames(finding.Realm)
		endpoint := templateRealmEndpoint(finding.Endpoint, realms)
		evidence := templateRealmText(finding.Evidence, realms)
		key := realmMergeKey(finding, endpoint, evidence)
		current, ok := groups[key]
		if !ok {
			groups[key] = &group{
				finding:  finding,
				realms:   append([]string(nil), realms...),
				endpoint: endpoint,
				evidence: evidence,
			}
			order = append(order, key)
			continue
		}
		current.realms = appendUniqueStrings(current.realms, realms...)
	}

	out := make([]*model.Finding, 0, len(order))
	for _, key := range order {
		group := groups[key]
		merged := *group.finding
		if len(group.realms) > 1 {
			merged.Realm = strings.Join(group.realms, ",")
			if group.endpoint != "" {
				merged.Endpoint = group.endpoint
			}
			if group.evidence != "" {
				merged.Evidence = group.evidence
			}
		}
		out = append(out, &merged)
	}
	return out
}

func splitRealmNames(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func appendUniqueStrings(existing []string, values ...string) []string {
	seen := make(map[string]struct{}, len(existing)+len(values))
	for _, value := range existing {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		existing = append(existing, value)
	}
	return existing
}

// templateRealmEndpoint replaces realm-scoped path segments with <REALM>. Both
// the raw and URL-escaped realm forms are considered, with path boundaries so
// a short realm name cannot rewrite an unrelated path segment.
func templateRealmEndpoint(endpoint string, realms []string) string {
	if endpoint == "" {
		return ""
	}
	for _, realm := range realms {
		if realm == "" || realm == "<REALM>" {
			continue
		}
		for _, name := range []string{realm, url.PathEscape(realm)} {
			for _, prefix := range []string{"/realms/", "/admin/realms/"} {
				old := prefix + name + "/"
				newValue := prefix + "<REALM>/"
				if strings.Contains(endpoint, old) {
					endpoint = strings.ReplaceAll(endpoint, old, newValue)
				}
			}
		}
	}
	return endpoint
}

// templateRealmText uses the same realm placeholders for merge keys and for the
// displayed evidence of a merged finding.
func templateRealmText(text string, realms []string) string {
	if text == "" {
		return ""
	}
	for _, realm := range realms {
		if realm == "" || realm == "<REALM>" {
			continue
		}
		text = strings.ReplaceAll(text, "/realms/"+realm+"/", "/realms/<REALM>/")
		text = strings.ReplaceAll(text, "/admin/realms/"+realm+"/", "/admin/realms/<REALM>/")
		text = strings.ReplaceAll(text, "realm="+realm, "realm=<REALM>")
		text = strings.ReplaceAll(text, "realm "+realm, "realm <REALM>")
	}
	return text
}

func realmMergeKey(finding *model.Finding, endpoint, evidence string) string {
	refs := append([]string(nil), finding.References...)
	tags := append([]string(nil), finding.Tags...)
	cves := append([]string(nil), finding.CVEs...)
	sort.Strings(refs)
	sort.Strings(tags)
	sort.Strings(cves)
	return strings.Join([]string{
		finding.Module,
		finding.Name,
		finding.Severity.String(),
		string(finding.Confidence),
		finding.Category,
		strings.Join(cves, ","),
		strconvFloat(finding.CVSS),
		finding.Description,
		finding.Impact,
		finding.Remediation,
		strings.Join(refs, "\x00"),
		strings.Join(tags, "\x00"),
		endpoint,
		evidence,
	}, "\x01")
}

func strconvFloat(value float64) string {
	// Keep the key exact without importing fmt only for a float; the value is
	// already a fixed numeric field in the finding model.
	return strconv.FormatFloat(value, 'g', -1, 64)
}
