package module

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

// matchRequest evaluates a request's matchers against the response.
func matchRequest(req *yamlRequest, resp *httpclient.Response) (bool, string) {
	if req == nil || resp == nil {
		return false, ""
	}
	if len(req.Matchers) == 0 {
		// Without matchers, any non-error response counts as a match.
		return resp.Status >= 200 && resp.Status < 400, fmt.Sprintf("status=%d", resp.Status)
	}
	condition := strings.ToLower(strings.TrimSpace(req.MatchersCondition))
	if condition == "" {
		condition = "and"
	}
	matched := condition == "and"
	var details []string
	for _, m := range req.Matchers {
		ok, why := evaluateMatcher(m, resp)
		details = append(details, why)
		if condition == "and" {
			if !ok {
				return false, strings.Join(details, "; ")
			}
			continue
		}
		if ok {
			return true, strings.Join(details, "; ")
		}
	}
	return matched, strings.Join(details, "; ")
}

func evaluateMatcher(m yamlMatcher, resp *httpclient.Response) (bool, string) {
	ok := false
	desc := ""
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		for _, s := range m.Status {
			if resp.Status == s {
				ok = true
				break
			}
		}
		desc = fmt.Sprintf("status=%d", resp.Status)
	case "word":
		content := partContent(m.Part, resp)
		matches := 0
		var found []string
		for _, w := range m.Words {
			if w != "" && strings.Contains(content, w) {
				matches++
				found = append(found, w)
			}
		}
		if strings.EqualFold(m.Condition, "and") && len(m.Words) > 0 {
			ok = matches == len(m.Words)
		} else {
			ok = matches > 0
		}
		desc = fmt.Sprintf("words matched %d/%d", matches, len(m.Words))
		if len(found) > 0 {
			desc += " (" + strings.Join(found, ", ") + ")"
		}
	case "regex":
		content := partContent(m.Part, resp)
		matches := 0
		for _, expr := range m.Regex {
			re, err := regexp.Compile(expr)
			if err != nil {
				continue
			}
			if re.MatchString(content) {
				matches++
			}
		}
		if strings.EqualFold(m.Condition, "and") && len(m.Regex) > 0 {
			ok = matches == len(m.Regex)
		} else {
			ok = matches > 0
		}
		desc = fmt.Sprintf("regex matched %d/%d", matches, len(m.Regex))
	case "header":
		if m.Key == "" {
			return false, "header matcher without key"
		}
		values := resp.Header.Values(m.Key)
		if len(values) == 0 {
			desc = "header " + m.Key + " absent"
			break
		}
		value := strings.Join(values, ", ")
		if len(m.Regex) == 0 {
			ok = true
			desc = "header " + m.Key + " present"
			break
		}
		for _, expr := range m.Regex {
			re, err := regexp.Compile(expr)
			if err == nil && re.MatchString(value) {
				ok = true
				break
			}
		}
		desc = "header " + m.Key + "=" + value
	case "json":
		var decoded any
		if err := json.Unmarshal(resp.Body, &decoded); err != nil {
			return false, "response is not json"
		}
		found, exists := jsonLookup(decoded, m.Path)
		if !exists {
			desc = "json path " + m.Path + " absent"
			break
		}
		if m.Value == "" {
			ok = true
			desc = "json path " + m.Path + " present"
			break
		}
		ok = jsonValueString(found) == m.Value
		desc = "json " + m.Path + "=" + jsonValueString(found)
	default:
		return false, "unknown matcher type " + m.Type
	}
	if m.Negative {
		ok = !ok
		desc = "not(" + desc + ")"
	}
	return ok, desc
}

// partContent returns the requested part of a response for matching.
func partContent(part string, resp *httpclient.Response) string {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "header", "headers":
		return headerText(resp)
	case "all":
		return headerText(resp) + "\n\n" + string(resp.Body)
	default:
		return string(resp.Body)
	}
}

func headerText(resp *httpclient.Response) string {
	if resp == nil || len(resp.Header) == 0 {
		return ""
	}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(resp.Header[k], ", "))
		b.WriteString("\n")
	}
	return b.String()
}

// jsonLookup navigates a decoded JSON value using dot notation.
func jsonLookup(value any, path string) (any, bool) {
	if path == "" {
		return value, true
	}
	current := value
	for _, seg := range strings.Split(path, ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			current = node[idx]
		default:
			return nil, false
		}
	}
	return current, true
}

func jsonValueString(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(val)
	default:
		data, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprint(val)
		}
		return string(data)
	}
}
