package module

import (
	"regexp"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

// extractAll runs every extractor against a response and returns named values.
func extractAll(extractors []yamlExtractor, resp *httpclient.Response) map[string]string {
	if len(extractors) == 0 || resp == nil {
		return nil
	}
	out := make(map[string]string, len(extractors))
	for _, ex := range extractors {
		name := strings.TrimSpace(ex.Name)
		if name == "" {
			continue
		}
		if val, ok := extractOne(ex, resp); ok {
			out[name] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractOne(ex yamlExtractor, resp *httpclient.Response) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(ex.Type)) {
	case "regex", "":
		content := partContent(ex.Part, resp)
		for _, expr := range ex.Regex {
			re, err := regexp.Compile(expr)
			if err != nil {
				continue
			}
			groups := re.FindStringSubmatch(content)
			if len(groups) == 0 {
				continue
			}
			idx := ex.Group
			if idx <= 0 || idx >= len(groups) {
				idx = 0
			}
			return groups[idx], true
		}
	case "json":
		var decoded any
		if err := jsonUnmarshal(resp.Body, &decoded); err != nil {
			return "", false
		}
		val, ok := jsonLookup(decoded, ex.Path)
		if !ok {
			return "", false
		}
		return jsonValueString(val), true
	case "header":
		if ex.Key == "" {
			return "", false
		}
		values := resp.Header.Values(ex.Key)
		if len(values) == 0 {
			return "", false
		}
		return strings.Join(values, ", "), true
	}
	return "", false
}
