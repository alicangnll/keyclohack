package authflow

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// b64urlEncode encodes data as unpadded RFC 4648 base64url.
func b64urlEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// b64urlDecode decodes padded or unpadded RFC 4648 base64url data.
func b64urlDecode(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, fmt.Errorf("authflow: empty base64url value")
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.URLEncoding.DecodeString(value)
}

// randomBytes returns n cryptographically random bytes.
func randomBytes(n int) ([]byte, error) {
	if n <= 0 {
		n = 32
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("authflow: random source failed: %w", err)
	}
	return buf, nil
}

// randomToken returns n random bytes encoded as base64url text.
func randomToken(n int) (string, error) {
	buf, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return b64urlEncode(buf), nil
}

// decodeJSONObject decodes a single JSON object, preserving numbers as
// json.Number so integer fields such as expires_in decode losslessly.
func decodeJSONObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("authflow: invalid JSON object: %w", err)
	}
	if out == nil {
		return nil, fmt.Errorf("authflow: empty JSON object")
	}
	return out, nil
}

// jsonString returns a string member, or "" when absent or not a string.
func jsonString(obj map[string]any, key string) string {
	if obj == nil {
		return ""
	}
	value, _ := obj[key].(string)
	return strings.TrimSpace(value)
}

// jsonStringList returns a string list member, dropping non-string entries.
func jsonStringList(obj map[string]any, key string) []string {
	if obj == nil {
		return nil
	}
	raw, ok := obj[key].([]any)
	if !ok {
		if single, ok := obj[key].(string); ok && strings.TrimSpace(single) != "" {
			return []string{strings.TrimSpace(single)}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if value, ok := item.(string); ok {
			value = strings.TrimSpace(value)
			if value != "" {
				out = append(out, value)
			}
		}
	}
	return out
}

// jsonBool returns a boolean member and whether it was present as a boolean.
func jsonBool(obj map[string]any, key string) (bool, bool) {
	if obj == nil {
		return false, false
	}
	value, ok := obj[key].(bool)
	return value, ok
}

// jsonInt64 returns an integer member from a JSON number (or numeric string).
func jsonInt64(obj map[string]any, key string) (int64, bool) {
	if obj == nil {
		return 0, false
	}
	switch value := obj[key].(type) {
	case json.Number:
		if n, err := value.Int64(); err == nil {
			return n, true
		}
		if f, err := value.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(value), true
	case int64:
		return value, true
	case int:
		return int64(value), true
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

// jsonObject returns a nested JSON object member.
func jsonObject(obj map[string]any, key string) map[string]any {
	if obj == nil {
		return nil
	}
	nested, _ := obj[key].(map[string]any)
	return nested
}

// stringInSliceFold reports whether list contains want, ignoring case and
// surrounding whitespace.
func stringInSliceFold(list []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), want) {
			return true
		}
	}
	return false
}

// trimNonEmpty returns the trimmed strings of list, dropping empty entries.
func trimNonEmpty(list []string) []string {
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
