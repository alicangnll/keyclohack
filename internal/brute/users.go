package brute

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

const (
	discoveredUserPageSize = 500
	maxDiscoveredUsers     = 2000
)

// discoverRealmUsernames lists enabled, non-service-account usernames through
// the Admin REST API when an admin token is available. This is what makes
// --brute cover real realm users rather than only the embedded/custom
// wordlist. Without an admin token the directory cannot be read safely and the
// configured wordlist remains authoritative.
func discoverRealmUsernames(ctx context.Context, tc *module.Context, realm string) []string {
	if tc == nil || tc.Target == nil || tc.HTTP == nil || strings.TrimSpace(tc.Target.AdminToken) == "" {
		return nil
	}
	endpoint := strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms/" +
		url.PathEscape(realm) + "/users"
	seen := map[string]struct{}{}
	var out []string
	for first := 0; first < maxDiscoveredUsers && len(out) < maxDiscoveredUsers; first += discoveredUserPageSize {
		query := url.Values{
			"briefRepresentation": {"true"},
			"first":               {strconv.Itoa(first)},
			"max":                 {strconv.Itoa(discoveredUserPageSize)},
		}
		resp, err := tc.HTTP.Get(ctx, endpoint+"?"+query.Encode(),
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Authorization", "Bearer "+strings.TrimSpace(tc.Target.AdminToken)),
			httpclient.WithHeader("Accept", "application/json"))
		if err != nil || resp == nil || resp.Status != 200 {
			break
		}
		var users []struct {
			Username             string `json:"username"`
			Enabled              bool   `json:"enabled"`
			ServiceAccountClient string `json:"serviceAccountClientId"`
		}
		if json.Unmarshal(resp.Body, &users) != nil {
			break
		}
		for _, user := range users {
			name := strings.TrimSpace(user.Username)
			if name == "" || !user.Enabled || strings.TrimSpace(user.ServiceAccountClient) != "" {
				continue
			}
			key := strings.ToLower(name)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, name)
			if len(out) >= maxDiscoveredUsers {
				break
			}
		}
		if len(users) < discoveredUserPageSize {
			break
		}
	}
	return out
}

// mergeUsers appends new usernames without disturbing the configured order and
// strips case-insensitive duplicates.
func mergeUsers(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, value := range list {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			key := strings.ToLower(value)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, value)
		}
	}
	return out
}
