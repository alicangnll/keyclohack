package brute

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// rolesFromAccessToken decodes the (not signature-verified) JWT payload only to
// label the credential as admin/user for the report. Authorization decisions
// always come from the server response, never from these claims.
func rolesFromAccessToken(token string) []string {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(parts[1])
	}
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	seen := map[string]bool{}
	var roles []string
	add := func(role string) {
		role = strings.TrimSpace(role)
		if role == "" || seen[role] {
			return
		}
		seen[role] = true
		roles = append(roles, role)
	}
	if realmAccess, ok := claims["realm_access"].(map[string]any); ok {
		appendRoles(add, realmAccess["roles"])
	}
	if resourceAccess, ok := claims["resource_access"].(map[string]any); ok {
		for _, client := range resourceAccess {
			if clientMap, ok := client.(map[string]any); ok {
				appendRoles(add, clientMap["roles"])
			}
		}
	}
	return roles
}

func appendRoles(add func(string), value any) {
	roles, _ := value.([]any)
	for _, role := range roles {
		if text, ok := role.(string); ok {
			add(text)
		}
	}
}

func roleFromRoles(roles []string) string {
	for _, role := range roles {
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "admin", "realm-admin", "master-realm", "create-realm", "manage-realm":
			return "admin"
		}
	}
	return "user"
}
