package kcwarden

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func Str(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func Bool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	default:
		return false
	}
}

func Int(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}

func Strs(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		if list, ok := m[key].([]string); ok {
			return list
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func Obj(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

func Objs(m map[string]any, key string) []map[string]any {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if obj, ok := item.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}

func Attrs(m map[string]any) map[string]string {
	out := map[string]string{}
	raw := Obj(m, "attributes")
	for key, value := range raw {
		if s, ok := value.(string); ok {
			out[key] = s
		}
	}
	return out
}

func Attr(m map[string]any, key, def string) string {
	if value, ok := Attrs(m)[key]; ok {
		return value
	}
	return def
}

func RealmName(export *Export) string {
	if export == nil {
		return ""
	}
	return Str(export.Realm, "realm")
}

func ClientID(client map[string]any) string { return Str(client, "clientId") }

func ClientProtocol(export *Export, client map[string]any) string {
	if protocol := strings.TrimSpace(Str(client, "protocol")); protocol != "" {
		return protocol
	}
	if IsRealmSpecificClient(export, client) || IsInternalClient(client) {
		return "openid-connect"
	}
	return ""
}

func IsOIDCClient(export *Export, client map[string]any) bool {
	return ClientProtocol(export, client) == "openid-connect"
}

func IsSAMLClient(export *Export, client map[string]any) bool {
	return ClientProtocol(export, client) == "saml"
}

func IsPublicClient(client map[string]any) bool { return Bool(client, "publicClient") }

func IsEnabled(client map[string]any) bool {
	// Keycloak defaults enabled to true; absent means enabled.
	if _, ok := client["enabled"]; !ok {
		return true
	}
	return Bool(client, "enabled")
}

func IsInternalClient(client map[string]any) bool {
	id := ClientID(client)
	return id == "_system" || id == "admin-permissions"
}

func IsRealmSpecificClient(export *Export, client map[string]any) bool {
	return RealmName(export) == "master" && strings.HasSuffix(ClientID(client), "-realm") && Str(client, "protocol") == ""
}

func IsDefaultKeycloakClient(client map[string]any) bool {
	switch ClientID(client) {
	case "account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console":
		return true
	}
	return false
}

func HasStandardFlow(client map[string]any) bool { return Bool(client, "standardFlowEnabled") }
func HasImplicitFlow(client map[string]any) bool { return Bool(client, "implicitFlowEnabled") }
func HasDirectAccessGrants(client map[string]any) bool {
	return Bool(client, "directAccessGrantsEnabled")
}
func HasServiceAccount(client map[string]any) bool   { return Bool(client, "serviceAccountsEnabled") }
func HasFullScopeAllowed(client map[string]any) bool { return Bool(client, "fullScopeAllowed") }

func HasDeviceAuthorizationGrant(client map[string]any) bool {
	return strings.EqualFold(Attr(client, "oauth2.device.authorization.grant.enabled", "false"), "true")
}

func AllowsUserAuthentication(client map[string]any) bool {
	return HasDeviceAuthorizationGrant(client) || HasDirectAccessGrants(client) || HasStandardFlow(client) || HasImplicitFlow(client)
}

func UseRefreshTokens(client map[string]any) bool {
	return !strings.EqualFold(Attr(client, "use.refresh.tokens", "true"), "false")
}

func ResolvedRedirectURIs(client map[string]any) []string {
	uris := Strs(client, "redirectUris")
	if len(uris) == 0 {
		return uris
	}
	root := Str(client, "rootUrl")
	out := make([]string, 0, len(uris))
	for _, uri := range uris {
		if strings.HasPrefix(uri, "/") {
			out = append(out, root+uri)
		} else {
			out = append(out, uri)
		}
	}
	return out
}

func ResolvedPostLogoutRedirectURIs(client map[string]any) []string {
	raw := Attr(client, "post.logout.redirect.uris", "")
	if raw == "" {
		return nil
	}
	root := Str(client, "rootUrl")
	uris := strings.Split(raw, "##")
	out := make([]string, 0, len(uris))
	for _, uri := range uris {
		if uri == "+" {
			out = append(out, uri)
			continue
		}
		if strings.HasPrefix(uri, "/") {
			out = append(out, root+uri)
		} else {
			out = append(out, uri)
		}
	}
	return out
}

func ClientAuthenticatorType(client map[string]any) string {
	return Str(client, "clientAuthenticatorType")
}

func ClientSessionIdleTimeoutOverride(client map[string]any) int {
	n, _ := strconv.Atoi(Attr(client, "client.session.idle.timeout", "0"))
	return n
}

func AccessTokenLifespanOverride(client map[string]any) (int, bool) {
	raw := Attr(client, "access.token.lifespan", "")
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return n, true
}

func PortalURL(uri string) (*url.URL, bool) {
	parsed, err := url.Parse(uri)
	if err != nil {
		return nil, false
	}
	return parsed, true
}

func Base64Any(v any) []byte {
	switch value := v.(type) {
	case string:
		if data, err := base64.StdEncoding.DecodeString(value); err == nil {
			return data
		}
	}
	return nil
}

func RealmValue(export *Export, key string) any {
	if export == nil || export.Realm == nil {
		return nil
	}
	return export.Realm[key]
}

func RealmStr(export *Export, key string) string { return Str(export.Realm, key) }
func RealmBool(export *Export, key string) bool  { return Bool(export.Realm, key) }
func RealmInt(export *Export, key string) int    { return Int(export.Realm, key) }

func UsersCanEditAttributes(export *Export) bool {
	if export == nil || export.Realm == nil {
		return false
	}
	policy := ""
	providerSeen := false
	if components := Obj(export.Realm, "components"); components != nil {
		if providers, ok := components["org.keycloak.userprofile.UserProfileProvider"].([]any); ok && len(providers) > 0 {
			if provider, ok := providers[0].(map[string]any); ok {
				providerSeen = true
				configs, _ := provider["config"].(map[string]any)
				if raw, ok := configs["kc.user.profile.config"].([]any); ok && len(raw) > 0 {
					if rawStr, ok := raw[0].(string); ok {
						var decoded map[string]any
						if json.Unmarshal([]byte(rawStr), &decoded) == nil {
							policy, _ = decoded["unmanagedAttributePolicy"].(string)
						}
					}
				}
			}
		}
	}
	if providerSeen {
		// Keycloak 26+ defaults unmanagedAttributePolicy to DISABLED when the
		// field is omitted. Do not fall back to the legacy realm attribute here.
		if policy == "" {
			policy = "DISABLED"
		}
	} else {
		legacy := Attr(export.Realm, "userProfileEnabled", "false")
		return !strings.EqualFold(legacy, "true")
	}
	switch strings.ToUpper(policy) {
	case "DISABLED", "ADMIN_EDIT", "ADMIN_VIEW":
		return false
	default:
		return true
	}
}
