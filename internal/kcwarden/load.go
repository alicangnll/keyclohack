package kcwarden

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
)

// LoadFile parses a Keycloak realm export JSON file.
func LoadFile(path string) (*Export, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadBytes(data)
}

// LoadBytes parses a Keycloak realm export JSON document.
func LoadBytes(data []byte) (*Export, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse realm export: %w", err)
	}
	return exportFromMap(raw), nil
}

func exportFromMap(raw map[string]any) *Export {
	export := &Export{Raw: raw, Realm: raw}
	export.Clients = Objs(raw, "clients")
	export.ClientScopes = Objs(raw, "clientScopes")
	export.IdentityProviders = Objs(raw, "identityProviders")
	export.IdentityProviderMappers = Objs(raw, "identityProviderMappers")
	export.Groups = Objs(raw, "groups")
	export.Users = Objs(raw, "users")
	if roles := Obj(raw, "roles"); roles != nil {
		export.RealmRoles = Objs(roles, "realm")
		export.ClientRoles = map[string][]map[string]any{}
		if clients, ok := roles["client"].(map[string]any); ok {
			for name, value := range clients {
				if list, ok := value.([]any); ok {
					for _, item := range list {
						if obj, ok := item.(map[string]any); ok {
							export.ClientRoles[name] = append(export.ClientRoles[name], obj)
						}
					}
				}
			}
		}
	}
	return export
}

// Bytes serializes the export, optionally adding fetched users.
func (e *Export) Bytes(includeUsers bool) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("nil export")
	}
	raw := e.Raw
	if raw == nil {
		raw = map[string]any{}
	}
	if includeUsers && len(e.Users) > 0 {
		raw = map[string]any{}
		for key, value := range e.Raw {
			raw[key] = value
		}
		raw["users"] = e.Users
	}
	return json.MarshalIndent(raw, "", "  ")
}

// Fetch downloads a realm export using the Keycloak partial-export endpoint.
// baseURL is the Keycloak base URL including any context path; token is an
// admin access token.
func Fetch(ctx context.Context, hc *httpclient.Client, baseURL, token, realm string) (*Export, error) {
	if hc == nil {
		return nil, fmt.Errorf("kcwarden: nil http client")
	}
	realm = strings.TrimSpace(realm)
	if realm == "" {
		realm = "master"
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/admin/realms/" + url.PathEscape(realm) +
		"/partial-export?exportClients=true&exportGroupsAndRoles=true"
	resp, err := hc.Post(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+strings.TrimSpace(token)),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil {
		return nil, fmt.Errorf("partial-export request: %w", err)
	}
	if resp == nil || resp.Status != 200 {
		status := 0
		if resp != nil {
			status = resp.Status
		}
		return nil, fmt.Errorf("partial-export returned HTTP %d", status)
	}
	return LoadBytes(resp.Body)
}

// FetchUsers downloads users and appends them to the export. It is optional
// and mainly used by service-account monitors. Failure is non-fatal.
func FetchUsers(ctx context.Context, hc *httpclient.Client, baseURL, token, realm string, export *Export) {
	if hc == nil || export == nil || strings.TrimSpace(token) == "" {
		return
	}
	if realm == "" {
		realm = RealmName(export)
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/admin/realms/" + url.PathEscape(realm) + "/users?first=0&max=500&briefRepresentation=false"
	resp, err := hc.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+strings.TrimSpace(token)),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != 200 {
		return
	}
	var users []map[string]any
	if json.Unmarshal(resp.Body, &users) == nil {
		export.Users = append(export.Users, users...)
	}
}
