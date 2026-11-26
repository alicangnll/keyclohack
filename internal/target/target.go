// Package target models a Keycloak deployment and its discovered context.
package target

import (
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/progress"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

// OIDCConfig is a realm's OpenID Connect discovery document.
type OIDCConfig struct {
	Issuer                             string         `json:"issuer"`
	AuthorizationEndpoint              string         `json:"authorization_endpoint"`
	TokenEndpoint                      string         `json:"token_endpoint"`
	UserinfoEndpoint                   string         `json:"userinfo_endpoint"`
	EndSessionEndpoint                 string         `json:"end_session_endpoint"`
	RegistrationEndpoint               string         `json:"registration_endpoint"`
	IntrospectionEndpoint              string         `json:"introspection_endpoint"`
	RevocationEndpoint                 string         `json:"revocation_endpoint"`
	DeviceAuthorizationEndpoint        string         `json:"device_authorization_endpoint"`
	PushedAuthorizationRequestEndpoint string         `json:"pushed_authorization_request_endpoint"`
	BackchannelAuthenticationEndpoint  string         `json:"backchannel_authentication_endpoint"`
	JWKSURI                            string         `json:"jwks_uri"`
	ScopesSupported                    []string       `json:"scopes_supported"`
	ClaimsSupported                    []string       `json:"claims_supported"`
	ResponseTypesSupported             []string       `json:"response_types_supported"`
	ResponseModesSupported             []string       `json:"response_modes_supported"`
	GrantTypesSupported                []string       `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported  []string       `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported      []string       `json:"code_challenge_methods_supported"`
	RequestParameterSupported          bool           `json:"request_parameter_supported"`
	RequestURIParameterSupported       bool           `json:"request_uri_parameter_supported"`
	RequireRequestURIRegistration      bool           `json:"require_request_uri_registration"`
	RequirePushedAuthorizationRequests bool           `json:"require_pushed_authorization_requests"`
	AuthorizationResponseISSParam      bool           `json:"authorization_response_iss_parameter_supported"`
	Raw                                map[string]any `json:"-"`
}

// Endpoint returns one endpoint URL by short name.
func (c *OIDCConfig) Endpoint(key string) string {
	if c == nil {
		return ""
	}
	switch strings.ToLower(key) {
	case "issuer":
		return c.Issuer
	case "authorization", "authorization_endpoint", "auth":
		return c.AuthorizationEndpoint
	case "token", "token_endpoint":
		return c.TokenEndpoint
	case "userinfo", "userinfo_endpoint":
		return c.UserinfoEndpoint
	case "end_session", "end_session_endpoint", "logout":
		return c.EndSessionEndpoint
	case "registration", "registration_endpoint":
		return c.RegistrationEndpoint
	case "introspection", "introspection_endpoint":
		return c.IntrospectionEndpoint
	case "revocation", "revocation_endpoint":
		return c.RevocationEndpoint
	case "device_authorization", "device_authorization_endpoint":
		return c.DeviceAuthorizationEndpoint
	case "pushed_authorization_request", "par":
		return c.PushedAuthorizationRequestEndpoint
	case "backchannel_authentication", "ciba":
		return c.BackchannelAuthenticationEndpoint
	case "jwks", "jwks_uri":
		return c.JWKSURI
	}
	return ""
}

// standardPaths maps endpoint keys to default realm-relative paths.
var standardPaths = map[string]string{
	"authorization": "protocol/openid-connect/auth",
	"token":         "protocol/openid-connect/token",
	"logout":        "protocol/openid-connect/logout",
	"userinfo":      "protocol/openid-connect/userinfo",
	"oob":           "protocol/openid-connect/oauth/oob",
	"registration":  "clients-registrations/default",
	"ciba":          "protocol/openid-connect/ext/ciba/auth",
	"registrations": "clients-registrations/openid-connect",
	"account":       "account/",
	"admin_console": "/admin/console/",
}

// Target is a Keycloak instance with discovery state shared by all modules.
type Target struct {
	InputURL      string
	BaseURL       string // origin + context path, e.g. https://host/auth
	AuthPrefix    string // "/auth" when a legacy prefix was detected
	Realm         string // primary realm under test
	Realms        []string
	Clients       []string
	Version       *version.Version
	VersionSource string
	VersionHint   string
	AdminToken    string
	UserToken     string
	UserClientID  string
	Authenticated bool
	HTTP          *httpclient.Client
	Log           *slog.Logger

	mu        sync.RWMutex
	discovery map[string]*OIDCConfig
	metadata  map[string]string
	progress  *progress.Tracker
}

// New normalizes a user supplied target URL.
func New(input string, client *httpclient.Client, log *slog.Logger) (*Target, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return nil, fmt.Errorf("empty target url")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid target url %q: %w", input, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q in target url", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("target url %q has no host", input)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	base := u.Scheme + "://" + u.Host + u.Path
	t := &Target{
		InputURL:  input,
		BaseURL:   base,
		Realm:     "master",
		HTTP:      client,
		Log:       log,
		discovery: map[string]*OIDCConfig{},
		metadata:  map[string]string{},
	}
	if u.Path == "/auth" {
		t.AuthPrefix = "/auth"
	}
	return t, nil
}

// URL joins a path onto the target base URL.
func (t *Target) URL(p string) string {
	if p == "" {
		return t.BaseURL
	}
	return strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(p, "/")
}

// RealmPath builds a realm-scoped path under the context path.
func (t *Target) RealmPath(realm, suffix string) string {
	return t.URL("/realms/" + url.PathEscape(realm) + "/" + strings.TrimLeft(suffix, "/"))
}

// WellKnownURL returns the OIDC discovery URL of a realm.
func (t *Target) WellKnownURL(realm string) string {
	return t.RealmPath(realm, ".well-known/openid-configuration")
}

// OAuthMetadataURL returns the RFC 8414 authorization-server metadata URL of a
// realm. Keycloak serves it under the realm's .well-known path.
func (t *Target) OAuthMetadataURL(realm string) string {
	return t.RealmPath(realm, ".well-known/oauth-authorization-server")
}

// WebFingerURL returns the WebFinger endpoint used for email/account discovery.
func (t *Target) WebFingerURL() string {
	return t.URL("/.well-known/webfinger")
}

// AdminConsoleURL returns the admin console URL.
func (t *Target) AdminConsoleURL() string {
	return t.URL("/admin/" + url.PathEscape(t.Realm) + "/console/")
}

// ServerInfoURL returns the admin serverinfo URL.
func (t *Target) ServerInfoURL() string {
	return t.URL("/admin/serverinfo")
}

// AccountURL returns the account console URL for a realm.
func (t *Target) AccountURL(realm string) string { return t.RealmPath(realm, "account/") }

// Endpoint returns a realm endpoint, preferring the discovery document.
func (t *Target) Endpoint(realm, key string) string {
	if cfg := t.Discovery(realm); cfg != nil {
		if ep := cfg.Endpoint(key); ep != "" {
			return ep
		}
	}
	if p, ok := standardPaths[strings.ToLower(key)]; ok {
		if strings.HasPrefix(p, "/") {
			return t.URL(strings.TrimPrefix(p, "/"))
		}
		return t.RealmPath(realm, p)
	}
	return ""
}

// Discovery returns the cached discovery document for a realm.
func (t *Target) Discovery(realm string) *OIDCConfig {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.discovery[realm]
}

// SetDiscovery stores a realm's discovery document and registers endpoints.
func (t *Target) SetDiscovery(realm string, cfg *OIDCConfig) {
	if cfg == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.discovery[realm] = cfg
}

// AddRealm registers a discovered realm.
func (t *Target) AddRealm(realm string) bool {
	realm = strings.TrimSpace(realm)
	if realm == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.Realms {
		if r == realm {
			return false
		}
	}
	t.Realms = append(t.Realms, realm)
	return true
}

// AddClient registers a discovered OIDC client id.
func (t *Target) AddClient(clientID string) bool {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.Clients {
		if c == clientID {
			return false
		}
	}
	t.Clients = append(t.Clients, clientID)
	return true
}

// SetVersion records a detected Keycloak version.
func (t *Target) SetVersion(v *version.Version, source string) {
	if v == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Version = v
	t.VersionSource = source
}

// VersionString returns the raw detected version or "".
func (t *Target) VersionString() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.Version == nil {
		return ""
	}
	return t.Version.String()
}

// SetProgress attaches a live progress tracker to this target.
func (t *Target) SetProgress(p *progress.Tracker) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.progress = p
}

// Progress returns the attached progress tracker (nil when disabled).
func (t *Target) Progress() *progress.Tracker {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.progress
}

// SetMetadata stores a free-form scan fact shared between modules.
func (t *Target) SetMetadata(key, value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.metadata[key] = value
}

// Metadata returns a stored scan fact.
func (t *Target) Metadata(key string) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.metadata[key]
}

// RealmsOrPrimary returns all known realms, or the primary realm.
func (t *Target) RealmsOrPrimary() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.Realms) > 0 {
		out := make([]string, len(t.Realms))
		copy(out, t.Realms)
		return out
	}
	return []string{t.Realm}
}

// Info converts the target to report metadata.
func (t *Target) Info() model.TargetInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	info := model.TargetInfo{
		URL:           t.InputURL,
		BaseURL:       t.BaseURL,
		AuthPrefix:    t.AuthPrefix,
		Realm:         t.Realm,
		Realms:        append([]string(nil), t.Realms...),
		Clients:       append([]string(nil), t.Clients...),
		Authenticated: t.Authenticated,
		VersionSource: t.VersionSource,
		VersionHint:   t.VersionHint,
		Server:        t.metadata["server_header"],
	}
	if t.Version != nil {
		info.Version = t.Version.String()
	}
	return info
}
