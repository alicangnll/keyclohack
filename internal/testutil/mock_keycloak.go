// Package testutil provides a minimal fake Keycloak server for tests.
package testutil

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

// KeycloakMock is a minimal Keycloak-like HTTP server used by tests.
type KeycloakMock struct {
	*httptest.Server
	// Version is what /admin/serverinfo reports.
	Version string
	// AdminToken is the bearer token accepted by the admin API.
	AdminToken string
	// OpenRegistrationRealms lists realms with self-registration enabled.
	OpenRegistrationRealms map[string]bool
}

// NewKeycloakMock starts a fake Keycloak server.
func NewKeycloakMock() *KeycloakMock {
	m := &KeycloakMock{
		Version:                "26.3.1",
		AdminToken:             "test-admin-token",
		OpenRegistrationRealms: map[string]bool{"demo": true},
	}
	m.Server = httptest.NewServer(http.HandlerFunc(m.handle))
	return m
}

func (m *KeycloakMock) base() string { return m.URL }

func (m *KeycloakMock) discovery(realm string) []byte {
	base := m.base()
	doc := map[string]any{
		"issuer":                                base + "/realms/" + realm,
		"authorization_endpoint":                base + "/realms/" + realm + "/protocol/openid-connect/auth",
		"token_endpoint":                        base + "/realms/" + realm + "/protocol/openid-connect/token",
		"userinfo_endpoint":                     base + "/realms/" + realm + "/protocol/openid-connect/userinfo",
		"end_session_endpoint":                  base + "/realms/" + realm + "/protocol/openid-connect/logout",
		"registration_endpoint":                 base + "/realms/" + realm + "/clients-registrations/openid-connect",
		"jwks_uri":                              base + "/realms/" + realm + "/protocol/openid-connect/certs",
		"scopes_supported":                      []string{"openid", "profile", "email", "account", "web-origins"},
		"response_types_supported":              []string{"code", "none", "id_token", "token"},
		"grant_types_supported":                 []string{"authorization_code", "implicit", "refresh_token", "password"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"},
		"code_challenge_methods_supported":      []string{"plain", "S256"},
	}
	data, _ := json.Marshal(doc)
	return data
}

func (m *KeycloakMock) handle(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasSuffix(path, "/.well-known/openid-configuration") {
		realm := realmFromPath(path)
		if realm != "master" && realm != "demo" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(m.discovery(realm))
		return
	}
	if strings.HasSuffix(path, "/protocol/openid-connect/token") {
		m.handleToken(w, r)
		return
	}
	if strings.HasSuffix(path, "/protocol/openid-connect/registrations") {
		realm := realmFromPath(path)
		if m.OpenRegistrationRealms[realm] {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(registrationPage))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(loginPage))
		return
	}
	if strings.HasSuffix(path, "/protocol/openid-connect/auth") {
		m.handleAuth(w, r)
		return
	}
	if strings.HasSuffix(path, "/protocol/openid-connect/logout") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(logoutPage))
		return
	}
	if strings.Contains(path, "/login-actions/reset-credentials") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(resetPage))
		return
	}
	if strings.HasSuffix(path, "/admin/serverinfo") {
		if r.Header.Get("Authorization") != "Bearer "+m.AdminToken {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("{\"error\":\"HTTP 401 Unauthorized\"}"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "{\"systemInfo\":{\"version\":%q,\"serverTime\":\"now\",\"uptime\":\"1 minute\"}}", m.Version)
		return
	}
	if strings.Contains(path, "/admin/") && strings.HasSuffix(path, "/console/") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(adminConsolePage))
		return
	}
	http.NotFound(w, r)
}

var mockKnownClients = map[string]bool{
	"account": true, "account-console": true, "admin-cli": true,
	"security-admin-console": true, "broker": true, "realm-management": true,
	"master-realm": true, "direct-grant": true, "maistro_ui": true,
}

func (m *KeycloakMock) handleAuth(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	if clientID == "" || !mockKnownClients[clientID] {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(errorPage("Client not found")))
		return
	}
	if redirectURI != "" && !strings.HasPrefix(redirectURI, m.base()+"/realms/") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(errorPage("Invalid parameter: redirect_uri")))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "frame-src 'self'; frame-ancestors 'self'; object-src 'none';")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if q.Get("kc_action") == "register" && m.OpenRegistrationRealms[realmFromPath(r.URL.Path)] {
		_, _ = w.Write([]byte(registrationPage))
		return
	}
	_, _ = w.Write([]byte(loginPage))
}

func (m *KeycloakMock) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	clientID := r.Form.Get("client_id")
	username := r.Form.Get("username")
	password := r.Form.Get("password")
	grantType := r.Form.Get("grant_type")
	w.Header().Set("Content-Type", "application/json")
	if grantType == "authorization_code" {
		switch clientID {
		case "account", "admin-cli", "security-admin-console", "account-console", "maistro_ui":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("{\"error\":\"invalid_grant\",\"error_description\":\"Code not valid\"}"))
		case "broker", "realm-management", "master-realm":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("{\"error\":\"unauthorized_client\",\"error_description\":\"Client secret not provided in request\"}"))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("{\"error\":\"invalid_client\",\"error_description\":\"Invalid client or Invalid client credentials\"}"))
		}
		return
	}
	switch clientID {
	case "admin-cli":
		if username == "admin" && password == "admin" {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "{\"access_token\":%q,\"expires_in\":300,\"refresh_token\":\"refresh\",\"token_type\":\"Bearer\"}", m.AdminToken)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("{\"error\":\"invalid_grant\",\"error_description\":\"Invalid user credentials\"}"))
	case "account", "account-console", "security-admin-console":
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("{\"error\":\"unauthorized_client\",\"error_description\":\"Client not allowed for direct access grants\"}"))
	default:
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("{\"error\":\"invalid_client\",\"error_description\":\"Invalid client or Invalid client credentials\"}"))
	}
}

func realmFromPath(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) >= 2 && parts[0] == "realms" {
		if decoded, err := url.PathUnescape(parts[1]); err == nil {
			return decoded
		}
		return parts[1]
	}
	return ""
}

const loginPage = `<!doctype html><html><head><title>Sign in to Keycloak</title></head>
<body><div id="kc-header-wrapper">Keycloak</div>
<form action="/realms/master/login-actions/authenticate?session_code=abc" method="post">
<input name="username" type="text"><input name="password" type="password">
</form></body></html>`

const registrationPage = `<!doctype html><html><body><div id="kc-registration-container">
<form action="/realms/demo/login-actions/registration" method="post">
<input name="firstName"><input name="email"><input name="password">
<input name="password-confirm" type="password">
</form><div id="registration-container">Register</div></div></body></html>`

const resetPage = `<!doctype html><html><body><h1>Forgot Your Password?</h1>
<form action="/realms/master/login-actions/reset-credentials" method="post">
<input name="email" type="text"></form></body></html>`

const adminConsolePage = `<!doctype html><html><head><title>Keycloak Administration Console</title></head>
<body><link href="/resources/hash/admin/keycloak.v2/favicon.svg"><div id="app"></div></body></html>`

const logoutPage = `<!doctype html><html><body>Do you want to log out?</body></html>`

func errorPage(msg string) string {
	return `<!doctype html><html><body><h1>We are sorry...</h1><p>` + msg + `</p></body></html>`
}
