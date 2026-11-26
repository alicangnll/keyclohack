package checks

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// selfEnrollment is the opt-in self-registration exercise. It only runs with
// --self, creates one temporary user per realm when registration is enabled,
// tries to obtain that user's access token, and audits what the user can reach.
// It never changes existing users. Because --self is explicitly opt-in, it
// records the generated test account's username, e-mail, password and outcome
// so the operator can reproduce/log in to the disposable account.
type selfEnrollment struct{ module.Base }

func (m *selfEnrollment) Info() module.Info {
	return module.Info{
		ID:          "core-self-registration",
		Name:        "Self-registration can create an authenticated user",
		Description: "The realm exposes a usable self-registration form. With --self, keyclohack creates one uniquely named temporary account, attempts the normal registration/login flow, and inspects the resulting user token, its roles/scopes and user-level endpoints. This is a state-changing opt-in check; the generated username, e-mail, password and result are written to the console/report so the disposable account can be reproduced.",
		Severity:    model.Low,
		Category:    "auth",
		Tags:        []string{"keycloak", "registration", "self-service", "active", "authenticated"},
		Remediation: "Disable self-registration unless it is a business requirement. If it is required, add reCAPTCHA/email verification, restrict the default roles granted to new users, and do not expose administrative clients or APIs to self-registered accounts.",
		References: []string{
			"https://www.keycloak.org/docs/latest/server_admin/#_user-registration",
			"https://www.keycloak.org/docs/latest/server_admin/#_default_roles",
		},
		Source: "native",
	}
}

func (m *selfEnrollment) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil || tc.Options == nil || !tc.Options.SelfRegister {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	var findings []*model.Finding
	for _, realm := range realms {
		if tc.Target.Discovery(realm) == nil {
			continue
		}
		if len(ctxError(ctx)) > 0 {
			break
		}
		findings = append(findings, m.runRealm(ctx, tc, realm)...)
	}
	return findings, nil
}

func (m *selfEnrollment) runRealm(ctx context.Context, tc *module.Context, realm string) []*model.Finding {
	issuer := realmIssuer(tc.Target, realm)
	authEP := tc.Target.Endpoint(realm, "authorization")
	if authEP == "" {
		return nil
	}
	redirectURI := issuer + "/account/"
	query := url.Values{
		"client_id":     {"account"},
		"redirect_uri":  {redirectURI},
		"response_type": {"code"},
		"scope":         {"openid"},
	}
	regURL := tc.Target.RealmPath(realm, "protocol/openid-connect/registrations") + "?" + query.Encode()
	client := tc.Fork()
	if client == nil {
		client = tc.HTTP
	}
	form, page, cookies, err := selfFetchForm(ctx, client, regURL)
	if err != nil || form == nil {
		// Fallback: open the registration action through the authorization endpoint.
		query.Set("kc_action", "register")
		form, page, cookies, err = selfFetchForm(ctx, client, authEP+"?"+query.Encode())
	}
	if err != nil || form == nil {
		return nil
	}

	nonce := selfNonce()
	username := "kcwself" + nonce
	email := username + "@keyclohack.invalid"
	password := "Kcw!" + nonce + "aA1"
	fields := cloneValues(form.fields)
	fields.Set("firstName", "Keycloak")
	fields.Set("lastName", "Scanner")
	fields.Set("email", email)
	fields.Set("username", username)
	fields.Set("password", password)
	fields.Set("password-confirm", password)
	credentialPrefix := fmt.Sprintf("trying self registration: username=%q email=%q password=%q", username, email, password)
	credentialNames := fmt.Sprintf("first_name=%q last_name=%q", "Keycloak", "Scanner")

	action := form.action
	if action == "" {
		action = page.URL
	}
	postResp, err := client.PostForm(ctx, action, fields,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Cookie", cookies),
		httpclient.WithHeader("Referer", page.URL),
		httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
	if err != nil || postResp == nil {
		failure := tc.NewFinding(m.Info())
		failure.Realm = realm
		failure.Endpoint = regURL
		failure.Confidence = model.Firm
		reason := "registration request failed"
		if err != nil {
			reason += ": " + err.Error()
		}
		failure.Evidence = credentialPrefix + "; result=registration_request_failed reason=" + reason + "; " + credentialNames
		failure.Extracted = map[string]string{
			"self_username": username,
			"self_email":    email,
			"self_password": password,
			"self_result":   "registration_request_failed",
		}
		return []*model.Finding{failure}
	}
	location := postResp.Location()
	code := selfCodeFromLocation(location)
	accessToken := ""
	authNote := ""
	if code != "" {
		if token := selfExchangeCode(ctx, client, tc, realm, issuer, redirectURI, code); token != "" {
			accessToken = token
		} else {
			authNote = "registration succeeded but the authorization code could not be exchanged for a user token"
		}
	} else if postResp.Status >= 300 && postResp.Status < 400 {
		authNote = "registration submitted; server redirected without an authorization code (email verification or consent may be required)"
	}

	credentialResult := fmt.Sprintf("HTTP=%d; %s", postResp.Status, credentialNames)
	finding := tc.NewFinding(m.Info())
	finding.Realm = realm
	finding.Endpoint = regURL
	finding.Confidence = model.Firm
	finding.Evidence = credentialPrefix + "; " + credentialResult
	finding.Extracted = map[string]string{
		"self_username": username,
		"self_email":    email,
		"self_password": password,
		"self_result":   "registration_submitted",
	}
	if accessToken == "" {
		finding.Extracted["self_result"] = "registration_submitted_token_not_issued"
		finding.Evidence += "; result=registration_submitted_token_not_issued; token=not_issued"
		if authNote != "" {
			finding.Evidence += "; reason=" + authNote
		}
		return []*model.Finding{finding}
	}

	claims := selfJWTClaims(accessToken)
	roles := selfClaimList(claims, "realm_access", "roles")
	scopes := selfString(claims["scope"])
	audience := selfString(claims["aud"])
	userinfoStatus := selfBearerStatus(ctx, client, issuer+"/protocol/openid-connect/userinfo", accessToken)
	accountStatus := selfBearerStatus(ctx, client, issuer+"/account/", accessToken)
	adminStatus := selfBearerStatus(ctx, client, tc.Target.URL("/admin/realms"), accessToken)
	finding.Extracted["self_result"] = "token_issued"
	finding.Extracted["self_scopes"] = scopes
	finding.Extracted["self_roles"] = strings.Join(roles, ",")
	finding.Extracted["self_userinfo_status"] = fmt.Sprintf("%d", userinfoStatus)
	finding.Extracted["self_account_status"] = fmt.Sprintf("%d", accountStatus)
	finding.Extracted["self_admin_realms_status"] = fmt.Sprintf("%d", adminStatus)
	finding.Evidence += fmt.Sprintf("; result=authenticated; token=issued scopes=%q roles=%v userinfo=%d account=%d admin_realms=%d",
		scopes, roles, userinfoStatus, accountStatus, adminStatus)

	accessFinding := tc.NewFinding(m.Info())
	accessFinding.ID = m.Info().ID + "-user-access-" + realm
	accessFinding.Realm = realm
	accessFinding.Endpoint = issuer + "/protocol/openid-connect/userinfo"
	accessFinding.Severity = model.Info
	accessFinding.Name = "Self-registered user token scope and role enumeration"
	accessFinding.Confidence = model.Firm
	accessFinding.Evidence = fmt.Sprintf("user=%q scopes=%q realm_roles=%v audience=%q userinfo_http=%d account_http=%d", username, scopes, roles, audience, userinfoStatus, accountStatus)

	findings := []*model.Finding{finding, accessFinding}
	selfCtx := *tc
	selfCtx.HTTP = client
	if forged, err := (&jwtSelfTest{}).runWithToken(ctx, &selfCtx, accessToken); err == nil {
		findings = append(findings, forged...)
	}
	if adminStatus == 200 {
		adminFinding := tc.NewFinding(m.Info())
		adminFinding.ID = m.Info().ID + "-admin-api-" + realm
		adminFinding.Realm = realm
		adminFinding.Endpoint = tc.Target.URL("/admin/realms")
		adminFinding.Severity = model.High
		adminFinding.Name = "Self-registered user can access the Keycloak admin API"
		adminFinding.Confidence = model.Certain
		adminFinding.Evidence = fmt.Sprintf("self-created user %q received an access token accepted by GET /admin/realms (HTTP 200)", username)
		findings = append(findings, adminFinding)
	}
	return findings
}

type selfForm struct {
	action string
	fields url.Values
}

func selfFetchForm(ctx context.Context, client *httpclient.Client, rawURL string) (*selfForm, *httpclient.Response, string, error) {
	cookies := ""
	for hop := 0; hop < 3; hop++ {
		resp, err := client.Get(ctx, rawURL,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(false),
			httpclient.WithHeader("Cookie", cookies),
			httpclient.WithHeader("Accept", "text/html,application/xhtml+xml"))
		if err != nil {
			return nil, nil, cookies, err
		}
		cookies = selfMergeCookies(cookies, resp)
		if resp.Status >= 300 && resp.Status < 400 {
			next := resp.Location()
			if next == "" {
				return nil, resp, cookies, nil
			}
			rawURL = next
			continue
		}
		if resp.Status != 200 {
			return nil, resp, cookies, nil
		}
		form := selfParseForm(resp.Text(), resp.URL)
		return form, resp, cookies, nil
	}
	return nil, nil, cookies, nil
}

func selfParseForm(page, pageURL string) *selfForm {
	lower := strings.ToLower(page)
	search := 0
	for {
		start := strings.Index(lower[search:], "<form")
		if start < 0 {
			return nil
		}
		start += search
		tagEnd := strings.Index(lower[start:], ">")
		if tagEnd < 0 {
			return nil
		}
		tagEnd += start
		tag := page[start : tagEnd+1]
		bodyStart := tagEnd + 1
		bodyEnd := strings.Index(lower[bodyStart:], "</form>")
		if bodyEnd < 0 {
			return nil
		}
		bodyEnd += bodyStart
		body := page[bodyStart:bodyEnd]
		if !strings.Contains(strings.ToLower(body), "password-confirm") {
			search = bodyEnd + len("</form>")
			continue
		}
		attrs := selfAttrs(tag)
		action := attrs["action"]
		base, _ := url.Parse(pageURL)
		if action != "" {
			if ref, err := url.Parse(action); err == nil && base != nil {
				action = base.ResolveReference(ref).String()
			}
		}
		fields := url.Values{}
		for _, input := range selfInputs(body) {
			name := input["name"]
			if name == "" {
				continue
			}
			fields.Set(name, input["value"])
		}
		if action == "" && base != nil {
			action = base.String()
		}
		return &selfForm{action: action, fields: fields}
	}
}

func selfInputs(body string) []map[string]string {
	lower := strings.ToLower(body)
	var out []map[string]string
	for offset := 0; ; {
		start := strings.Index(lower[offset:], "<input")
		if start < 0 {
			break
		}
		start += offset
		end := strings.Index(lower[start:], ">")
		if end < 0 {
			break
		}
		end += start
		attrs := selfAttrs(body[start : end+1])
		if strings.EqualFold(attrs["type"], "hidden") {
			out = append(out, attrs)
		}
		offset = end + 1
	}
	return out
}

func selfAttrs(tag string) map[string]string {
	out := map[string]string{}
	isSpace := func(c byte) bool {
		return c == ' ' || c == '\t' || c == '\r' || c == '\n'
	}
	i := 0
	for i < len(tag) && isSpace(tag[i]) {
		i++
	}
	if i < len(tag) && tag[i] == '<' {
		i++
	}
	// Skip the tag name.
	for i < len(tag) && !isSpace(tag[i]) && tag[i] != '>' {
		i++
	}
	for i < len(tag) {
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || tag[i] == '>' || tag[i] == '/' {
			break
		}
		start := i
		for i < len(tag) && !isSpace(tag[i]) && tag[i] != '=' && tag[i] != '>' {
			i++
		}
		name := strings.ToLower(tag[start:i])
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		if name == "" || i >= len(tag) || tag[i] != '=' {
			continue
		}
		i++
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		if i >= len(tag) {
			break
		}
		var value string
		if tag[i] == '"' || tag[i] == '\'' {
			quote := tag[i]
			i++
			start = i
			for i < len(tag) && tag[i] != quote {
				i++
			}
			value = tag[start:i]
			if i < len(tag) {
				i++
			}
		} else {
			start = i
			for i < len(tag) && !isSpace(tag[i]) && tag[i] != '>' {
				i++
			}
			value = tag[start:i]
		}
		out[name] = htmlUnescape(value)
	}
	return out
}

func selfMergeCookies(existing string, resp *httpclient.Response) string {
	if resp == nil || resp.Header == nil {
		return existing
	}
	values := map[string]string{}
	for _, part := range strings.Split(existing, ";") {
		part = strings.TrimSpace(part)
		if idx := strings.Index(part, "="); idx > 0 {
			values[part[:idx]] = part[idx+1:]
		}
	}
	for _, header := range resp.Header.Values("Set-Cookie") {
		pair := strings.SplitN(header, ";", 2)[0]
		if idx := strings.Index(pair, "="); idx > 0 {
			values[pair[:idx]] = pair[idx+1:]
		}
	}
	parts := make([]string, 0, len(values))
	for name, value := range values {
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, "; ")
}

func selfCodeFromLocation(location string) string {
	if location == "" {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	return u.Query().Get("code")
}

func selfExchangeCode(ctx context.Context, client *httpclient.Client, tc *module.Context, realm, issuer, redirectURI, code string) string {
	tokenURL := tc.Target.Endpoint(realm, "token")
	if tokenURL == "" {
		return ""
	}
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"client_id":    {"account"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	resp, err := client.PostForm(ctx, tokenURL, form,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != 200 {
		return ""
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(resp.Body, &token) != nil {
		return ""
	}
	return strings.TrimSpace(token.AccessToken)
}

func selfJWTClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	return claims
}

func selfClaimList(claims map[string]any, object, key string) []string {
	obj, _ := claims[object].(map[string]any)
	if obj == nil {
		return nil
	}
	raw, _ := obj[key].([]any)
	out := make([]string, 0, len(raw))
	for _, value := range raw {
		if text, ok := value.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func selfString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func selfBearerStatus(ctx context.Context, client *httpclient.Client, endpoint, token string) int {
	if endpoint == "" {
		return 0
	}
	resp, err := client.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+token),
		httpclient.WithHeader("Accept", "application/json,text/html"))
	if err != nil || resp == nil {
		return 0
	}
	return resp.Status
}

func selfNonce() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

func cloneValues(in url.Values) url.Values {
	out := url.Values{}
	for key, values := range in {
		out[key] = append([]string(nil), values...)
	}
	return out
}

func ctxError(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if err := ctx.Err(); err != nil {
		return err.Error()
	}
	return ""
}

func htmlUnescape(value string) string {
	replacer := strings.NewReplacer("&amp;", "&", "&#64;", "@", "&#x40;", "@", "&quot;", "\"", "&#39;", "'", "&lt;", "<", "&gt;", ">")
	return replacer.Replace(value)
}
