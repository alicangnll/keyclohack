package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

const samlBrokerTestAdminToken = "saml-broker-test-admin-token-8f3a"

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

func samlBrokerTestCertificate(t *testing.T, commonName string, notBefore, notAfter time.Time, rsaBits int) string {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	var der []byte
	var err error
	if rsaBits > 0 {
		key, keyErr := rsa.GenerateKey(rand.Reader, rsaBits)
		if keyErr != nil {
			t.Fatalf("generate RSA test key: %v", keyErr)
		}
		der, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	} else {
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatalf("generate EC test key: %v", keyErr)
		}
		der, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	}
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func samlBrokerTestPEM(t *testing.T, certificate string) string {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		t.Fatalf("decode test certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type samlBrokerRequestEntry struct {
	method  string
	path    string
	query   string
	bodyLen int
}

type samlBrokerRequestLog struct {
	mu      sync.Mutex
	entries []samlBrokerRequestEntry
}

func (l *samlBrokerRequestLog) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, samlBrokerRequestEntry{
		method:  r.Method,
		path:    r.URL.Path,
		query:   r.URL.RawQuery,
		bodyLen: len(body),
	})
}

func (l *samlBrokerRequestLog) snapshot() []samlBrokerRequestEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]samlBrokerRequestEntry(nil), l.entries...)
}

// samlBrokerAssertReadOnly verifies the module's safety envelope: every request
// must be a plain GET without a request body.
func samlBrokerAssertReadOnly(t *testing.T, log *samlBrokerRequestLog) []samlBrokerRequestEntry {
	t.Helper()
	entries := log.snapshot()
	if len(entries) == 0 {
		t.Fatal("expected at least one HTTP request")
	}
	for _, entry := range entries {
		if entry.method != http.MethodGet {
			t.Fatalf("non-GET request observed: %s %s", entry.method, entry.path)
		}
		if entry.bodyLen != 0 {
			t.Fatalf("request body sent on %s %s (%d bytes)", entry.method, entry.path, entry.bodyLen)
		}
	}
	return entries
}

func samlBrokerIndexFindings(t *testing.T, findings []*model.Finding) map[string]*model.Finding {
	t.Helper()
	byName := map[string]*model.Finding{}
	ids := map[string]struct{}{}
	for _, finding := range findings {
		if finding == nil {
			t.Fatal("nil finding returned by module")
		}
		if finding.Module != samlBrokerModuleID {
			t.Fatalf("finding %q has module %q, want %q", finding.Name, finding.Module, samlBrokerModuleID)
		}
		if finding.Category != "misconfig" {
			t.Fatalf("finding %q has category %q, want misconfig", finding.Name, finding.Category)
		}
		if finding.Severity > model.Medium {
			t.Fatalf("finding above the conservative medium ceiling: %s (%s)", finding.Name, finding.Severity)
		}
		if len(finding.CVEs) != 0 {
			t.Fatalf("hardening finding must not claim CVEs: %s -> %v", finding.Name, finding.CVEs)
		}
		if strings.TrimSpace(finding.Impact) == "" || strings.TrimSpace(finding.ID) == "" || strings.TrimSpace(finding.Name) == "" {
			t.Fatalf("finding missing required metadata: %+v", finding)
		}
		switch finding.Confidence {
		case model.Certain, model.Firm, model.Tentative:
		default:
			t.Fatalf("finding %q has invalid confidence %q", finding.Name, finding.Confidence)
		}
		if _, ok := ids[finding.ID]; ok {
			t.Fatalf("duplicate finding id %q", finding.ID)
		}
		ids[finding.ID] = struct{}{}
		byName[finding.Name] = finding
	}
	return byName
}

func samlBrokerRequireFindings(t *testing.T, byName map[string]*model.Finding, names ...string) {
	t.Helper()
	var missing []string
	for _, name := range names {
		if _, ok := byName[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		var have []string
		for name := range byName {
			have = append(have, name)
		}
		t.Fatalf("missing findings %v; got %v", missing, have)
	}
}

func samlBrokerAssertNoTokenLeak(t *testing.T, findings []*model.Finding, token string) {
	t.Helper()
	if token == "" {
		return
	}
	for _, finding := range findings {
		fields := []string{
			finding.ID, finding.Name, finding.Description, finding.Remediation,
			finding.Impact, finding.Evidence, finding.Endpoint, finding.Realm,
			finding.Module, finding.Category, strings.Join(finding.Tags, " "),
			strings.Join(finding.References, " "), strings.Join(finding.CVEs, " "),
		}
		for key, value := range finding.Extracted {
			fields = append(fields, key+"="+value)
		}
		if finding.Request != nil {
			fields = append(fields, finding.Request.Method, finding.Request.URL, finding.Request.Body)
			for key, value := range finding.Request.Headers {
				fields = append(fields, key, value)
			}
		}
		if finding.Response != nil {
			fields = append(fields, finding.Response.URL, finding.Response.Body)
			for key, value := range finding.Response.Headers {
				fields = append(fields, key, value)
			}
		}
		if strings.Contains(strings.Join(fields, "\n"), token) {
			t.Fatalf("admin token leaked into finding %q", finding.Name)
		}
	}
}

func samlBrokerRun(t *testing.T, tc *module.Context) []*model.Finding {
	t.Helper()
	findings, err := (&samlBrokerHardening{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return findings
}

// ---------------------------------------------------------------------------
// Metadata fixtures
// ---------------------------------------------------------------------------

func TestSAMLBrokerHardeningPublicMetadata(t *testing.T) {
	now := time.Now()
	expired := samlBrokerTestCertificate(t, "expired-idp", now.Add(-5*365*24*time.Hour), now.Add(-24*time.Hour), 0)
	valid := samlBrokerTestCertificate(t, "valid-idp", now.Add(-24*time.Hour), now.Add(365*24*time.Hour), 0)

	metadata := `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="http://idp.example.com">
  <md:IDPSSODescriptor WantAuthnRequestsSigned="false">
    <ds:Signature>
      <ds:SignedInfo>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
      </ds:SignedInfo>
    </ds:Signature>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + expired + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + valid + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + expired + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example.com/saml/sso"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example.com/saml/slo"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`

	var log samlBrokerRequestLog
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		if r.URL.Path == "/realms/master/protocol/saml/descriptor" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(metadata))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	findings := samlBrokerRun(t, tc)
	byName := samlBrokerIndexFindings(t, findings)
	samlBrokerRequireFindings(t, byName,
		"SAML signing certificate is expired",
		"SAML IdP metadata publishes multiple signing certificates",
		"SAML IdP metadata repeats the same signing certificate",
		"SAML metadata advertises SHA-1 signature or digest algorithms",
		"SAML single sign-on endpoint uses plaintext HTTP",
		"SAML single logout endpoint uses plaintext HTTP",
		"SAML IdP descriptor does not require signed authentication requests",
		"SAML entity ID uses plaintext HTTP",
		"SAML entity ID host does not match the deployment host",
	)
	if byName["SAML signing certificate is expired"].Severity != model.Low {
		t.Fatalf("expired certificate severity = %s, want low", byName["SAML signing certificate is expired"].Severity)
	}
	for _, finding := range findings {
		if finding.Realm != "master" {
			t.Fatalf("finding %q has realm %q, want master", finding.Name, finding.Realm)
		}
	}
	samlBrokerAssertReadOnly(t, &log)
	samlBrokerAssertNoTokenLeak(t, findings, samlBrokerTestAdminToken)
}

func TestSAMLBrokerHardeningUnsignedSPMetadata(t *testing.T) {
	spMetadata := `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://sp.example.com/saml/acs"/>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://other.example.com/saml/acs"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>`

	var log samlBrokerRequestLog
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		if r.URL.Path == "/realms/master/protocol/saml/descriptor" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(spMetadata))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	findings := samlBrokerRun(t, tc)
	byName := samlBrokerIndexFindings(t, findings)
	samlBrokerRequireFindings(t, byName,
		"SAML SP descriptor does not advertise signed authentication requests",
		"SAML metadata is not XML-signed",
		"SAML SP metadata publishes no signing certificate",
		"SAML assertion consumer service uses plaintext HTTP",
		"SAML ACS endpoint host does not match the entity ID host",
	)
	samlBrokerAssertReadOnly(t, &log)

	weakKeyMetadata := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://weak.example.com">
  <md:SPSSODescriptor AuthnRequestsSigned="false">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + samlBrokerTestCertificate(t, "weak-cert", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), 1024) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:AssertionConsumerService Location="https://weak.example.com/acs"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>`
	var weakLog samlBrokerRequestLog
	weakServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		weakLog.record(r)
		if r.URL.Path == "/realms/master/protocol/saml/descriptor" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(weakKeyMetadata))
			return
		}
		http.NotFound(w, r)
	}))
	defer weakServer.Close()
	weakFindings := samlBrokerRun(t, testChecksContext(t, weakServer.URL))
	weakByName := samlBrokerIndexFindings(t, weakFindings)
	samlBrokerRequireFindings(t, weakByName,
		"SAML SP descriptor does not sign authentication requests",
		"SAML signing certificate uses a weak RSA key",
	)
	samlBrokerAssertReadOnly(t, &weakLog)
}

// ---------------------------------------------------------------------------
// Admin REST fixtures
// ---------------------------------------------------------------------------

func samlBrokerAdminFixture(t *testing.T) ([]byte, []byte) {
	t.Helper()
	now := time.Now()
	expired := samlBrokerTestCertificate(t, "expired-broker", now.Add(-5*365*24*time.Hour), now.Add(-24*time.Hour), 0)
	expiredPEM := samlBrokerTestPEM(t, expired)

	idps := []map[string]any{
		{
			"alias":      "corp-saml",
			"providerId": "saml",
			"enabled":    true,
			"linkOnly":   false,
			"config": map[string]string{
				"validateSignature":         "false",
				"wantAssertionsSigned":      "false",
				"signatureAlgorithm":        "RSA_SHA1",
				"signingCertificate":        expiredPEM,
				"entityId":                  "https://identity.example.net/metadata",
				"singleSignOnServiceUrl":    "http://idp.example.com/saml/sso",
				"singleLogoutServiceUrl":    "http://idp.example.com/saml/slo",
				"trustEmail":                "true",
				"firstBrokerLoginFlowAlias": "first broker login",
			},
		},
		{
			"alias":      "secondary-saml",
			"providerId": "saml",
			"enabled":    true,
			"linkOnly":   true,
			"config": map[string]string{
				"validateSignature":      "true",
				"wantAssertionsSigned":   "true",
				"signingCertificate":     expiredPEM,
				"entityId":               "https://identity.example.net/metadata",
				"singleSignOnServiceUrl": "https://idp.example.com/saml/sso",
			},
		},
		{
			"alias":      "oidc-broker",
			"providerId": "oidc",
			"enabled":    true,
			"config":     map[string]string{"validateSignature": "false"},
		},
		{
			"alias":      "disabled-saml",
			"providerId": "saml",
			"enabled":    false,
			"config":     map[string]string{"validateSignature": "false"},
		},
	}
	clients := []map[string]any{
		{
			"clientId": "https://sp.example.com",
			"protocol": "saml",
			"enabled":  true,
			"rootUrl":  "https://sp.example.com",
			"attributes": map[string]string{
				"saml.server.signature":                "false",
				"saml.assertion.signature":             "false",
				"saml.client.signature":                "false",
				"saml.signature.algorithm":             "RSA_SHA1",
				"saml_assertion_consumer_url_post":     "http://sp.example.com/acs",
				"saml_assertion_consumer_url_redirect": "https://sp.example.com/acs-redirect",
				"saml_single_logout_service_url_post":  "http://sp.example.com/slo",
				"saml_idp_initiated_sso_url_name":      "sp-idp-initiated",
				"saml.signing.certificate":             expiredPEM,
			},
		},
		{
			"clientId": "https://other.example.com",
			"protocol": "saml",
			"enabled":  true,
			"attributes": map[string]string{
				"saml.server.signature":               "true",
				"saml.assertion.signature":            "false",
				"saml_assertion_consumer_url_post":    "https://shared.example.com/acs",
				"saml_single_logout_service_url_post": "https://other.example.com/slo",
			},
		},
		{
			"clientId": "https://third.example.com",
			"protocol": "saml",
			"enabled":  true,
			"attributes": map[string]string{
				"saml_assertion_consumer_url_post": "https://shared.example.com/acs",
			},
		},
		{
			"clientId":   "plain-oidc",
			"protocol":   "openid-connect",
			"enabled":    true,
			"attributes": map[string]string{"pkce.code.challenge.method": "S256"},
		},
		{
			"clientId":   "disabled-saml",
			"protocol":   "saml",
			"enabled":    false,
			"attributes": map[string]string{"saml.server.signature": "false"},
		},
	}
	idpJSON, err := json.Marshal(idps)
	if err != nil {
		t.Fatalf("marshal IdP fixture: %v", err)
	}
	clientJSON, err := json.Marshal(clients)
	if err != nil {
		t.Fatalf("marshal client fixture: %v", err)
	}
	return idpJSON, clientJSON
}

func TestSAMLBrokerHardeningAdminAPI(t *testing.T) {
	idpJSON, clientJSON := samlBrokerAdminFixture(t)

	var log samlBrokerRequestLog
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		if !strings.HasPrefix(r.URL.Path, "/admin/") {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+samlBrokerTestAdminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/realms/master/identity-provider/instances":
			_, _ = w.Write(idpJSON)
		case "/admin/realms/master/clients":
			_, _ = w.Write(clientJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	tc.Target.AdminToken = samlBrokerTestAdminToken
	findings := samlBrokerRun(t, tc)
	byName := samlBrokerIndexFindings(t, findings)
	samlBrokerRequireFindings(t, byName,
		// SAML broker hardening.
		"SAML broker corp-saml does not validate incoming signatures",
		"SAML broker corp-saml does not require signed assertions",
		"SAML broker corp-saml uses a SHA-1 signature algorithm",
		"SAML broker corp-saml signing certificate is expired",
		"SAML broker corp-saml single sign-on URL uses plaintext HTTP",
		"SAML broker corp-saml single logout URL uses plaintext HTTP",
		"SAML broker corp-saml entity ID host does not match its SSO URL host",
		"Multiple SAML brokers share the same entity ID",
		"Multiple SAML brokers share the same signing certificate",
		"SAML broker account linking is not restricted to link-only",
		// SAML client hardening.
		"SAML client https://sp.example.com signs neither responses nor assertions",
		"SAML client https://sp.example.com does not require signed authentication requests",
		"SAML client https://sp.example.com uses a SHA-1 signature algorithm",
		"SAML client https://sp.example.com signing certificate is expired",
		"SAML client https://sp.example.com posts assertions to a plaintext HTTP ACS URL",
		"SAML client https://sp.example.com configures plaintext HTTP SLO URLs",
		"SAML client https://sp.example.com accepts IdP-initiated SSO",
		"SAML client https://other.example.com does not sign assertions",
		"SAML client https://other.example.com ACS host does not match its client/entity ID host",
		"Multiple SAML clients share the same ACS URL",
	)
	if got := byName["SAML broker corp-saml does not validate incoming signatures"].Severity; got != model.Medium {
		t.Fatalf("unsigned broker severity = %s, want medium", got)
	}
	if got := byName["SAML client https://sp.example.com signs neither responses nor assertions"].Severity; got != model.Medium {
		t.Fatalf("unsigned SAML client severity = %s, want medium", got)
	}
	// Conservative absent defaults: a client without explicit signing attributes
	// must not be reported as unsigned.
	for _, name := range []string{
		"SAML client https://third.example.com signs neither responses nor assertions",
		"SAML client https://third.example.com signing certificate could not be parsed",
	} {
		if _, ok := byName[name]; ok {
			t.Fatalf("unexpected finding for absent SAML client configuration: %q", name)
		}
	}
	if _, ok := byName["SAML client disabled-saml signs neither responses nor assertions"]; ok {
		t.Fatal("disabled SAML client must not be audited")
	}

	entries := samlBrokerAssertReadOnly(t, &log)
	wantPaths := map[string]bool{
		"/realms/master/protocol/saml/descriptor":          true,
		"/admin/realms/master/identity-provider/instances": true,
		"/admin/realms/master/clients":                     true,
	}
	if len(entries) != len(wantPaths) {
		t.Fatalf("expected %d read-only requests, got %d: %+v", len(wantPaths), len(entries), entries)
	}
	for _, entry := range entries {
		if !wantPaths[entry.path] {
			t.Fatalf("unexpected request path %q", entry.path)
		}
		if strings.Contains(entry.query, samlBrokerTestAdminToken) || strings.Contains(entry.path, samlBrokerTestAdminToken) {
			t.Fatalf("admin token leaked into a request URL: %s?%s", entry.path, entry.query)
		}
	}
	samlBrokerAssertNoTokenLeak(t, findings, samlBrokerTestAdminToken)
}

// ---------------------------------------------------------------------------
// Quiet / safety behavior
// ---------------------------------------------------------------------------

func TestSAMLBrokerHardeningQuietWithoutToken(t *testing.T) {
	var log samlBrokerRequestLog
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			// Admin endpoints must never be touched without a token.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"alias":"leak","providerId":"saml","enabled":true,"config":{"validateSignature":"false"}}]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	findings := samlBrokerRun(t, tc)
	if len(findings) != 0 {
		t.Fatalf("expected no findings without an admin token, got %+v", findings)
	}
	entries := samlBrokerAssertReadOnly(t, &log)
	for _, entry := range entries {
		if strings.HasPrefix(entry.path, "/admin/") {
			t.Fatalf("admin API requested without an admin token: %s", entry.path)
		}
	}
}

func TestSAMLBrokerHardeningQuietWhenAdminForbidden(t *testing.T) {
	var log samlBrokerRequestLog
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	tc.Target.AdminToken = "limited-saml-token"
	findings := samlBrokerRun(t, tc)
	if len(findings) != 0 {
		t.Fatalf("401/403 admin responses must stay quiet, got %+v", findings)
	}
	samlBrokerAssertReadOnly(t, &log)
}

func TestSAMLBrokerHardeningQuietWhenDescriptorMalformed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>not saml metadata</body></html>"))
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	findings := samlBrokerRun(t, tc)
	if len(findings) != 0 {
		t.Fatalf("malformed descriptor must not produce findings, got %+v", findings)
	}
}

func TestSAMLBrokerHardeningModuleInfo(t *testing.T) {
	info := (&samlBrokerHardening{}).Info()
	if info.ID != "core-saml-broker-hardening" {
		t.Fatalf("module ID = %q, want core-saml-broker-hardening", info.ID)
	}
	if info.Unsafe {
		t.Fatal("SAML hardening module must be read-only (Unsafe=false)")
	}
	if info.Disabled {
		t.Fatal("SAML hardening module must not be disabled")
	}
	if info.Category != "misconfig" {
		t.Fatalf("category = %q, want misconfig", info.Category)
	}
	if info.Source != "native" {
		t.Fatalf("source = %q, want native", info.Source)
	}
	if info.Severity != model.Medium {
		t.Fatalf("module severity = %s, want medium (conservative ceiling)", info.Severity)
	}
	if !info.HasTag("saml") || !info.HasTag("broker") || !info.HasTag("hardening") {
		t.Fatalf("module tags missing saml/broker/hardening: %v", info.Tags)
	}
	if strings.TrimSpace(info.Impact) == "" {
		t.Fatal("module impact must be set")
	}
}
