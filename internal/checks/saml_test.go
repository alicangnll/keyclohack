package checks

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

const weakSAMLMetadata = `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">
  <md:IDPSSODescriptor WantAuthnRequestsSigned="false">
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example.com/saml/sso"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example.com/saml/slo"/>
  </md:IDPSSODescriptor>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
  </ds:Signature>
</md:EntityDescriptor>`

func TestSAMLMetadataAudit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/master/protocol/saml/descriptor" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(weakSAMLMetadata))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client, err := httpclient.New(httpclient.Options{Timeout: 5 * time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(server.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	tgt.SetDiscovery("master", &target.OIDCConfig{Issuer: server.URL + "/realms/master"})
	opts := config.Default()
	tc := &module.Context{Target: tgt, HTTP: client, Options: &opts, Log: slog.Default()}
	findings, err := (&samlMetadataAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) < 4 {
		t.Fatalf("expected 4 findings, got %d", len(findings))
	}
	names := map[string]bool{}
	for _, f := range findings {
		names[f.Name] = true
	}
	for _, want := range []string{
		"SAML IdP metadata has no signing certificate",
		"SAML metadata advertises SHA-1 signature/digest algorithms",
		"SAML single sign-on service uses plaintext HTTP",
		"SAML IdP does not require signed authentication requests",
	} {
		if !names[want] {
			t.Fatalf("missing finding %q in %v", want, names)
		}
	}
}
