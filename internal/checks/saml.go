package checks

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// samlMetadataAudit inspects a realm's public SAML metadata. Keycloak publishes
// an IDP entity descriptor at /realms/{realm}/protocol/saml/descriptor; earlier
// versions of this module only understood SP descriptors and therefore skipped
// real Keycloak deployments. Both descriptor kinds are supported now. Read-only.
type samlMetadataAudit struct{ module.Base }

func (m *samlMetadataAudit) Info() module.Info {
	return module.Info{
		ID:          "core-saml-metadata-audit",
		Name:        "SAML metadata weaknesses",
		Description: "Parses the realm's public SAML entity descriptor (IDP or SP) and reports expired signing certificates, SHA-1 signature/digest algorithms, plaintext SSO/ACS/logout endpoints and missing request-signing requirements.",
		Severity:    model.Low,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "saml", "metadata", "misconfig"},
		References:  []string{"https://www.keycloak.org/docs/latest/server_admin/#_saml"},
		Remediation: "Rotate SAML signing certificates before expiry, use SHA-256 signatures/digests, terminate SAML endpoints over HTTPS and require signed authentication requests where SAML is used.",
		Source:      "native",
	}
}

type samlEntityDescriptor struct {
	XMLName xml.Name             `xml:"EntityDescriptor"`
	IDP     *samlDescriptorBlock `xml:"IDPSSODescriptor"`
	SP      *samlDescriptorBlock `xml:"SPSSODescriptor"`
}

type samlDescriptorBlock struct {
	WantAuthnRequestsSigned   string              `xml:"WantAuthnRequestsSigned,attr"`
	AuthnRequestsSigned       string              `xml:"AuthnRequestsSigned,attr"`
	KeyDescriptors            []samlKeyDescriptor `xml:"KeyDescriptor"`
	AssertionConsumerServices []samlEndpoint      `xml:"AssertionConsumerService"`
	SingleSignOnServices      []samlEndpoint      `xml:"SingleSignOnService"`
	SingleLogoutServices      []samlEndpoint      `xml:"SingleLogoutService"`
	NameIDFormats             []string            `xml:"NameIDFormat"`
}

type samlKeyDescriptor struct {
	Use         string `xml:"use,attr"`
	Certificate string `xml:"KeyInfo>X509Data>X509Certificate"`
}

type samlEndpoint struct {
	Location string `xml:"Location,attr"`
	Binding  string `xml:"Binding,attr"`
}

func (m *samlMetadataAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	var findings []*model.Finding
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	for _, realm := range realms {
		endpoint := tc.Target.RealmPath(realm, "protocol/saml/descriptor")
		resp, err := tc.HTTP.Get(ctx, endpoint,
			httpclient.WithNoCache(),
			httpclient.WithFollowRedirects(true))
		if err != nil || resp == nil || resp.Status != 200 {
			continue
		}
		body := resp.Text()
		var doc samlEntityDescriptor
		if xml.Unmarshal(resp.Body, &doc) != nil {
			continue
		}
		block := doc.IDP
		kind := "IdP"
		if block == nil {
			block = doc.SP
			kind = "SP"
		}
		if block == nil {
			continue
		}
		add := func(idSuffix, name string, severity model.Severity, description, evidence string) {
			f := tc.NewFinding(m.Info())
			f.ID = m.Info().ID + "-" + realm + "-" + idSuffix
			f.Name = name
			f.Severity = severity
			f.Realm = realm
			f.Endpoint = endpoint
			f.Confidence = model.Certain
			f.Description = description
			f.Evidence = evidence
			findings = append(findings, f)
		}
		now := time.Now()
		hasSigningCert := false
		for _, descriptor := range block.KeyDescriptors {
			cert := strings.TrimSpace(descriptor.Certificate)
			if cert == "" {
				continue
			}
			if !strings.EqualFold(descriptor.Use, "signing") && descriptor.Use != "" {
				continue
			}
			hasSigningCert = true
			parsed, perr := parseSAMLCertificate(cert)
			if perr != nil {
				add("bad-cert", "SAML "+kind+" signing certificate could not be parsed", model.Low,
					"The SAML metadata contains a signing certificate that is not valid base64/X.509.", "certificate parse error: "+perr.Error())
				continue
			}
			if now.After(parsed.NotAfter) {
				add("expired-cert", "SAML "+kind+" signing certificate is expired", model.Low,
					"The SAML signing certificate in the metadata has expired; trust validation may fail or be skipped.",
					fmt.Sprintf("certificate %q expired at %s", parsed.Subject.CommonName, parsed.NotAfter.Format(time.RFC3339)))
			}
		}
		if !hasSigningCert {
			add("no-signing-cert", "SAML "+kind+" metadata has no signing certificate", model.Low,
				"The SAML entity descriptor publishes no signing certificate, so signatures cannot be verified.",
				kind+"SSODescriptor has no signing KeyDescriptor/X509Certificate")
		}
		lower := strings.ToLower(body)
		if strings.Contains(lower, "rsa-sha1") || strings.Contains(lower, "sha1") {
			add("weak-signature", "SAML metadata advertises SHA-1 signature/digest algorithms", model.Low,
				"SHA-1 based XML signature/digest algorithms are cryptographically weak and deprecated.",
				"metadata contains sha1/rsa-sha1 algorithm identifiers")
		}
		// Plaintext endpoints.
		for _, sso := range block.SingleSignOnServices {
			if strings.HasPrefix(strings.ToLower(sso.Location), "http://") {
				add("insecure-sso", "SAML single sign-on service uses plaintext HTTP", model.Low,
					"SAML authentication responses may traverse plaintext HTTP.",
					"SingleSignOnService Location="+sso.Location)
				break
			}
		}
		for _, acs := range block.AssertionConsumerServices {
			if strings.HasPrefix(strings.ToLower(acs.Location), "http://") {
				add("insecure-acs", "SAML assertion consumer service uses plaintext HTTP", model.Low,
					"SAML assertions may traverse plaintext HTTP.",
					"AssertionConsumerService Location="+acs.Location)
				break
			}
		}
		for _, slo := range block.SingleLogoutServices {
			if strings.HasPrefix(strings.ToLower(slo.Location), "http://") {
				add("insecure-slo", "SAML single logout service uses plaintext HTTP", model.Info,
					"SAML logout messages may traverse plaintext HTTP.",
					"SingleLogoutService Location="+slo.Location)
				break
			}
		}
		if kind == "IdP" && strings.EqualFold(block.WantAuthnRequestsSigned, "false") {
			add("unsigned-requests", "SAML IdP does not require signed authentication requests", model.Info,
				"The IdP metadata advertises WantAuthnRequestsSigned=false; authentication requests from SPs may be unsigned and tamperable.",
				"IDPSSODescriptor WantAuthnRequestsSigned=false")
		}
		if kind == "SP" && strings.EqualFold(block.AuthnRequestsSigned, "false") {
			add("unsigned-requests", "SAML authentication requests are not signed", model.Info,
				"The SP metadata advertises AuthnRequestsSigned=false; authentication requests may be tampered with.",
				"SPSSODescriptor AuthnRequestsSigned=false")
		}
		if len(block.NameIDFormats) == 0 && kind == "IdP" {
			add("nameid-unconstrained", "SAML IdP does not advertise a NameID format", model.Info,
				"The IdP metadata does not constrain NameID formats, allowing format confusion between SPs.",
				"IDPSSODescriptor has no NameIDFormat element")
		}
	}
	return findings, nil
}

func parseSAMLCertificate(raw string) (*x509.Certificate, error) {
	raw = strings.Join(strings.Fields(raw), "")
	pemBlock := "-----BEGIN CERTIFICATE-----" + raw + "-----END CERTIFICATE-----"
	block, _ := pem.Decode([]byte(pemBlock))
	if block != nil {
		return x509.ParseCertificate(block.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
