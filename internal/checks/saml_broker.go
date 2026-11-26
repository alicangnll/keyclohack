package checks

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// samlBrokerHardening reports conservative SAML hardening observations from two
// read-only data sources:
//
//  1. the realm's public SAML entity descriptor
//     (GET /realms/{realm}/protocol/saml/descriptor), and
//  2. when an admin token is available, the read-only Admin REST API
//     representations of SAML identity-provider brokers
//     (GET /admin/realms/{realm}/identity-provider/instances) and SAML clients
//     (GET /admin/realms/{realm}/clients).
//
// Safety envelope: only GET requests are issued. The module never posts a SAML
// AuthnRequest/Response/LogoutRequest, never forges or replays an assertion,
// never attempts XML signature wrapping, never completes a broker login, never
// imports metadata and never changes server state. Findings are capped at
// Medium: a SAML configuration observation is hardening context, not proof of
// exploitability. The admin bearer token is never copied into a finding.
type samlBrokerHardening struct{ module.Base }

const (
	samlBrokerModuleID    = "core-saml-broker-hardening"
	samlBrokerMaxRealms   = 3
	samlBrokerMaxClients  = 200
	samlBrokerMaxFindings = 120
)

func (m *samlBrokerHardening) Info() module.Info {
	return module.Info{
		ID:          samlBrokerModuleID,
		Name:        "SAML broker and client hardening (read-only)",
		Description: "Reads the realm's public SAML entity descriptor and, when an admin token is available, the read-only Admin REST representations of SAML identity-provider brokers and SAML clients. Reports conservative hardening observations only: absent or weak signature requirements, SHA-1 signature algorithms, missing/expired/ambiguous signing certificates, ACS/SLO and entity-ID alignment, plaintext HTTP ACS/SLO URLs, unsigned or unverified metadata handling, and link-only / IdP-initiated SSO context. No SAML assertion is forged or replayed, no XML signature wrapping is attempted and no state-changing request is issued.",
		Severity:    model.Medium,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "saml", "broker", "metadata", "hardening", "misconfig", "advisory"},
		References: []string{
			"https://www.keycloak.org/docs/latest/server_admin/#_saml",
			"https://www.keycloak.org/docs/latest/securing_apps/#_saml-2-0",
			"https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf",
			"https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html",
		},
		Remediation: "Require signed SAML responses or assertions, use SHA-256 (or stronger) signature and digest algorithms, rotate certificates before expiry, pin exactly one trusted signing certificate per broker, serve ACS and SLO endpoints over HTTPS, keep entity IDs/audiences aligned with the configured ACS URLs, import metadata only over an authenticated channel, restrict account linking to link-only where possible and disable IdP-initiated SSO if the service provider can initiate login.",
		Impact:      "Weak SAML signing, certificate or metadata trust settings can let an attacker tamper with, redirect or replay federated assertions and gain unauthorized access; missing or ambiguous keys make such failures easy to overlook.",
		Source:      "native",
	}
}

func (m *samlBrokerHardening) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > samlBrokerMaxRealms {
		realms = realms[:samlBrokerMaxRealms]
	}
	token := strings.TrimSpace(tc.Target.AdminToken)
	var findings []*model.Finding
	for _, realm := range realms {
		realm = strings.TrimSpace(realm)
		if realm == "" {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		findings = append(findings, m.auditPublicDescriptor(ctx, tc, realm)...)
		if token == "" {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		findings = append(findings, m.auditAdminBrokers(ctx, tc, token, realm)...)
		if ctx.Err() != nil {
			break
		}
		findings = append(findings, m.auditAdminClients(ctx, tc, token, realm)...)
	}
	return samlBrokerFinalize(findings, samlBrokerMaxFindings), nil
}

// newFinding builds a hardening finding with inherited module metadata. The
// admin token is never passed to this function, so it cannot leak into evidence.
func (m *samlBrokerHardening) newFinding(tc *module.Context, realm, endpoint, suffix, name string, severity model.Severity, confidence model.Confidence, description, remediation, evidence string) *model.Finding {
	info := m.Info()
	f := tc.NewFinding(info)
	f.ID = info.ID + "-" + samlBrokerSlug(suffix)
	f.Name = name
	f.Severity = severity
	f.Realm = realm
	f.Endpoint = endpoint
	f.Confidence = confidence
	f.Description = description
	f.Remediation = remediation
	f.Evidence = evidence
	return f
}

// ---------------------------------------------------------------------------
// Public SAML entity descriptor
// ---------------------------------------------------------------------------

type samlBrokerEntityDescriptor struct {
	XMLName   xml.Name                   `xml:"EntityDescriptor"`
	EntityID  string                     `xml:"entityID,attr"`
	Signature *samlBrokerXMLSignature    `xml:"Signature"`
	IDP       *samlBrokerDescriptorBlock `xml:"IDPSSODescriptor"`
	SP        *samlBrokerDescriptorBlock `xml:"SPSSODescriptor"`
}

type samlBrokerDescriptorBlock struct {
	WantAuthnRequestsSigned string                    `xml:"WantAuthnRequestsSigned,attr"`
	AuthnRequestsSigned     string                    `xml:"AuthnRequestsSigned,attr"`
	Signature               *samlBrokerXMLSignature   `xml:"Signature"`
	KeyDescriptors          []samlBrokerKeyDescriptor `xml:"KeyDescriptor"`
	AssertionConsumer       []samlBrokerEndpoint      `xml:"AssertionConsumerService"`
	SingleSignOn            []samlBrokerEndpoint      `xml:"SingleSignOnService"`
	SingleLogout            []samlBrokerEndpoint      `xml:"SingleLogoutService"`
}

// samlBrokerXMLSignature only records that a ds:Signature element exists; the
// algorithm attributes are scanned generically from the XML token stream.
type samlBrokerXMLSignature struct {
	XMLName xml.Name `xml:"Signature"`
}

type samlBrokerKeyDescriptor struct {
	Use         string `xml:"use,attr"`
	Certificate string `xml:"KeyInfo>X509Data>X509Certificate"`
}

type samlBrokerEndpoint struct {
	Location string `xml:"Location,attr"`
	Binding  string `xml:"Binding,attr"`
}

func (m *samlBrokerHardening) auditPublicDescriptor(ctx context.Context, tc *module.Context, realm string) []*model.Finding {
	endpoint := tc.Target.RealmPath(realm, "protocol/saml/descriptor")
	resp, err := tc.HTTP.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(true))
	if err != nil || resp == nil || resp.Status != http.StatusOK {
		return nil
	}
	var doc samlBrokerEntityDescriptor
	if xml.Unmarshal(resp.Body, &doc) != nil {
		return nil
	}
	role := doc.IDP
	kind := "IdP"
	if role == nil {
		role = doc.SP
		kind = "SP"
	}
	if role == nil {
		return nil
	}
	var findings []*model.Finding
	add := func(suffix, name string, severity model.Severity, confidence model.Confidence, description, remediation, evidence string) {
		if len(findings) >= samlBrokerMaxFindings {
			return
		}
		findings = append(findings, m.newFinding(tc, realm, endpoint, "descriptor-"+suffix, name, severity, confidence, description, remediation, evidence))
	}

	// Entity ID and its relationship to the deployment host.
	entityID := strings.TrimSpace(doc.EntityID)
	entityHost := samlBrokerURLHost(entityID)
	targetHost := samlBrokerURLHost(tc.Target.BaseURL)
	switch {
	case entityID == "":
		add("entity-id-missing-"+realm,
			"SAML "+kind+" descriptor does not publish an entity ID", model.Info, model.Certain,
			"The public SAML "+kind+" descriptor has no entityID attribute, so relying parties have no declared identity to compare against the issuer/audience they expect.",
			"Publish a stable, absolute HTTPS entity ID in the SAML descriptor and verify it out of band.",
			kind+"SSODescriptor has no entityID attribute")
	case strings.HasPrefix(strings.ToLower(entityID), "http://"):
		add("entity-id-http-"+realm,
			"SAML entity ID uses plaintext HTTP", model.Low, model.Certain,
			"The published SAML entity ID is a plaintext HTTP URL ("+entityID+"). Entity IDs are identifiers rather than fetch targets, but an HTTP-form identifier signals a deployment not scoped to HTTPS and complicates exact-match trust configuration.",
			"Use an absolute HTTPS entity ID and keep it stable across certificate rotations.",
			"EntityDescriptor entityID="+entityID)
	}
	if entityHost != "" && targetHost != "" && entityHost != targetHost {
		add("entity-id-host-"+realm,
			"SAML entity ID host does not match the deployment host", model.Info, model.Tentative,
			"The published entity ID host ("+entityHost+") differs from the scanned deployment host ("+targetHost+"). This is normal for vanity/custom entity IDs, but it means consumers must configure the entity ID and ACS/audience values explicitly instead of inferring them from the hostname.",
			"Document and pin the intended entity ID; verify that every relying party expects the same entity ID/audience as the descriptor advertises.",
			"entityID host="+entityHost+"; target host="+targetHost)
	}

	// Signature requirement advertised by the descriptor.
	if kind == "IdP" {
		switch strings.ToLower(strings.TrimSpace(role.WantAuthnRequestsSigned)) {
		case "true":
		case "false":
			add("want-authn-signed-false-"+realm,
				"SAML IdP descriptor does not require signed authentication requests", model.Low, model.Certain,
				"The IdP metadata advertises WantAuthnRequestsSigned=false, so unsigned SAML authentication requests are acceptable for unconfigured relying parties.",
				"Require signed authentication requests per SAML client (Client signature required) and advertise the requirement in the descriptor.",
				"IDPSSODescriptor WantAuthnRequestsSigned=false")
		default:
			add("want-authn-signed-absent-"+realm,
				"SAML IdP descriptor does not advertise a signed-request requirement", model.Info, model.Certain,
				"The IdP descriptor has no WantAuthnRequestsSigned attribute; the SAML metadata default is false, so unsigned authentication requests are not excluded by the metadata. Keycloak applies request-signature requirements per SAML client, which this document cannot express.",
				"Enable Client signature required on SAML clients that accept authentication requests, and confirm the requirement out of band.",
				"IDPSSODescriptor has no WantAuthnRequestsSigned attribute")
		}
	} else {
		switch strings.ToLower(strings.TrimSpace(role.AuthnRequestsSigned)) {
		case "true":
		case "false":
			add("authn-signed-false-"+realm,
				"SAML SP descriptor does not sign authentication requests", model.Low, model.Certain,
				"The SP metadata advertises AuthnRequestsSigned=false, so authentication requests sent by this SP are unsigned and can be tampered with in transit.",
				"Sign authentication requests (SP signing certificate/key) and publish AuthnRequestsSigned=true.",
				"SPSSODescriptor AuthnRequestsSigned=false")
		default:
			add("authn-signed-absent-"+realm,
				"SAML SP descriptor does not advertise signed authentication requests", model.Info, model.Certain,
				"The SP descriptor has no AuthnRequestsSigned attribute; the SAML metadata default is false, so request signatures are not advertised to the IdP.",
				"Sign authentication requests and publish AuthnRequestsSigned=true.",
				"SPSSODescriptor has no AuthnRequestsSigned attribute")
		}
	}

	// Metadata signature (authenticity of the descriptor itself).
	if doc.Signature == nil && role.Signature == nil {
		add("metadata-unsigned-"+realm,
			"SAML metadata is not XML-signed", model.Info, model.Certain,
			"The public "+kind+" descriptor contains no ds:Signature element, so consumers cannot verify metadata authenticity from the document itself and must rely on TLS plus a trusted import channel. This is expected on default Keycloak realms and is reported as hardening context only.",
			"Import metadata over an authenticated channel or pin the signing certificate out of band; do not treat unsigned metadata as a trust anchor.",
			kind+"SSODescriptor has no ds:Signature element")
	}
	if weak := samlBrokerWeakAlgorithms(resp.Body); len(weak) > 0 {
		add("sha1-"+realm,
			"SAML metadata advertises SHA-1 signature or digest algorithms", model.Low, model.Certain,
			"The descriptor declares SHA-1 based XML signature/digest algorithms, which are deprecated and collision-prone; signatures over metadata or assertions using them are weaker than modern alternatives.",
			"Use RSA-SHA256/ECDSA-SHA256 (or stronger) and configure the same algorithm on brokers and clients.",
			"weak algorithms="+strings.Join(weak, ","))
	}

	// Signing certificates: presence, parseability, validity, ambiguity.
	signingCerts := samlBrokerSigningCertificateValues(role.KeyDescriptors)
	distinct, total := samlBrokerCertificateSet(signingCerts)
	if total == 0 {
		add("no-signing-cert-"+realm,
			"SAML "+kind+" metadata publishes no signing certificate", model.Info, model.Certain,
			"The descriptor publishes no signing KeyDescriptor/X509Certificate, so relying parties cannot obtain a trust anchor from metadata and must pin the certificate out of band.",
			"Publish the active signing certificate in the descriptor and document the rotation process.",
			kind+"SSODescriptor has no signing KeyDescriptor certificate")
	} else {
		if len(distinct) > 1 {
			add("multiple-signing-certs-"+realm,
				"SAML "+kind+" metadata publishes multiple signing certificates", model.Info, model.Certain,
				"The descriptor publishes "+strconv.Itoa(total)+" signing KeyDescriptor entries with "+strconv.Itoa(len(distinct))+" distinct certificates. Multiple trust anchors are ambiguous: consumers may accept a key that the operator believes is retired (or in preparation).",
				"Pin exactly one trusted signing certificate per relying party and complete key rollover in a controlled window; annotate KeyInfo/key names if multiple keys are genuinely required.",
				fmt.Sprintf("signing KeyDescriptors=%d distinct certificates=%d", total, len(distinct)))
		}
		if len(distinct) != total {
			add("duplicate-signing-certs-"+realm,
				"SAML "+kind+" metadata repeats the same signing certificate", model.Info, model.Certain,
				"The descriptor contains duplicate signing KeyDescriptor entries for the same certificate, which makes the published key set harder to reason about during rotation.",
				"Publish each signing certificate once and clean up stale KeyDescriptor entries.",
				fmt.Sprintf("signing KeyDescriptors=%d distinct certificates=%d", total, len(distinct)))
		}
		now := time.Now()
		for i, rawCert := range distinct {
			cert, perr := samlBrokerParseCertificate(rawCert)
			if perr != nil {
				add(fmt.Sprintf("cert-unparsable-%s-%d", realm, i),
					"SAML signing certificate could not be parsed", model.Info, model.Certain,
					"The descriptor includes a signing certificate that is not valid base64/X.509, so consumers cannot use it as a trust anchor.",
					"Re-import or re-publish a valid X.509 signing certificate.",
					"certificate index="+strconv.Itoa(i)+"; parse error="+perr.Error())
				continue
			}
			if now.After(cert.NotAfter) {
				add(fmt.Sprintf("cert-expired-%s-%d", realm, i),
					"SAML signing certificate is expired", model.Low, model.Certain,
					"The published SAML signing certificate has expired; consumers either fail signature validation or are tempted to disable it.",
					"Rotate the SAML signing certificate and publish the new certificate before expiry.",
					"subject="+samlBrokerCertificateLabel(cert)+"; notAfter="+cert.NotAfter.UTC().Format(time.RFC3339))
				continue
			}
			if now.Before(cert.NotBefore) {
				add(fmt.Sprintf("cert-not-yet-valid-%s-%d", realm, i),
					"SAML signing certificate is not yet valid", model.Info, model.Certain,
					"The published SAML signing certificate has a NotBefore time in the future, so consumers reject signatures until that time.",
					"Check clock synchronization and publish the certificate only when it becomes valid.",
					"subject="+samlBrokerCertificateLabel(cert)+"; notBefore="+cert.NotBefore.UTC().Format(time.RFC3339))
			}
			if samlBrokerCertificateWeakSignature(cert) {
				add(fmt.Sprintf("cert-sha1-%s-%d", realm, i),
					"SAML signing certificate is signed with SHA-1", model.Info, model.Certain,
					"The published signing certificate itself carries a SHA-1 based signature. Certificate pinning may verify the key, but a SHA-1 certificate signature is deprecated and rejected by modern trust stores.",
					"Reissue the signing certificate with a SHA-256 (or stronger) signature algorithm.",
					"subject="+samlBrokerCertificateLabel(cert)+"; certificate signature algorithm="+cert.SignatureAlgorithm.String())
			}
			if bits := samlBrokerWeakKeyBits(cert); bits > 0 {
				add(fmt.Sprintf("cert-weak-key-%s-%d", realm, i),
					"SAML signing certificate uses a weak RSA key", model.Low, model.Certain,
					"The SAML signing certificate uses a "+strconv.Itoa(bits)+"-bit RSA key; keys below 2048 bits do not provide adequate signature security.",
					"Rotate to an RSA key of at least 2048 bits (or an appropriate EC key).",
					"subject="+samlBrokerCertificateLabel(cert)+"; RSA bits="+strconv.Itoa(bits))
			}
		}
	}

	// Endpoint transport security.
	if plaintext := samlBrokerPlaintextEndpoints(role.SingleSignOn); len(plaintext) > 0 {
		add("sso-http-"+realm,
			"SAML single sign-on endpoint uses plaintext HTTP", model.Low, model.Certain,
			"The descriptor advertises SAML single sign-on endpoints over plaintext HTTP, so authentication messages can be read or tampered with in transit.",
			"Serve SAML SSO endpoints over HTTPS and update the descriptor.",
			"SingleSignOnService Location="+strings.Join(plaintext, ","))
	}
	if plaintext := samlBrokerPlaintextEndpoints(role.AssertionConsumer); len(plaintext) > 0 {
		add("acs-http-"+realm,
			"SAML assertion consumer service uses plaintext HTTP", model.Low, model.Certain,
			"The descriptor advertises assertion consumer service endpoints over plaintext HTTP; assertions (and any data they carry) can be observed or modified on the network.",
			"Serve ACS endpoints over HTTPS only.",
			"AssertionConsumerService Location="+strings.Join(plaintext, ","))
	}
	if plaintext := samlBrokerPlaintextEndpoints(role.SingleLogout); len(plaintext) > 0 {
		add("slo-http-"+realm,
			"SAML single logout endpoint uses plaintext HTTP", model.Info, model.Certain,
			"The descriptor advertises single logout endpoints over plaintext HTTP, exposing logout messages and session identifiers in transit.",
			"Serve SLO endpoints over HTTPS.",
			"SingleLogoutService Location="+strings.Join(plaintext, ","))
	}

	// ACS host versus entity-ID host (audience/entity alignment proxy).
	if entityHost != "" {
		if mismatched := samlBrokerMismatchedEndpointHosts(role.AssertionConsumer, entityHost); len(mismatched) > 0 {
			add("acs-entity-mismatch-"+realm,
				"SAML ACS endpoint host does not match the entity ID host", model.Info, model.Tentative,
				"The assertion consumer service host differs from the published entity ID host. This is legitimate when the SP terminates ACS on a different host, but it must be reflected consistently in audience restrictions; mismatches are a common source of signature/audience validation errors and of overly broad audience acceptance.",
				"Confirm the ACS URLs are intended and keep the entity ID/audience expected by the IdP aligned with them.",
				"entityID host="+entityHost+"; ACS="+strings.Join(mismatched, ","))
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Admin REST API: SAML identity-provider brokers
// ---------------------------------------------------------------------------

type samlBrokerAdminIDP struct {
	Alias      string            `json:"alias"`
	ProviderID string            `json:"providerId"`
	Enabled    bool              `json:"enabled"`
	LinkOnly   bool              `json:"linkOnly"`
	Config     map[string]string `json:"config"`
}

func (m *samlBrokerHardening) auditAdminBrokers(ctx context.Context, tc *module.Context, token, realm string) []*model.Finding {
	endpoint := m.adminRealmURL(tc, realm, "/identity-provider/instances")
	raw, ok := m.adminGetRaw(ctx, tc, token, endpoint)
	if !ok {
		return nil
	}
	var instances []samlBrokerAdminIDP
	if json.Unmarshal(raw, &instances) != nil {
		return nil
	}
	var findings []*model.Finding
	add := func(suffix, name string, severity model.Severity, confidence model.Confidence, description, remediation, evidence string) {
		if len(findings) >= samlBrokerMaxFindings {
			return
		}
		findings = append(findings, m.newFinding(tc, realm, endpoint, suffix, name, severity, confidence, description, remediation, evidence))
	}
	now := time.Now()
	entityOwners := map[string][]string{}
	certOwners := map[string][]string{}
	var automaticLink []string
	var automaticLinkEvidence []string
	for _, idp := range instances {
		if !idp.Enabled || !strings.EqualFold(strings.TrimSpace(idp.ProviderID), "saml") {
			continue
		}
		alias := strings.TrimSpace(idp.Alias)
		if alias == "" {
			continue
		}
		cfg := idp.Config
		validateSignature, _ := samlBrokerConfigLookup(cfg, "validateSignature")
		validateSignature = strings.ToLower(validateSignature)
		wantAssertionsSigned, _ := samlBrokerConfigLookup(cfg, "wantAssertionsSigned")
		wantAssertionsSigned = strings.ToLower(wantAssertionsSigned)
		signatureAlgorithm, _ := samlBrokerConfigLookup(cfg, "signatureAlgorithm", "saml.signature.algorithm")
		signingCertificate, _ := samlBrokerConfigLookup(cfg, "signingCertificate", "certificate")
		entityID, _ := samlBrokerConfigLookup(cfg, "entityId", "idpEntityId")
		ssoURL, _ := samlBrokerConfigLookup(cfg, "singleSignOnServiceUrl", "ssoServiceUrl")
		sloURL, _ := samlBrokerConfigLookup(cfg, "singleLogoutServiceUrl", "sloServiceUrl")
		idSuffix := realm + "-" + alias

		if validateSignature == "false" {
			add("broker-unsigned-"+idSuffix,
				"SAML broker "+alias+" does not validate incoming signatures", model.Medium, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") explicitly disables SAML signature validation (validateSignature=false). If the broker flow is reachable, tampered or forged upstream assertions are not rejected by the broker. No assertion was sent by this module; the finding records the observed configuration only.",
				"Enable Validate Signatures on the identity provider, pin the expected IdP signing certificate and require signed assertions.",
				"alias="+alias+"; providerId=saml; enabled=true; validateSignature=false; wantAssertionsSigned="+samlBrokerOrNone(wantAssertionsSigned))
		} else if validateSignature == "" && signingCertificate == "" {
			add("broker-no-trust-anchor-"+idSuffix,
				"SAML broker "+alias+" has no pinned certificate and no explicit signature validation", model.Info, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") has neither an explicit validateSignature=true nor a pinned signing certificate, so signature trust depends entirely on the imported IdP metadata. Metadata imports have disabled validation in past Keycloak releases; the trusted trust anchor should be explicit.",
				"Pin the expected IdP signing certificate, set Validate Signatures explicitly and re-import metadata only from a trusted source.",
				"alias="+alias+"; providerId=saml; validateSignature=(unset); signingCertificate=(empty)")
		}
		if wantAssertionsSigned == "false" {
			add("broker-assertions-unsigned-"+idSuffix,
				"SAML broker "+alias+" does not require signed assertions", model.Low, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") sets wantAssertionsSigned=false: the broker accepts responses that are signed only at the response level (or relies solely on response validation), so individual assertions are not independently signed and signature wrapping/replay defenses are weaker.",
				"Enable Want Assertions Signed and validate the response signature as well.",
				"alias="+alias+"; wantAssertionsSigned=false")
		}
		if samlBrokerWeakAlgorithm(signatureAlgorithm) {
			add("broker-sha1-"+idSuffix,
				"SAML broker "+alias+" uses a SHA-1 signature algorithm", model.Low, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") is configured with signatureAlgorithm="+signatureAlgorithm+". SHA-1 based XML signatures are deprecated and collision-prone.",
				"Use RSA_SHA256 (or ECDSA_SHA256 and stronger) for SAML signatures.",
				"alias="+alias+"; signatureAlgorithm="+signatureAlgorithm)
		}
		if signingCertificate != "" {
			certOwners[samlBrokerCertificateKey(signingCertificate)] = append(certOwners[samlBrokerCertificateKey(signingCertificate)], alias)
			switch cert, perr := samlBrokerParseCertificate(signingCertificate); {
			case perr != nil:
				add("broker-cert-unparsable-"+idSuffix,
					"SAML broker "+alias+" signing certificate could not be parsed", model.Info, model.Certain,
					"The pinned signing certificate configured on identity provider "+alias+" is not a valid base64/X.509 certificate, so trust configuration is likely broken or manually corrupted.",
					"Re-import or re-pin a valid X.509 signing certificate.",
					"alias="+alias+"; parse error="+perr.Error())
			case now.After(cert.NotAfter):
				add("broker-cert-expired-"+idSuffix,
					"SAML broker "+alias+" signing certificate is expired", model.Low, model.Certain,
					"The pinned signing certificate for identity provider "+alias+" has expired; signature validation fails or is disabled to work around the failure.",
					"Rotate the pinned certificate before expiry and re-import metadata from the IdP.",
					"alias="+alias+"; subject="+samlBrokerCertificateLabel(cert)+"; notAfter="+cert.NotAfter.UTC().Format(time.RFC3339))
			default:
				if samlBrokerCertificateWeakSignature(cert) {
					add("broker-cert-sha1-"+idSuffix,
						"SAML broker "+alias+" signing certificate is signed with SHA-1", model.Info, model.Certain,
						"The pinned signing certificate for identity provider "+alias+" carries a SHA-1 based certificate signature, which modern trust stores reject.",
						"Reissue the certificate with a SHA-256 (or stronger) signature algorithm.",
						"alias="+alias+"; subject="+samlBrokerCertificateLabel(cert)+"; algorithm="+cert.SignatureAlgorithm.String())
				}
				if bits := samlBrokerWeakKeyBits(cert); bits > 0 {
					add("broker-cert-weak-key-"+idSuffix,
						"SAML broker "+alias+" signing certificate uses a weak RSA key", model.Low, model.Certain,
						"The pinned signing certificate for identity provider "+alias+" uses a "+strconv.Itoa(bits)+"-bit RSA key; keys below 2048 bits do not provide adequate signature security.",
						"Pin a certificate with an RSA key of at least 2048 bits (or an appropriate EC key).",
						"alias="+alias+"; subject="+samlBrokerCertificateLabel(cert)+"; RSA bits="+strconv.Itoa(bits))
				}
			}
		}
		if entityID == "" {
			add("broker-entity-id-missing-"+idSuffix,
				"SAML broker "+alias+" has no configured entity ID", model.Info, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") has no configured IdP entity ID. Without it, the broker cannot perform exact issuer/entity matching against the upstream assertion, so trust relies on the signing certificate alone.",
				"Set the Identity Provider Entity ID to the exact entity ID the upstream IdP publishes and verify it during metadata import.",
				"alias="+alias+"; entityId=(empty)")
		} else {
			entityOwners[entityID] = append(entityOwners[entityID], alias)
			if idHost, ssoHost := samlBrokerURLHost(entityID), samlBrokerURLHost(ssoURL); idHost != "" && ssoHost != "" && idHost != ssoHost {
				add("broker-entity-sso-mismatch-"+idSuffix,
					"SAML broker "+alias+" entity ID host does not match its SSO URL host", model.Info, model.Tentative,
					"The configured entity ID host ("+idHost+") differs from the single sign-on service host ("+ssoHost+"). Deployments with a delegated SSO host are legitimate, but inconsistent entity/audience values are a common source of validation errors and overly permissive issuer checks.",
					"Confirm the entity ID and SSO URL belong together and keep the expected audience/issuer aligned; verify with the upstream IdP.",
					"alias="+alias+"; entityID host="+idHost+"; SSO host="+ssoHost)
			}
		}
		if samlBrokerIsPlaintextHTTP(ssoURL) {
			add("broker-sso-http-"+idSuffix,
				"SAML broker "+alias+" single sign-on URL uses plaintext HTTP", model.Low, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") sends SAML authentication messages to a plaintext HTTP endpoint ("+ssoURL+"), exposing requests, responses and assertions to network attackers.",
				"Use an HTTPS single sign-on service URL and keep HTTP disabled on the upstream IdP.",
				"alias="+alias+"; singleSignOnServiceUrl="+ssoURL)
		}
		if samlBrokerIsPlaintextHTTP(sloURL) {
			add("broker-slo-http-"+idSuffix,
				"SAML broker "+alias+" single logout URL uses plaintext HTTP", model.Info, model.Certain,
				"Identity provider "+alias+" (realm "+realm+") sends single logout messages to a plaintext HTTP endpoint ("+sloURL+"), exposing logout messages and session identifiers in transit.",
				"Use an HTTPS single logout service URL.",
				"alias="+alias+"; singleLogoutServiceUrl="+sloURL)
		}
		if !idp.LinkOnly {
			automaticLink = append(automaticLink, alias)
			automaticLinkEvidence = append(automaticLinkEvidence, alias+
				" (trustEmail="+samlBrokerBool(idp.Config["trustEmail"])+
				", firstBrokerLoginFlowAlias="+samlBrokerOrNone(idp.Config["firstBrokerLoginFlowAlias"])+")")
		}
	}

	// Ambiguous trust anchors shared between brokers.
	for _, entityID := range samlBrokerSortedKeys(entityOwners) {
		owners := entityOwners[entityID]
		if len(owners) < 2 {
			continue
		}
		add("broker-duplicate-entity-id-"+realm+"-"+entityID,
			"Multiple SAML brokers share the same entity ID", model.Info, model.Certain,
			"Identity providers "+strings.Join(owners, ", ")+" in realm "+realm+" all use the entity ID "+entityID+". Duplicate entity IDs make issuer/entity validation ambiguous when more than one broker is reachable.",
			"Give every identity provider a distinct entity ID that matches the upstream IdP exactly.",
			"entityId="+entityID+"; aliases="+strings.Join(owners, ","))
	}
	for _, certKey := range samlBrokerSortedKeys(certOwners) {
		owners := certOwners[certKey]
		if len(owners) < 2 {
			continue
		}
		add("broker-duplicate-cert-"+realm+"-"+samlBrokerSlug(strings.Join(owners, "-")),
			"Multiple SAML brokers share the same signing certificate", model.Info, model.Certain,
			"Identity providers "+strings.Join(owners, ", ")+" in realm "+realm+" pin the same signing certificate. A shared trust anchor means compromise or rotation of one upstream key affects every broker that pins it.",
			"Pin per-IdP certificates and rotate each trust anchor independently unless the IdPs genuinely share a signing key.",
			"aliases="+strings.Join(owners, ","))
	}
	if len(automaticLink) > 0 {
		sort.Strings(automaticLink)
		sort.Strings(automaticLinkEvidence)
		add("broker-auto-link-"+realm,
			"SAML broker account linking is not restricted to link-only", model.Info, model.Certain,
			"Enabled SAML identity providers "+strings.Join(automaticLink, ", ")+" in realm "+realm+" do not set linkOnly, so a first broker login may automatically link an external identity to an existing local account. Combined with IdP-initiated SSO, unsolicited assertions become an account-linking surface. This records configuration context only; no broker login or linking attempt was performed.",
			"Enable Link Only on brokers unless automatic account linking is a documented requirement; review the first-broker-login flow and keep IdP-initiated SSO disabled where it is not needed.",
			"linkOnly=false for: "+strings.Join(automaticLinkEvidence, "; "))
	}
	return findings
}

// ---------------------------------------------------------------------------
// Admin REST API: SAML clients
// ---------------------------------------------------------------------------

type samlBrokerAdminClient struct {
	ClientID   string            `json:"clientId"`
	Protocol   string            `json:"protocol"`
	Enabled    *bool             `json:"enabled"`
	RootURL    string            `json:"rootUrl"`
	BaseURL    string            `json:"baseUrl"`
	Attributes map[string]string `json:"attributes"`
}

func (c samlBrokerAdminClient) enabled() bool {
	return c.Enabled == nil || *c.Enabled
}

func (m *samlBrokerHardening) auditAdminClients(ctx context.Context, tc *module.Context, token, realm string) []*model.Finding {
	endpoint := m.adminRealmURL(tc, realm, "/clients?first=0&max="+strconv.Itoa(samlBrokerMaxClients))
	raw, ok := m.adminGetRaw(ctx, tc, token, endpoint)
	if !ok {
		return nil
	}
	var clients []samlBrokerAdminClient
	if json.Unmarshal(raw, &clients) != nil {
		return nil
	}
	var findings []*model.Finding
	add := func(suffix, name string, severity model.Severity, confidence model.Confidence, description, remediation, evidence string) {
		if len(findings) >= samlBrokerMaxFindings {
			return
		}
		findings = append(findings, m.newFinding(tc, realm, endpoint, suffix, name, severity, confidence, description, remediation, evidence))
	}
	now := time.Now()
	acsOwners := map[string][]string{}
	for _, client := range clients {
		if !client.enabled() || !strings.EqualFold(strings.TrimSpace(client.Protocol), "saml") {
			continue
		}
		clientID := strings.TrimSpace(client.ClientID)
		if clientID == "" {
			continue
		}
		attrs := client.Attributes
		idSuffix := realm + "-" + samlBrokerSlug(clientID)
		serverSignature, _ := samlBrokerConfigLookup(attrs, "saml.server.signature")
		serverSignature = strings.ToLower(serverSignature)
		assertionSignature, _ := samlBrokerConfigLookup(attrs, "saml.assertion.signature")
		assertionSignature = strings.ToLower(assertionSignature)
		clientSignature, _ := samlBrokerConfigLookup(attrs, "saml.client.signature")
		clientSignature = strings.ToLower(clientSignature)
		signatureAlgorithm, _ := samlBrokerConfigLookup(attrs, "saml.signature.algorithm")
		acsPost, _ := samlBrokerConfigLookup(attrs, "saml_assertion_consumer_url_post")
		acsRedirect, _ := samlBrokerConfigLookup(attrs, "saml_assertion_consumer_url_redirect")
		acsArtifact, _ := samlBrokerConfigLookup(attrs, "saml_artifact_binding_url", "saml_assertion_consumer_url_artifact")
		sloPost, _ := samlBrokerConfigLookup(attrs, "saml_single_logout_service_url_post")
		sloRedirect, _ := samlBrokerConfigLookup(attrs, "saml_single_logout_service_url_redirect")
		signingCertificate, _ := samlBrokerConfigLookup(attrs, "saml.signing.certificate")
		idpInitiated, _ := samlBrokerConfigLookup(attrs, "saml_idp_initiated_sso_url_name")

		// Response/assertion signing requirements.
		if serverSignature == "false" && assertionSignature != "true" {
			add("client-unsigned-"+idSuffix,
				"SAML client "+clientID+" signs neither responses nor assertions", model.Medium, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") sets saml.server.signature=false and does not enable saml.assertion.signature, so neither the SAML response nor the assertion is signed. A relying party that accepts this client's SAML output cannot distinguish forged assertions from genuine ones.",
				"Enable Sign Documents (saml.server.signature) and Sign Assertions (saml.assertion.signature), then verify the client metadata/trust with the SP.",
				"clientId="+clientID+"; saml.server.signature=false; saml.assertion.signature="+samlBrokerOrNone(assertionSignature))
		} else if assertionSignature == "false" && serverSignature == "true" {
			add("client-assertion-unsigned-"+idSuffix,
				"SAML client "+clientID+" does not sign assertions", model.Info, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") signs the SAML response but not the individual assertions. Response-level signing protects the document, but assertion-level signing provides defense in depth against signature-wrapping mistakes in SP implementations.",
				"Enable Sign Assertions in addition to Sign Documents.",
				"clientId="+clientID+"; saml.server.signature=true; saml.assertion.signature=false")
		}
		if clientSignature == "false" {
			add("client-authn-unsigned-"+idSuffix,
				"SAML client "+clientID+" does not require signed authentication requests", model.Low, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") sets saml.client.signature=false, so unsigned authentication requests are accepted. An attacker able to reach the endpoint can tamper with request parameters (for example the ACS URL or relay state) that the SP relies on.",
				"Require Client signature and configure the SP signing certificate.",
				"clientId="+clientID+"; saml.client.signature=false")
		}
		if samlBrokerWeakAlgorithm(signatureAlgorithm) {
			add("client-sha1-"+idSuffix,
				"SAML client "+clientID+" uses a SHA-1 signature algorithm", model.Low, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") is configured with saml.signature.algorithm="+signatureAlgorithm+", a deprecated and collision-prone SHA-1 algorithm.",
				"Use RSA_SHA256 (or ECDSA_SHA256 and stronger) for SAML signatures.",
				"clientId="+clientID+"; saml.signature.algorithm="+signatureAlgorithm)
		}
		if signingCertificate != "" {
			switch cert, perr := samlBrokerParseCertificate(signingCertificate); {
			case perr != nil:
				add("client-cert-unparsable-"+idSuffix,
					"SAML client "+clientID+" signing certificate could not be parsed", model.Info, model.Certain,
					"The signing certificate configured on SAML client "+clientID+" is not a valid base64/X.509 certificate, so signing or trust configuration is likely broken.",
					"Re-import or re-configure a valid signing certificate.",
					"clientId="+clientID+"; parse error="+perr.Error())
			case now.After(cert.NotAfter):
				add("client-cert-expired-"+idSuffix,
					"SAML client "+clientID+" signing certificate is expired", model.Low, model.Certain,
					"The signing certificate configured on SAML client "+clientID+" has expired; signature validation fails or is disabled to work around it.",
					"Rotate the client signing certificate before expiry.",
					"clientId="+clientID+"; subject="+samlBrokerCertificateLabel(cert)+"; notAfter="+cert.NotAfter.UTC().Format(time.RFC3339))
			default:
				if samlBrokerCertificateWeakSignature(cert) {
					add("client-cert-sha1-"+idSuffix,
						"SAML client "+clientID+" signing certificate is signed with SHA-1", model.Info, model.Certain,
						"The signing certificate configured on SAML client "+clientID+" carries a SHA-1 based certificate signature, which modern trust stores reject.",
						"Reissue the certificate with a SHA-256 (or stronger) signature algorithm.",
						"clientId="+clientID+"; subject="+samlBrokerCertificateLabel(cert)+"; algorithm="+cert.SignatureAlgorithm.String())
				}
				if bits := samlBrokerWeakKeyBits(cert); bits > 0 {
					add("client-cert-weak-key-"+idSuffix,
						"SAML client "+clientID+" signing certificate uses a weak RSA key", model.Low, model.Certain,
						"The signing certificate configured on SAML client "+clientID+" uses a "+strconv.Itoa(bits)+"-bit RSA key; keys below 2048 bits do not provide adequate signature security.",
						"Rotate to an RSA key of at least 2048 bits (or an appropriate EC key).",
						"clientId="+clientID+"; subject="+samlBrokerCertificateLabel(cert)+"; RSA bits="+strconv.Itoa(bits))
				}
			}
		}

		// ACS endpoints: transport, presence, ambiguity and entity alignment.
		type endpointValue struct {
			key   string
			value string
		}
		acsEndpoints := []endpointValue{
			{"saml_assertion_consumer_url_post", acsPost},
			{"saml_assertion_consumer_url_redirect", acsRedirect},
			{"saml_artifact_binding_url", acsArtifact},
		}
		var acsPlaintext []string
		var acsURLs []string
		acsHosts := map[string]struct{}{}
		for _, ep := range acsEndpoints {
			if ep.value == "" {
				continue
			}
			acsURLs = append(acsURLs, ep.value)
			acsOwners[ep.value] = append(acsOwners[ep.value], clientID)
			if samlBrokerIsPlaintextHTTP(ep.value) {
				acsPlaintext = append(acsPlaintext, ep.key+"="+ep.value)
			}
			if host := samlBrokerURLHost(ep.value); host != "" {
				acsHosts[host] = struct{}{}
			}
		}
		if len(acsPlaintext) > 0 {
			add("client-acs-http-"+idSuffix,
				"SAML client "+clientID+" posts assertions to a plaintext HTTP ACS URL", model.Low, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") configures assertion consumer service endpoints over plaintext HTTP, exposing assertions (identity attributes, session identifiers) to network attackers.",
				"Use HTTPS ACS endpoints only.",
				"clientId="+clientID+"; "+strings.Join(acsPlaintext, "; "))
		}
		if len(acsURLs) == 0 {
			add("client-acs-missing-"+idSuffix,
				"SAML client "+clientID+" has no ACS URL configured", model.Info, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") has no assertion consumer service URL, so SAML login cannot complete and the client configuration is probably stale.",
				"Configure the SP ACS URL or remove the unused client.",
				"clientId="+clientID+"; ACS/artifact URLs are empty")
		} else {
			if len(acsHosts) > 1 {
				add("client-acs-ambiguous-"+idSuffix,
					"SAML client "+clientID+" configures ACS endpoints on multiple hosts", model.Info, model.Tentative,
					"SAML client "+clientID+" (realm "+realm+") configures assertion consumer/binding endpoints on "+strconv.Itoa(len(acsHosts))+" different hosts. Multiple delivery hosts make audience/entity validation harder to reason about and are a common source of misdelivered assertions.",
					"Keep a single intended ACS host per client, or document and verify each additional host explicitly.",
					"clientId="+clientID+"; ACS URLs="+strings.Join(acsURLs, ","))
			}
			if expectedHost := samlBrokerExpectedHost(clientID); expectedHost != "" {
				if _, ok := acsHosts[expectedHost]; !ok {
					add("client-acs-entity-mismatch-"+idSuffix,
						"SAML client "+clientID+" ACS host does not match its client/entity ID host", model.Info, model.Tentative,
						"The ACS host(s) configured on SAML client "+clientID+" do not include the host implied by its client ID/entity ID ("+expectedHost+"). Keycloak uses the client ID as the SAML audience/expected issuer context, so a host mismatch is a common cause of audience validation failures or overly broad acceptance.",
						"Confirm the ACS URL and expected audience/entity ID with the SP; keep them aligned.",
						"clientId="+clientID+"; expected host="+expectedHost+"; ACS URLs="+strings.Join(acsURLs, ","))
				}
			}
		}

		// SLO endpoints.
		var sloPlaintext []string
		for _, ep := range []endpointValue{
			{"saml_single_logout_service_url_post", sloPost},
			{"saml_single_logout_service_url_redirect", sloRedirect},
		} {
			if ep.value != "" && samlBrokerIsPlaintextHTTP(ep.value) {
				sloPlaintext = append(sloPlaintext, ep.key+"="+ep.value)
			}
		}
		if len(sloPlaintext) > 0 {
			add("client-slo-http-"+idSuffix,
				"SAML client "+clientID+" configures plaintext HTTP SLO URLs", model.Info, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") uses plaintext HTTP single logout endpoints, exposing logout messages and session identifiers in transit.",
				"Use HTTPS SLO endpoints.",
				"clientId="+clientID+"; "+strings.Join(sloPlaintext, "; "))
		}

		// IdP-initiated SSO context.
		if idpInitiated != "" {
			add("client-idp-initiated-"+idSuffix,
				"SAML client "+clientID+" accepts IdP-initiated SSO", model.Info, model.Certain,
				"SAML client "+clientID+" (realm "+realm+") is configured with an IdP-initiated SSO URL name, so unsolicited SAML responses are accepted. Unsolicited assertions cannot be tied to a request the SP initiated and are a classic replay/CSRF/linking surface.",
				"Disable IdP-initiated SSO if the service provider can initiate login; otherwise minimize account linking and validate assertion conditions strictly.",
				"clientId="+clientID+"; saml_idp_initiated_sso_url_name="+idpInitiated)
		}
	}

	// Shared ACS URLs across distinct SAML clients are an ambiguity signal.
	for _, acsURL := range samlBrokerSortedKeys(acsOwners) {
		owners := acsOwners[acsURL]
		if len(owners) < 2 {
			continue
		}
		add("clients-share-acs-"+realm+"-"+samlBrokerSlug(acsURL),
			"Multiple SAML clients share the same ACS URL", model.Info, model.Certain,
			"SAML clients "+strings.Join(owners, ", ")+" in realm "+realm+" share the assertion consumer service URL "+acsURL+". Unless the endpoint separates clients by audience/issuer, assertions for one client can be delivered to another client context.",
			"Give each SAML client a distinct ACS URL, or verify that the shared endpoint validates audience/recipient strictly per client.",
			"acs="+acsURL+"; clients="+strings.Join(owners, ","))
	}
	return findings
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func (m *samlBrokerHardening) adminRealmURL(tc *module.Context, realm, suffix string) string {
	return strings.TrimRight(tc.Target.BaseURL, "/") + "/admin/realms/" + url.PathEscape(realm) + suffix
}

// adminGetRaw performs exactly one read-only admin GET and returns the body on
// HTTP 200. Every failure (network error, 401/403, other status) is treated as
// "not visible" so the module stays quiet instead of claiming a missing control.
func (m *samlBrokerHardening) adminGetRaw(ctx context.Context, tc *module.Context, token, endpoint string) ([]byte, bool) {
	resp, err := tc.HTTP.Get(ctx, endpoint,
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+token),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != http.StatusOK {
		return nil, false
	}
	return resp.Body, true
}

// samlBrokerSigningCertificateValues returns the normalized certificate values
// of signing KeyDescriptor entries (use="signing" or no use attribute).
func samlBrokerSigningCertificateValues(descriptors []samlBrokerKeyDescriptor) []string {
	var out []string
	for _, descriptor := range descriptors {
		use := strings.ToLower(strings.TrimSpace(descriptor.Use))
		if use != "" && use != "signing" {
			continue
		}
		cert := samlBrokerCertificateKey(descriptor.Certificate)
		if cert == "" {
			continue
		}
		out = append(out, cert)
	}
	return out
}

// samlBrokerCertificateSet returns the sorted distinct certificate values and
// the total number of entries (so duplicates can be reported).
func samlBrokerCertificateSet(values []string) (distinct []string, total int) {
	seen := map[string]struct{}{}
	for _, value := range values {
		key := samlBrokerCertificateKey(value)
		if key == "" {
			continue
		}
		total++
		seen[key] = struct{}{}
	}
	distinct = make([]string, 0, len(seen))
	for value := range seen {
		distinct = append(distinct, value)
	}
	sort.Strings(distinct)
	return distinct, total
}

// samlBrokerCertificateKey strips whitespace from a base64 certificate so the
// same key published with different line wrapping is treated as one entry.
func samlBrokerCertificateKey(raw string) string {
	return strings.Join(strings.Fields(raw), "")
}

// samlBrokerParseCertificate accepts a PEM block or bare base64 X.509
// certificate (the two shapes used by SAML metadata and the Admin REST API).
func samlBrokerParseCertificate(raw string) (*x509.Certificate, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("empty certificate")
	}
	if block, _ := pem.Decode([]byte(trimmed)); block != nil {
		return x509.ParseCertificate(block.Bytes)
	}
	compact := samlBrokerCertificateKey(trimmed)
	if der, err := base64.StdEncoding.DecodeString(compact); err == nil {
		return x509.ParseCertificate(der)
	}
	pemBlock := "-----BEGIN CERTIFICATE-----" + compact + "-----END CERTIFICATE-----"
	if block, _ := pem.Decode([]byte(pemBlock)); block != nil {
		return x509.ParseCertificate(block.Bytes)
	}
	return nil, fmt.Errorf("not PEM or base64 X.509 data")
}

func samlBrokerCertificateLabel(cert *x509.Certificate) string {
	if cert == nil {
		return "unknown"
	}
	label := strings.TrimSpace(cert.Subject.CommonName)
	if label == "" {
		label = strings.TrimSpace(cert.Subject.String())
	}
	if label == "" {
		label = "unknown"
	}
	if len(label) > 120 {
		label = label[:120]
	}
	return label
}

func samlBrokerCertificateWeakSignature(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	switch cert.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

// samlBrokerWeakKeyBits returns the RSA key size when it is below 2048 bits and
// 0 otherwise (non-RSA keys are not size-checked here).
func samlBrokerWeakKeyBits(cert *x509.Certificate) int {
	if cert == nil {
		return 0
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
		if bits := pub.N.BitLen(); bits > 0 && bits < 2048 {
			return bits
		}
	}
	return 0
}

// samlBrokerAlgorithmAttributes collects every Algorithm attribute value from
// the XML document (SignatureMethod, DigestMethod, CanonicalizationMethod, ...).
func samlBrokerAlgorithmAttributes(raw []byte) []string {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var out []string
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		for _, attr := range start.Attr {
			if strings.EqualFold(attr.Name.Local, "Algorithm") {
				if value := strings.TrimSpace(attr.Value); value != "" {
					out = append(out, value)
				}
			}
		}
	}
	return out
}

// samlBrokerWeakAlgorithms returns the sorted SHA-1 based algorithm identifiers
// advertised by an XML document.
func samlBrokerWeakAlgorithms(raw []byte) []string {
	seen := map[string]struct{}{}
	for _, algorithm := range samlBrokerAlgorithmAttributes(raw) {
		if samlBrokerWeakAlgorithm(algorithm) {
			seen[algorithm] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for algorithm := range seen {
		out = append(out, algorithm)
	}
	sort.Strings(out)
	return out
}

// samlBrokerWeakAlgorithm reports whether an algorithm identifier (for example
// RSA_SHA1 or http://www.w3.org/2000/09/xmldsig#rsa-sha1) is SHA-1 based.
func samlBrokerWeakAlgorithm(algorithm string) bool {
	normalized := strings.ToLower(strings.TrimSpace(algorithm))
	if normalized == "" {
		return false
	}
	return strings.Contains(normalized, "sha1") ||
		strings.Contains(normalized, "sha-1") ||
		strings.Contains(normalized, "sha_1")
}

func samlBrokerPlaintextEndpoints(endpoints []samlBrokerEndpoint) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, endpoint := range endpoints {
		location := strings.TrimSpace(endpoint.Location)
		if !samlBrokerIsPlaintextHTTP(location) {
			continue
		}
		if _, ok := seen[location]; ok {
			continue
		}
		seen[location] = struct{}{}
		out = append(out, location)
	}
	sort.Strings(out)
	return out
}

func samlBrokerMismatchedEndpointHosts(endpoints []samlBrokerEndpoint, wantHost string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, endpoint := range endpoints {
		location := strings.TrimSpace(endpoint.Location)
		host := samlBrokerURLHost(location)
		if location == "" || host == "" || wantHost == "" || host == wantHost {
			continue
		}
		if _, ok := seen[location]; ok {
			continue
		}
		seen[location] = struct{}{}
		out = append(out, location)
	}
	sort.Strings(out)
	return out
}

func samlBrokerIsPlaintextHTTP(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "http://") {
		return false
	}
	return !samlBrokerIsLoopback(trimmed)
}

func samlBrokerIsLoopback(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func samlBrokerURLHost(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// samlBrokerExpectedHost derives the host a SAML client ID/entity ID implies.
// Keycloak uses the client ID as the SAML audience, and SAML client IDs are
// frequently URLs (https://sp.example.com) or bare hostnames. Opaque client IDs
// such as "my-sp" yield an empty host and are skipped by the alignment check.
func samlBrokerExpectedHost(clientID string) string {
	trimmed := strings.TrimSpace(clientID)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t") {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		return samlBrokerURLHost(trimmed)
	}
	if strings.Contains(trimmed, "/") || strings.Contains(trimmed, ":") {
		return ""
	}
	if !strings.Contains(trimmed, ".") {
		return ""
	}
	return strings.ToLower(trimmed)
}

// samlBrokerConfigLookup returns the first non-empty value among the candidate
// keys, with a case-insensitive fallback for keys written by older Keycloak
// versions or realm exports.
func samlBrokerConfigLookup(config map[string]string, keys ...string) (string, bool) {
	if len(config) == 0 {
		return "", false
	}
	for _, key := range keys {
		if value, ok := config[key]; ok {
			return strings.TrimSpace(value), true
		}
	}
	for existing, value := range config {
		for _, key := range keys {
			if strings.EqualFold(existing, key) {
				return strings.TrimSpace(value), true
			}
		}
	}
	return "", false
}

func samlBrokerFinalize(findings []*model.Finding, max int) []*model.Finding {
	seen := map[string]struct{}{}
	out := make([]*model.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding == nil {
			continue
		}
		key := finding.ID
		if key == "" {
			key = finding.Name + "|" + finding.Realm + "|" + finding.Endpoint
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, finding)
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out
}

func samlBrokerSlug(raw string) string {
	var builder strings.Builder
	for _, r := range strings.ToLower(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			builder.WriteRune(r)
		default:
			builder.WriteRune('-')
		}
	}
	out := builder.String()
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	out = strings.Trim(out, "-")
	if out == "" {
		out = "unknown"
	}
	if len(out) > 100 {
		out = strings.Trim(out[:100], "-")
	}
	return out
}

func samlBrokerSortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func samlBrokerOrNone(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "(unset)"
	}
	return trimmed
}

func samlBrokerBool(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true":
		return "true"
	case "false":
		return "false"
	default:
		return "(unset)"
	}
}
