package checks

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// jwksAudit checks the public JWKS for dangerous key material: symmetric keys
// exposed in a public key set, private key components, insufficient RSA key
// sizes and stale signing certificates.
type jwksAudit struct{ module.Base }

func (m *jwksAudit) Info() module.Info {
	return module.Info{
		ID:          "core-jwks-audit",
		Name:        "JSON Web Key Set key hygiene",
		Description: "Fetches each realm's public JWKS and reports exposed symmetric/private key material, RSA keys below 2048 bits, expired signing certificates and missing/duplicate key identifiers.",
		Severity:    model.High,
		Category:    "misconfig",
		Tags:        []string{"keycloak", "jwt", "jwks", "keys", "crypto"},
		References: []string{
			"https://www.rfc-editor.org/rfc/rfc7517",
			"https://www.rfc-editor.org/rfc/rfc8725",
		},
		Remediation: "Never publish symmetric or private keys in a JWKS; use RSA >= 2048 bits or modern EC/EdDSA keys, rotate certificates before expiry and give every signing key a unique kid.",
		Source:      "native",
	}
}

func (m *jwksAudit) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil {
		return nil, nil
	}
	realms := tc.Target.RealmsOrPrimary()
	if len(realms) > 3 {
		realms = realms[:3]
	}
	var findings []*model.Finding
	for _, realm := range realms {
		endpoint := tc.Target.Endpoint(realm, "jwks")
		if endpoint == "" {
			endpoint = tc.Target.RealmPath(realm, "protocol/openid-connect/certs")
		}
		resp, err := tc.HTTP.Get(ctx, endpoint, httpclient.WithNoCache(), httpclient.WithFollowRedirects(true))
		if err != nil || resp == nil || resp.Status != 200 {
			continue
		}
		var doc struct {
			Keys []map[string]any `json:"keys"`
		}
		if json.Unmarshal(resp.Body, &doc) != nil {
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
		if len(doc.Keys) == 0 {
			add("no-keys", "JWKS contains no keys", model.Low,
				"Clients cannot validate tokens if the realm publishes no signing keys.", "keys=[]")
			continue
		}
		seenKids := map[string]bool{}
		now := time.Now()
		for index, key := range doc.Keys {
			kid, _ := key["kid"].(string)
			kty, _ := key["kty"].(string)
			label := fmt.Sprintf("#%d kty=%s kid=%q", index, kty, kid)
			if strings.EqualFold(kty, "oct") {
				add("symmetric-key", "JWKS exposes a symmetric (oct) key", model.Critical,
					"A public JWKS must never contain a symmetric key; anyone who can read the JWKS can forge tokens.", label)
			}
			for _, privateField := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
				if value, ok := key[privateField].(string); ok && strings.TrimSpace(value) != "" {
					add("private-key-material", "JWKS exposes private key material", model.Critical,
						"The public key set contains private key components; signing keys can be extracted and used to mint arbitrary tokens.", label+" field="+privateField)
					break
				}
			}
			if strings.EqualFold(kty, "RSA") {
				if n, _ := key["n"].(string); n != "" {
					if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n, "=")); err == nil {
						bits := new(big.Int).SetBytes(raw).BitLen()
						if bits < 2048 {
							add("weak-rsa", "JWKS contains an RSA key below 2048 bits", model.High,
								"Short RSA moduli can be factored, allowing token forgery with the realm's signing key.", fmt.Sprintf("RSA modulus is %d bits (%s)", bits, label))
						}
					}
				}
			}
			if x5c, ok := key["x5c"].([]any); ok && len(x5c) > 0 {
				if certB64, ok := x5c[0].(string); ok && certB64 != "" {
					if der, err := base64.StdEncoding.DecodeString(certB64); err == nil {
						if cert, err := x509.ParseCertificate(der); err == nil {
							switch {
							case now.After(cert.NotAfter):
								add("expired-cert", "JWKS signing certificate is expired", model.Low,
									"An expired signing certificate breaks trust validation or is silently ignored by clients.", fmt.Sprintf("certificate %q expired at %s", cert.Subject.CommonName, cert.NotAfter.Format(time.RFC3339)))
							case cert.NotAfter.Sub(now) < 30*24*time.Hour:
								add("expiring-cert", "JWKS signing certificate expires within 30 days", model.Info,
									"Certificate rotation should happen before expiry to avoid token validation outages.", fmt.Sprintf("certificate %q expires at %s", cert.Subject.CommonName, cert.NotAfter.Format(time.RFC3339)))
							}
						}
					}
				}
			}
			if kid == "" {
				add("missing-kid", "JWKS key has no kid", model.Low,
					"Key identifiers are required for reliable key selection and rotation; a missing kid can cause algorithm/key confusion.", label)
			} else if seenKids[kid] {
				add("duplicate-kid", "JWKS contains duplicate kid values", model.Low,
					"Duplicate key identifiers make key selection ambiguous and help algorithm-confusion attacks.", label)
			}
			if kid != "" {
				seenKids[kid] = true
			}
		}
	}
	return findings, nil
}
