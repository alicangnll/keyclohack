# SAML broker and client hardening (read-only)

`core-saml-broker-hardening` is a native keyclohack module that reports
conservative SAML hardening observations for a Keycloak realm's identity-provider
brokers, SAML clients and public SAML entity descriptor. It is a configuration
and metadata review: it records what the realm advertises and how SAML clients
are configured, and deliberately does not attempt to prove signature-bypass,
assertion-forgery or replay vulnerabilities.

- **Module ID:** `core-saml-broker-hardening`
- **Category:** `misconfig` (tagged `saml`, `broker`, `metadata`, `hardening`)
- **Severity ceiling:** `Medium` (no `High`/`Critical` findings, no claimed CVEs)
- **Read-only:** yes (`Unsafe=false`); every request is a GET
- **Inputs:** public SAML descriptor, plus read-only Admin REST representations
  when an admin token is supplied

## Data sources

| Source | Request | Auth | Notes |
|---|---|---|---|
| Public SAML descriptor | `GET {base}/realms/{realm}/protocol/saml/descriptor` | none | Parsed as a SAML 2.0 `EntityDescriptor`; both `IDPSSODescriptor` and `SPSSODescriptor` shapes are supported. This is public metadata: it proves SAML is configured, not that a broker flow is reachable. |
| SAML identity-provider brokers | `GET {base}/admin/realms/{realm}/identity-provider/instances` | `Authorization: Bearer <admin token>` | Only `providerId=saml` and enabled brokers are audited. |
| SAML clients | `GET {base}/admin/realms/{realm}/clients?first=0&max=200` | `Authorization: Bearer <admin token>` | Only enabled clients with `protocol=saml` are audited. Client attribute map is read-only, including signing/algorithm/ACS/SLO/IdP-initiated flags. |

Bounds: at most 3 realms, 200 clients per realm and 120 findings per run. A
realm whose descriptor or admin representation is unavailable is skipped
quietly; the module never claims a missing control without an observation.

## Check inventory

### Public SAML descriptor

| Check | Severity | Trigger |
|---|---|---|
| entity ID missing | Info | `EntityDescriptor` has no `entityID` |
| entity ID uses HTTP | Low | `entityID` starts with `http://` |
| entity ID host differs from deployment host | Info (tentative) | Entity-ID host ≠ scanned target host (vanity entity IDs are common; this is alignment context) |
| IdP does not require signed AuthnRequests | Low | `WantAuthnRequestsSigned="false"` |
| IdP does not advertise a signed-request requirement | Info | `WantAuthnRequestsSigned` absent (SAML metadata default is false) |
| SP does not sign AuthnRequests | Low | `AuthnRequestsSigned="false"` |
| SP does not advertise signed AuthnRequests | Info | `AuthnRequestsSigned` absent |
| metadata is not XML-signed | Info | No `ds:Signature` on the descriptor or descriptor block |
| SHA-1 metadata algorithm | Low | Any XML `Algorithm` attribute uses SHA-1 (signature/digest method) |
| no signing certificate | Info | No signing `KeyDescriptor`/`X509Certificate` |
| multiple distinct signing certificates | Info | More than one distinct signing certificate published (ambiguous trust anchors / unfinished rollover) |
| duplicate signing certificate entries | Info | The same certificate appears in multiple signing KeyDescriptors |
| certificate unparsable | Info | Certificate is not valid base64/X.509 |
| certificate expired | Low | `NotAfter` in the past |
| certificate not yet valid | Info | `NotBefore` in the future |
| certificate signed with SHA-1 | Info | X.509 `SignatureAlgorithm` is SHA-1 based |
| weak RSA key | Low | Signing certificate uses an RSA key below 2048 bits |
| SSO endpoint over HTTP | Low | Any `SingleSignOnService` location is non-loopback `http://` |
| ACS endpoint over HTTP | Low | Any `AssertionConsumerService` location is non-loopback `http://` |
| SLO endpoint over HTTP | Info | Any `SingleLogoutService` location is non-loopback `http://` |
| ACS host differs from entity-ID host | Info (tentative) | ACS host ≠ `entityID` host (audience/entity alignment heuristic) |

### Admin REST: SAML identity-provider brokers

| Check | Severity | Trigger |
|---|---|---|
| broker does not validate signatures | Medium | `validateSignature="false"` on an enabled SAML broker |
| no explicit validation and no pinned certificate | Info | `validateSignature` unset and neither `signingCertificate` nor `certificate` configured (trust depends entirely on imported metadata) |
| broker does not require signed assertions | Low | `wantAssertionsSigned="false"` |
| broker uses SHA-1 signature algorithm | Low | `signatureAlgorithm` (or `saml.signature.algorithm`) is SHA-1 based |
| pinned certificate unparsable | Info | Configured signing certificate is not valid base64/X.509 |
| pinned certificate expired | Low | `NotAfter` in the past |
| pinned certificate signed with SHA-1 | Info | X.509 `SignatureAlgorithm` is SHA-1 based |
| pinned certificate weak RSA key | Low | RSA key below 2048 bits |
| entity ID missing | Info | `entityId` unset |
| entity-ID host differs from SSO host | Info (tentative) | Both values present and their hosts differ |
| SSO URL over HTTP | Low | `singleSignOnServiceUrl` is non-loopback `http://` |
| SLO URL over HTTP | Info | `singleLogoutServiceUrl` is non-loopback `http://` |
| duplicate broker entity IDs | Info | Two or more enabled SAML brokers share the same `entityId` |
| brokers share a signing certificate | Info | Two or more enabled SAML brokers pin the same certificate |
| account linking is not link-only | Info | Enabled SAML broker(s) have `linkOnly=false` (IdP-initiated / automatic-linking context) |

### Admin REST: SAML clients

| Check | Severity | Trigger |
|---|---|---|
| client signs neither responses nor assertions | Medium | `saml.server.signature="false"` and `saml.assertion.signature` is not `"true"` |
| client does not sign assertions | Info | Response signing enabled (`saml.server.signature="true"`) but `saml.assertion.signature="false"` |
| client does not require signed AuthnRequests | Low | `saml.client.signature="false"` |
| client uses SHA-1 signature algorithm | Low | `saml.signature.algorithm` is SHA-1 based (e.g. `RSA_SHA1`) |
| client signing certificate unparsable / expired | Info / Low | `saml.signing.certificate` invalid or expired |
| client signing certificate SHA-1 / weak RSA key | Info / Low | X.509 signature algorithm or RSA key size |
| ACS URL over HTTP | Low | Any of `saml_assertion_consumer_url_post`, `saml_assertion_consumer_url_redirect`, `saml_artifact_binding_url` is non-loopback `http://` |
| no ACS URL configured | Info | All ACS/artifact URL attributes empty |
| ACS endpoints on multiple hosts | Info (tentative) | Configured ACS URLs resolve to more than one host |
| ACS host differs from client/entity-ID host | Info (tentative) | ACS host does not include the host implied by the client ID (Keycloak uses the client ID as the SAML audience) |
| SLO URL over HTTP | Info | `saml_single_logout_service_url_post` / `..._redirect` is non-loopback `http://` |
| IdP-initiated SSO enabled | Info | `saml_idp_initiated_sso_url_name` is set |
| clients share an ACS URL | Info | Two or more enabled SAML clients use the same ACS URL (audience separation must be verified) |

## Severity and confidence policy

- Nothing above **Medium** is emitted. A SAML configuration observation is
  hardening context, not proof of exploitability, and this module does not send
  an assertion, so it cannot demonstrate a signature bypass.
- Findings observed directly in configuration/metadata are **certain**. Host
  alignment heuristics (entity-ID/ACS/SSO host comparisons) are **tentative**
  because delegated/DNS-split deployments are legitimate.
- No CVE identifiers are claimed. Related SAML broker CVEs are tracked by the
  CVE database and advisory modules, not by this hardening module.
- Missing visibility is not a finding: 401/403/404/non-JSON admin responses and
  unparsable descriptors produce no findings for that source.

## Safety envelope

The module is deliberately read-only and non-invasive:

- Only HTTP **GET** requests are issued. There are no POSTs, form submissions,
  metadata imports, broker logins, client registrations or configuration writes.
- It never forges, replays or mutates SAML assertions, and never attempts XML
  signature wrapping (XSW), assertion injection or signature-bypass testing.
- No SAML endpoint of the target is exercised with a real assertion; only the
  public descriptor and read-only admin representations are read.
- The admin bearer token is sent only in the `Authorization` header, redirects
  are not followed on admin requests, and the token is never written into a
  finding, evidence string or URL.
- Realm/client/request counts and the finding list are bounded.

The tests assert these properties: all recorded requests must be GET with zero
request body bytes, and the admin token must not appear in any finding field or
request URL.

## Usage

```bash
# Public descriptor only (unauthenticated scan)
./bin/keyclohack scan -u https://sso.example.com -m core-saml-broker-hardening

# Public descriptor + SAML broker/client configuration (requires a read token)
./bin/keyclohack scan -u https://sso.example.com --admin-token "$KC_TOKEN" \
  -m core-saml-broker-hardening
```

The module is registered in `internal/checks/checks.go` and participates in
normal `--modules`/`--tags`/`--severity` selection like every other native
module; it is not marked `unsafe` and needs no `--unsafe` flag.

## Testing

```bash
gofmt -l internal/checks/saml_broker.go internal/checks/saml_broker_test.go
go test ./internal/checks/ -run 'TestSAMLBrokerHardening' -v
```

The httptest suite covers:

- a weak public IdP descriptor (expired certificate, multiple/duplicate signing
  certificates, SHA-1 algorithm, HTTP SSO/SLO, unsigned-request requirement,
  HTTP entity ID, entity-ID host mismatch);
- an unsigned SP descriptor with HTTP and out-of-entity ACS endpoints, plus a
  1024-bit RSA signing certificate;
- an admin API fixture with an unsigned SHA-1 broker, expired pinned
  certificate, duplicate entity ID/certificate across brokers, non-link-only
  account linking, and SAML clients with unsigned assertions, SHA-1, HTTP
  ACS/SLO, IdP-initiated SSO, shared ACS URL and ACS/entity-ID mismatch;
- quiet behavior without a token, on 401/403 admin responses and on malformed
  descriptors;
- the GET-only/no-body safety assertion and token non-leakage assertion;
- the conservative severity ceiling (≤ Medium), empty CVE lists, unique finding
  IDs and module metadata (native, read-only, `misconfig`).

## Relationship to existing modules

| Module | Overlap | Difference |
|---|---|---|
| `core-saml-metadata-audit` | Public descriptor checks (certificate, SHA-1, HTTP endpoints) | That module reports basic metadata weaknesses at Info/Low; this module adds broker/client configuration, key ambiguity, entity/ACS alignment, metadata-signing context and a conservative severity ceiling. |
| `core-authenticated-config-audit` | SAML client signing flags | The config audit emits aggressive Critical/High findings for unsigned SAML clients; this hardening module caps at Medium and adds broker-side and metadata-side observations. |
| `core-admin-advisory-audit` | Broker signature validation and link-only context | The advisory module focuses on vulnerability-class context/CVE-adjacent configuration; this module focuses on SAML hardening alignment and conservative remediation. |
| kcwarden SAML client auditors | Client attribute checks | kcwarden consumes offline realm exports; this module reads live public metadata and read-only admin API responses. |

## Out of scope (deliberately)

- Forging, replaying or mutating SAML assertions/requests.
- XML signature wrapping, comment/namespace injection or signature-bypass testing.
- Completing a broker login or exercising an IdP-initiated flow.
- Importing IdP metadata, registering clients or changing any configuration.
- Claiming exploitability or CVE association from configuration alone.

## References

- Keycloak Server Administration Guide - SAML:
  https://www.keycloak.org/docs/latest/server_admin/#_saml
- Keycloak Securing Applications and Services Guide - SAML 2.0:
  https://www.keycloak.org/docs/latest/securing_apps/#_saml-2-0
- OASIS SAML 2.0 Metadata specification:
  https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf
- OWASP SAML Security Cheat Sheet:
  https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html
