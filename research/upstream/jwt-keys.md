# Keycloak JWT, signing-key and bug-bounty research (2026-11-25)

Scope: JWT/key configuration errors publicly discussed for Keycloak, and the
bug-bounty-style findings they enable. Sources were fetched from the public
internet and treated as untrusted data. No exploit traffic was sent to any
third-party target; active checks in keyclohack are read-only and use the
scanner's own token.

## Sources

| Source | What it contributes |
|---|---|
| [CVE-2026-11800 PoC](https://github.com/fixedbyreboot/CVE-2026-11800-POC) / [GHSA-j97h-3f8r-mrjr](https://github.com/keycloak/keycloak/security/advisories/GHSA-j97h-3f8r-mrjr) | JWT authorization-grant algorithm confusion: hardcoded IdP public key + unpinned `jwtAuthorizationGrantAssertionSignatureAlg` accepts HS256 assertions keyed with the public key DER, minting tokens for federated users. Fixed 26.6.4. |
| [keycloak#45728](https://github.com/keycloak/keycloak/issues/45728) | Unauthenticated `/admin/{realm}/console/config` leaks the security-admin-console client secret if that client is made confidential. |
| [keycloak#49220](https://github.com/keycloak/keycloak/issues/49220) | Admin client GET endpoints return raw client secrets to `view-clients` holders. |
| [Phase Two OIDC Discovery Inspector](https://phasetwo.io/tools/oidc-discovery/) | Discovery checks: issuer match, required metadata, HTTPS everywhere, S256 PKCE, unsafe algorithms, lifecycle endpoints, JWKS key verification, implicit/password grant notes. |
| [ContextIQ OIDC discovery audit](https://contextiq.trango-compute.com/blog/audit-openid-connect-discovery-document-openid-configuration) | 9-field audit: issuer, PKCE, implicit response types, legacy grants, signing algs, JWKS keys, client auth methods, PAR/issuer-response/request_uri hardening, agent-era metadata. |
| [Skycloak JWT vulnerabilities](https://skycloak.io/blog/jwt-vulnerabilities-algorithm-confusion-none-alg/) | `alg:none`, RS256→HS256 confusion, weak HMAC secrets, attacker-supplied `jwk`/`jku`/`kid`, iss/aud/exp validation. |
| [VulnRadar realm signing key](https://vulnradar.dev/checks/secret-keycloak-realm-key) | A leaked realm RSA/EC private key lets attackers mint tokens for any user; secret-scanning territory, not live-target detection. |
| [Phase Two client checker](https://phasetwo.io/tools/keycloak-client-checker/) | Client-level redirect/origin/grant/PKCE/SAML checks already mapped in `batch-b.md`. |

## Mapped checks added to keyclohack

| Check | Module | Bug-bounty class |
|---|---|---|
| Discovery issuer mismatch/HTTP issuer | `core-oidc-discovery-audit` | issuer-confusion / proxy misconfig |
| Missing/weak PKCE, implicit response types, HMAC-only or `none` signing advertisements, plaintext endpoints/JWKS, request_uri registration, RFC 9207 issuer response | `core-oidc-discovery-audit` | OIDC/JWT hardening |
| Public JWKS exposing `oct` keys or private components (`d/p/q/...`), RSA < 2048, expired/expiring certs, missing/duplicate kid | `core-jwks-audit` | key leakage / weak keys |
| Unsigned `alg:none` token accepted by a read-only resource endpoint | `core-jwt-signature-selftest` | JWT signature bypass |
| HS256 token signed with the realm public key accepted (algorithm confusion) | `core-jwt-signature-selftest` | JWT algorithm confusion |
| Realm default signature algorithm symmetric/none, weak/expired active realm key | `core-authenticated-config-audit` | weak signing config |
| Long access/SSO/offline token lifetimes, missing refresh-token rotation/reuse limits | `core-authenticated-config-audit` | token replay/rotation |
| IdP hardcoded public key with unpinned JWT assertion algorithm (CVE-2026-11800 precondition) | `core-authenticated-config-audit` | federated token forgery |
| Admin API client list returns raw client secret | `core-authenticated-config-audit` | client secret disclosure |
| Unauthenticated admin console config leaks a client secret | `keycloak-admin-console-config-secret-leak` (YAML) | secret exposure / ATO |
| Existing `alg:none` advertisement | `keycloak-oidc-unsigned-alg-none` (YAML) + `core-cve-database` | unsigned ID tokens |

## Safety model

- Discovery/JWKS/OIDC checks: unauthenticated GETs only.
- JWT self-test: requires a token the scanner already holds (supplied admin
  credentials or a brute-forced credential); sends `alg:none` and
  public-key-HS256 variants to a read-only endpoint (userinfo or
  `/admin/realms`). It never changes state, never submits passwords and never
  stores tokens in the report.
- Admin audit: read-only Admin REST GETs; client secrets are never stored in
  reports (presence only is reported).
- No algorithm-confusion exploitation beyond token validation self-test; no
  token minting for other users; no key extraction.

## Not implemented / limits

- Attacker-supplied `jku`/`x5u` URL fetching is vendor-specific and can be
  SSRF-like; no outbound canary infrastructure is assumed.
- Private realm signing keys leaked in source code (VulnRadar check) are a
  code-repository secret-scanning problem, not a live Keycloak probe.
- Keycloak's own token validation internals can change; the self-test reports
  only direct 200 acceptance and skips inconclusive endpoints.
