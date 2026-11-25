# OAuth/OIDC enumeration, OAuth attacks and proxy SSRF

This page maps the techniques from three public references to implemented
keyclohack features, with safety boundaries and deliberate exclusions.

Sources:

- Pentest Book - OIDC enumeration:
  https://www.pentest-book.com/enumeration/webservices/oidc-open-id-connect#keycloak
- Pentest Book - OAuth/PKCE attacks:
  https://www.pentest-book.com/enumeration/web/oauth-attacks#oauth-testing-tools
- HackTricks - SSRF, reverse proxies that accept absolute URLs in the request
  line (open forward proxy):
  https://hacktricks.wiki/en/pentesting-web/ssrf-server-side-request-forgery/index.html#reverse-proxies-that-accept-absolute-urls-in-the-request-line-open-forward-proxy

## Integration plan and status

| Phase | Feature | Where | Status |
|---|---|---|---|
| 1 | OIDC discovery + OAuth 2.0 Authorization Server Metadata + WebFinger probes | recon | done |
| 2 | Capability extraction: scopes, claims, grants, response types/modes, PKCE methods, client auth methods, DCR/PAR/device/CIBA endpoints | recon (discover --json), OIDC audit | done |
| 3 | Hardening findings: DCR, legacy grants, device/CIBA/PAR exposure, token-endpoint CORS | core-oidc-discovery-audit | done |
| 4 | Client enumeration with token-endpoint oracle and authorization-endpoint error differential | core-client-enumeration | done |
| 5 | Active redirect_uri bypass matrix against configured clients (admin token) | core-oauth-redirect-uri-bypass | done |
| 6 | Absolute-form request-line SSRF probe: differential, local canary, OOB probe | core-absolute-url-request-line-ssrf | done |
| 7 | Documentation, tests and safe defaults | this page / tests | done |

## OIDC/OAuth discovery

For every discovered realm keyclohack now collects:

- OIDC discovery document (existing) and RFC 8414 OAuth authorization-server
  metadata (realms/{realm}/.well-known/oauth-authorization-server).
- WebFinger (passive 200/400/404 probe only; no email enumeration).
- scopes_supported, claims_supported, grant_types_supported,
  response_types_supported, response_modes_supported,
  token_endpoint_auth_methods_supported, code_challenge_methods_supported.
- Endpoints: authorization, token, userinfo, JWKS, registration, introspection,
  revocation, end-session, device authorization, PAR, CIBA.
- Hardening flags: request_parameter_supported, request_uri_parameter_supported,
  require_request_uri_registration, require_pushed_authorization_requests,
  authorization_response_iss_parameter_supported.

The console reports a capability block per realm; discover --json exposes the
same data under each realm (response_types, response_modes,
token_endpoint_auth_methods, code_challenge_methods, claims_supported,
oauth_authorization_server_metadata, webfinger).

### Newly added hardening findings

core-oidc-discovery-audit now also reports:

- Dynamic client registration advertised (Low): RFC 7591 endpoint present;
  verify that registration requires authentication and cannot redirect to
  attacker-controlled URIs.
- Device authorization grant enabled (Info): device-code phishing surface.
- CIBA enabled (Info): out-of-band authentication spam/consent surface.
- PAR enabled (Info): hardening feature, but a pre-authentication endpoint.
- Legacy OAuth grants advertised (Low): implicit/password grants.
- PKCE plain method advertised (Low): S256 is present but the weaker plain
  code-challenge method is also accepted.
- Token endpoint CORS allows cross-origin reads (Low/Medium): reflects an
  arbitrary Origin with/without credentials; browser token theft risk.

## Client discovery

The token-endpoint oracle (existing) is now complemented by an
authorization-endpoint error differential:

1. Token endpoint with an invalid authorization code classifies clients.
2. If the token endpoint says invalid_client, keyclohack asks the authorization
   endpoint with a syntactically valid but unregistered redirect URI. Keycloak
   answers Client not found for unknown clients and Invalid parameter:
   redirect_uri (or serves a login page) for known clients; the latter is
   recorded as a client found via the authorization-endpoint oracle.

This catches public/disabled-grant clients that the token oracle misses. It is
read-only and sends no credentials.

## Active redirect_uri bypass matrix

Module: core-oauth-redirect-uri-bypass (High, authenticated, admin token
required).

For each OIDC client with an authorization-code/implicit flow and configured
redirect URIs, keyclohack:

1. Establishes a control with https://keyclohack.invalid/kcw-control-<nonce>
   and requires it to be rejected.
2. Tests a bounded set of bypass variants derived from the registered URI:
   - arbitrary host suffix .keyclohack.invalid;
   - userinfo injection registered@keyclohack.invalid;
   - query injection ?next=https://keyclohack.invalid;
   - encoded path traversal ending in @keyclohack.invalid;
   - HTTP scheme downgrade from HTTPS;
   - wildcard replacement for registered * URIs;
   - fragment injection #@keyclohack.invalid.
3. Reports a finding only for a variant the server accepts while the control is
   rejected. Severity is High for arbitrary-host/userinfo/traversal/wildcard
   acceptance and Medium for downgrade/query/fragment acceptance.

Only the reserved .invalid domain is used; keyclohack never causes the target to
fetch a real attacker host and never completes a login or exchanges a code.

## Absolute-form request-line SSRF

Module: core-absolute-url-request-line-ssrf (High, unauthenticated).

HackTricks describes reverse proxies that accept an absolute-form request line
(GET http://127.0.0.1:8080/path HTTP/1.1) and forward the URL instead of
rejecting/rewriting it, turning the proxy into a pre-auth forward proxy
(a full-read SSRF).

keyclohack implements:

1. Differential probe - raw HTTP/1.1 absolute-form GET to a closed loopback
   port (http://127.0.0.1:1/kcw-<nonce>) with the target's Host header. A
   proxy-style error (502/503/504, connection refused, upstream connect error,
   bad gateway) is reported as a Medium Tentative finding; a normal
   400/404/421 is not.
2. Local canary confirmation - when the target is reached on loopback,
   keyclohack starts a temporary random loopback listener, sends an
   absolute-form GET to it, and if the target proxy actually fetches the canary
   it reports a High Certain confirmed SSRF. This is safe and works against a
   local Keycloak/demo deployment.
3. OOB probe - if --oob-url is configured, an absolute-form request to the OOB
   URL with a nonce is reported as Info ("probe sent; verify callback"). The
   scanner does not claim confirmation without observing a callback.

Raw probes intentionally bypass the shared HTTP client/proxy: net/http
normalizes request targets to origin-form, and a configured forward proxy would
change the path under test. TLS SNI and --insecure are honoured; redirects are
not followed; request lines with CR/LF/whitespace are rejected to prevent
injection.

## Article checklist mapping

| Article topic | keyclohack capability |
|---|---|
| Well-known OIDC/OAuth metadata, WebFinger | recon capability block / passive probes |
| Key endpoints (/authorize,/token,/userinfo,/logout,/revoke,/introspect,/jwks) | discovery + recon endpoints; JWKS/JWT modules |
| ID token manipulation, alg:none, RS/HS confusion | JWT self-test, JWKS hygiene, kcwarden |
| Token substitution / audience validation | read-only JWT self-test documents audience; resource-server validation is app-side |
| Refresh token abuse/reuse | kcwarden RefreshTokenReuse/rotation checks; active replay needs a real token and remains out of scope |
| redirect_uri manipulation and bypasses | config audit + active core-oauth-redirect-uri-bypass |
| Token leakage via fragment/referrer/history | application-side; static token-in-URL checks only |
| SSRF via redirect_uri/jwks_uri/metadata URLs | unauthenticated SSRF checks + raw proxy SSRF; redirect_uri is browser-side, not server SSRF |
| Dynamic client registration | DCR endpoint finding; registration abuse (creating clients) deliberately not performed |
| Missing state / CSRF / state fixation / injection | client-side flow; needs a browser session with a victim account; not performed |
| Missing nonce / replay | app/client-side; no active replay |
| Scope upgrade/downgrade | configuration audit; active code/refresh flow requires credentials |
| PKCE missing/plain/downgrade | discovery PKCE plain/S256 findings + client config (kcwarden) + JWKS/JWT modules |
| Authorization-code interception/replay/race | requires a live login/code; out of scope |
| Client secret exposure | authenticated client-secret-leak check + SPA/config discovery; mobile/APK/GitHub scanning out of scope |
| Client auth bypass (secret locations) | discovery token auth methods; active bypass needs a code/secret |
| Social-login account takeover | IdP config checks (kcwarden) and CVE checks; app account-linking logic out of scope |
| Absolute-form request line open proxy | core-absolute-url-request-line-ssrf |
| Misconfigured proxy path tricks (@evil, ;@evil, *@hex-ip) | not implemented; needs target-specific proxy behavior |
| HTTP/2 CONNECT proxy tunnelling | not implemented (separate protocol/relay surface) |
| DNS rebinding / TURN relay | out of scope |

## Safety

- OIDC/OAuth probes are unauthenticated GETs/OPTIONS to the discovery,
  authorization, token and metadata endpoints; no login, consent, code exchange,
  token refresh or client registration is performed.
- The redirect_uri matrix requires an admin token and only requests the
  authorization endpoint; a control URI must be rejected first, reducing false
  positives.
- SSRF probes are one raw request per vector plus a temporary localhost canary;
  no file upload, CRLF injection, internal scanning or data exfiltration.
- Use --modules/--exclude-modules to disable active OAuth/SSRF checks if the
  engagement does not allow them, and use --oob-url only with a listener you own.
- Some article items are inherently application/client-side (state, nonce,
  browser token leakage, account linking) or need valid user credentials and are
  intentionally documented as out of scope rather than approximated with noisy
  findings.
