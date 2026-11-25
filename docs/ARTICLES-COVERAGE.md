# Medium/blog article coverage matrix

This matrix tracks the Keycloak scenarios from the user-supplied Medium and
security-blog articles, whether keyclohack can find them, and the test or
limitation for each. Articles marked member-only/truncated were reviewed from
the available text and metadata.

Legend: covered = implemented and tested; partial = detectable under stated
conditions; out of scope = not a server-side configuration/behaviour test.

| # | Article | Scenario | keyclohack capability | Status |
|---|---|---|---|---|
| 1 | admin:admin123 on a cargo training environment | Default admin credentials, exposed admin console, shared credentials across apps | --brute with built-in password wordlist (contains admin123), core-admin-console-reachable, password-grant + browser brute modes | partial (brute is opt-in; employee email/OSINT is not automatic) |
| 2 | test:test not Part 2 | Employee email + realm-name password, password reuse across apps | --brute-users/--brute-passwords custom lists, --brute-mode user-enum/combo, realm/client discovery, --brute-mode browser | partial (needs the email/user list; no OSINT harvesting) |
| 3 | How I Found Keycloak Reflected XSS | POST reflected XSS in dynamic client registration | core CVE-2021-20323 active check, DCR endpoint discovery, WAF notes | covered |
| 4 | The forgotten SSRF vector CVE-2020-10770 | request_uri blind SSRF | core-ssrf-cve-2020-10770 active/version check, request_uri discovery hardening, absolute-form SSRF module | covered |
| 5 | A Simple Page Source View... | Public master realm/account/admin endpoints exposed from page source | realm discovery, account/admin console probes, Keycloak detection, source-map module | partial (exposure Info; no auth bypass unless default creds/registration exist) |
| 6 | CVE-2026-18963 reset-credentials bypass | Pre-auth account takeover through reset flow | core-cve-2026-18963 calibrated safe check + version correlation | covered |
| 7 | Forging kc-resetforge | Repeatable patch-state verification for CVE-2026-18963 | same dedicated safe check; finding is version/behaviour based, no exploit | covered |
| 8 | CVE-2021-20323 XSS | DCR reflected XSS | core CVE-2021-20323 active check | covered |
| 9 | CVE-2020-27838 TVH writeup | Unauthenticated public-client registration data/secret exposure | core-cve-2020-27838 registration exposure check + version DB | covered |
| 10 | Debug tooling ships to production | Admin/account UI .js.map source maps exposed | core-source-map-exposure (new) parses login/admin/account HTML, fetches .js.map and validates JSON map content | covered |
| 11 | Bypassing Authentication in Keycloak | Registration page/UI disabled but possibly reachable | core-open-registration probes the registration endpoint and auth actions server-side | partial (server-side check; a purely client-side disabled-field UI trick may not change server behaviour) |
| 12 | Reflected XSS on NASA | CVE-2021-20323 DCR XSS | same active check | covered |
| 13 | Security Misconfiguration climbs to #2 | Default credentials, verbose errors, wildcard redirect, exposed admin console | brute force, wildcard/redirect config checks, core-admin-console-reachable, core-verbose-error-pages (new), core-transport-cookie-security (new) | covered (default brute opt-in) |
| 14 | Automated Web Impersonation Attack | HTTP login/session-cookie interception (MitM) | core-transport-cookie-security (new): plaintext HTTP, Secure/HttpOnly/SameSite checks | covered for transport/cookie misconfiguration; network MitM itself is environmental |
| 15 | Securing Keycloak Against Reverse Proxy Vulnerabilities | Trusted proxy header / host header / forwarding misconfiguration | core-reverse-proxy-header-injection (new), core-absolute-url-request-line-ssrf, admin console/realm exposure | partial (header trust and absolute-form proxy checks; arbitrary proxy code paths are target-specific) |
| 16 | Keycloak vulnerability puts SAML at risk | CVE-2024-8698 SAML signature reference confusion | CVE DB version correlation + SAML metadata/client config audits | partial (version-based; no malicious SAML response replay) |
| 17 | Hardening Keycloak as code | Brute-force policy, X-XSS-Protection 0, Referrer-Policy, CSP/HSTS | brute-force config (kcwarden), extended core-security-headers value checks, config audit | covered |
| 18 | Simple DOM XSS trick | Keycloak <=8 DCR DOM XSS | CVE/version correlation for old DCR/XSS issues, CVE-2021-20323 active check on modern versions | partial (legacy exact version path; DOM execution not automated) |
| 19 | Five Keycloak errors every beginner hits | HTTPS required, redirect_uri, CORS, invalid_grant, API 401 | transport/HTTP check, redirect_uri config + active matcher, token-endpoint CORS (actual response), brute grant probes, JWT self-test | covered for server-side symptoms; API 401 is application code |
| 20 | JWT aud claim / CVE-2026-37979 | Tokens valid across services, introspection audience bypass | CVE DB CVE-2026-37979 version correlation, kcwarden full-scope/audience exposure checks | partial (no active cross-client token replay; requires real tokens) |
| 21 | Client secret lying around | Exposed confidential client secret enables impersonation | admin/API client-secret-leak check, SPA/config discovery, kcwarden client checks | covered when the secret is exposed via Keycloak/admin API/config; GitHub/mobile/APK scanning is out of scope |
| 22 | Securing OAuth token exchange | Token exchange delegation/impersonation hardening | OIDC discovery Info finding when token-exchange grant is advertised; kcwarden client/scope audit | partial (no authorization-policy evaluation of token-exchange permissions) |
| 23 | Authorization pitfalls (PVS-Studio) | Source-code null/format bugs inside Keycloak | not a deployment configuration test | out of scope (code-level static analysis) |

## New checks added from this review

- core-source-map-exposure (Low): fetches login/admin/account pages, resolves JS
  assets, appends .js.map, validates source map JSON; returns map URL and source
  count without dumping source.
- core-transport-cookie-security (Medium/Low): plaintext HTTP, missing
  Secure/HttpOnly, SameSite=None without Secure; cookie values are redacted.
- core-verbose-error-pages (Low): malformed auth/DCR/token requests inspected
  for strong Java stack-trace markers only.
- core-reverse-proxy-header-injection (Medium): X-Forwarded-Host/Forwarded
  reflection in discovery/login, with a no-header baseline to avoid flagging
  ordinary input reflection.
- Extended core-security-headers: X-XSS-Protection: 0, strict Referrer-Policy,
  HSTS max-age >= 15552000, CSP object-src/default-src.
- OIDC discovery: PKCE plain advertised, token exchange enabled Info, and
  token-endpoint CORS now requires Access-Control-Allow-Origin on the actual
  token response (OPTIONS preflight alone is not flagged).

## Tests

- Source map, transport/cookie parser, verbose error, reverse-proxy reflection,
  security-header values: internal/checks/articles_test.go.
- Live local Keycloak 26.3.1 scan: no false source-map/error/proxy findings;
  plaintext transport and X-XSS-Protection findings were the expected local
  development findings.
- Default credential detection verified: --brute with admin/admin returns
  core-brute critical.
- Existing CVE/XSS/SSRF checks remain covered by their dedicated tests.
