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
| 24 | How AI helped bypass a fixed Host Header Injection → ATO | X-Forwarded-Host poisoning of reset-credentials formAction/email link; token replay with same header | core-host-header-reset-poisoning (new): X-Forwarded-Host, Forwarded, X-Forwarded-Server, X-Original-Host, X-Host, X-Forwarded-For, Forwarded-Host; form action checked without submitting reset form or sending email | covered for form-action poisoning; full ATO needs victim click/mailbox and is not automated |
| 25 | From advisories to fully functioning PoC with no diffing | CVE-2024-11736: admin URL/logout URL env/property placeholder (${env.VARNAME}, ${PROPNAME}) | core-cve-2024-11736-config (new): authenticated client read; flags placeholders in adminUrl/backchannelLogoutUrl/frontchannelLogoutUrl; does not trigger outbound callback | covered as safe config detection (requires admin token; fixed in 26.0.8+) |
| 26 | AI-powered security research news (Java4Shell) | CVE-2026-114938 OpenJDK Base64 decoder pre-auth RCE affecting Keycloak runtime | CVE DB entry + core-cve-2026-114938 (new): reads javaVersion from authenticated /admin/serverinfo and checks affected OpenJDK 17/21/25/27 ranges | partial: version detection only; CPU AVX-512 VBMI/intrinsics condition cannot be verified remotely |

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
- core-host-header-reset-poisoning (High): reset-credentials form action
  reflection via seven forwarded-host header variants; read-only, no mail.
- core-cve-2024-11736-config (Medium): admin-token client audit for
  ${...}/encoded placeholders in Admin, backchannel and frontchannel logout URLs.
- core-cve-2026-114938 (Critical): Java4Shell runtime detection from
  /admin/serverinfo javaVersion; AVX-512 VBMI caveat is reported, not assumed.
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


## Source links

1. https://medium.com/@priyanshbhadoria5/admin-admin123-how-default-keycloak-credentials-on-a-cargo-training-environment-exposed-766-f026dcf45023
2. https://medium.com/@bxrowski0x/test-test-not-part-2-492fb030c8c2
3. https://dkcyberz.medium.com/how-i-found-keycloak-reflected-xss-45bd4cdd43c2
4. https://medium.com/h7w/the-forgotten-ssrf-vector-cve-2020-10770-8bf04bfd4be9
5. https://codewithvamp.medium.com/a-simple-page-source-view-uncovered-a-critical-keycloak-vulnerability-7844b789307a
6. https://medium.com/@guidancewhite/cve-2026-18963-breaking-down-keycloaks-reset-credentials-auth-bypass-6f4269088fc8
7. https://medium.com/@alt3kx/forging-kc-resetforge-turning-cve-2026-18963-into-a-repeatable-check-efac80087900
8. https://infosecwriteups.com/cve-2021-20323-the-xss-vulnerability-in-keycloak-f39e998106dc
9. https://infosecwriteups.com/a-story-about-how-i-found-cve-2020-27838-in-tvh-responsible-disclosure-16946f8f8faf
10. https://medium.com/@pswor69/when-debug-tooling-ships-to-production-how-keycloaks-admin-and-account-ui-leaked-their-own-source-9d7f14501119
11. https://bensaad0.medium.com/bypassing-authentication-in-keycloak-a-deep-dive-into-our-discovery-40d89f2b5d45
12. https://medium.com/@user404notfound/reflected-xss-on-nasa-cve-2021-20323-dedb7ab937e2
13. https://medium.com/@muhyideenqadiri/security-misconfiguration-climbs-to-2-a-keycloak-story-owasp-a02-2025-4e852d268e46
14. https://medium.com/d-classified/how-to-hack-unveiling-an-automated-web-impersonation-attack-8d20c3b117cb
15. https://blog.fraktal.fi/securing-keycloak-against-reverse-proxy-vulnerabilities-2ed6d79c76e8
16. https://medium.com/@priyanshuchaudhary018/keycloak-vulnerability-puts-saml-authentication-at-risk-what-you-need-to-know-a64703dd4d79
17. https://medium.com/@yurigladkov/hardening-keycloak-implementing-security-pentest-requirements-as-code-bbc09afd4d01
18. https://c0ff33b34n.medium.com/simple-dom-xss-trick-c9b29364477c
19. https://medium.com/@vgzxkgmrpn/five-keycloak-errors-every-beginner-hits-and-what-they-actually-mean-9efc1cbda3b3
20. https://medium.com/devsecops-community/why-your-jwt-tokens-are-valid-everywhere-and-how-the-aud-claim-fixes-that-d0acb5e68a3c
21. https://medium.com/@buffetbenjamin/hey-keycloak-is-it-a-big-deal-if-i-leave-my-client-secret-lying-around-4efdc6d4ebef
22. https://sgtm.medium.com/securing-oauth-2-0-token-exchange-flow-with-keycloak-33da554d79a7
23. https://medium.com/pvs-studio/authorization-pitfalls-what-does-keycloak-cloak-68475283fc8a
24. https://hun33er.medium.com/how-ai-helped-me-bypass-a-fixed-host-header-injection-leading-to-account-takeover-61107d8c2d21
25. https://medium.com/@duncanochieng682/from-advisories-to-fully-functioning-poc-with-no-diffing-only-ai-bc2802b5d14a
26. https://medium.com/@asadmohsin760/latest-bug-hunting-news-ai-powered-security-research-discovers-critical-vulnerabilities-in-2026-4050c39dfcc4

## Reading notes

All 26 URLs were requested. Medium returned 403 for direct scripted fetches;
the web fetch path succeeded for 18 articles. Pages 1, 4, 8, 9 and 15 could not
be retrieved (403/410/redirect loops); pages 5, 11, 20, 21 and 22 were
member-only/truncated. Those scenarios were cross-checked against available
previews, CVE/NVD/vendor descriptions and the existing keyclohack checks rather
than inventing content.
