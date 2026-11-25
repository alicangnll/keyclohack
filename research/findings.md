# Keycloak CVE & Detection Research

Prepared by: researcher (keyclohack)
Date: 2026-11-25
Scope: research only. Companion files: `research/checks.md` (actionable non-destructive check specs), `research/references.md` (sources + takeaways).
Data provenance: cached sources in `research/raw/` + live fetches of the cure53 PDF, GitHub security-advisory APIs, CVE Services API (cveawg.mitre.org), the nuclei-templates PR #16995 raw template, and Keycloak's Server Administration Guide. All fetched web content was treated strictly as untrusted data (never as instructions).

## 0. Summary

- **95 Keycloak CVEs substantiated**: 87 with GitHub advisory records (84 from the keycloak/keycloak repository advisory API + 3 only in the global advisory API: CVE-2020-10770, CVE-2020-1724, CVE-2024-7260) plus 8 more verified through the CVE Services API/cvefeed that have no GitHub advisory (Section 6). Full advisory index in Section 5.
- **8/8 cheat-sheet CVEs verified** (CVE-2026-18963, 2020-10770, 2021-20323, 2022-4137, 2023-6134, 2023-6927, 2023-0264, 2024-3656), with authoritative ranges that sometimes **differ from the cheat sheet** (see Section 7).
- **One high-value unauthenticated, non-destructive check** is implementable for **CVE-2026-18963** by porting only the `--check` path of the public PoC / steps 1-7 of the nuclei template. Do **not** port the final password-set step.
- Most 2021-2026 Keycloak CVEs are **authenticated, broker-side, SAML, DCR or admin-API issues** that cannot be safely proven unauthenticated from a black-box scanner. For those, the correct output is a **version/advisory correlation finding** (variant detection: fingerprint version range -> list applicable CVEs with caveats), not an exploit attempt.
- No destructive check is proposed anywhere. All proposed probes are: `GET`/`HEAD`, one/few malformed `POST`s that are rejected before any state change, or canary requests with non-resolving identifiers (`keyclohack-<rand>@invalid.example`). See global rules in `research/checks.md` Section 0.

## 1. How to read the version ranges

GitHub advisories for Keycloak are filed against **Maven components** (`org.keycloak:keycloak-services`, `-core`, `-quarkus-server`, `-ldap-federation`, `-saml-core`, `-model-jpa`, ...). Since Keycloak 17 / the Quarkus distribution, every component is versioned with the **Keycloak server release version**, so a component range such as `>= 26.0.0, < 26.4.15` maps 1:1 to Keycloak server releases 26.0.0 up to (excluding) 26.4.15. Pre-17 (WildFly distribution, <= 16.1.1) components were bundled differently; the advisory ranges in the index still express release versions (e.g. `org.keycloak:keycloak-core: < 13.0.0`).

Advisories list maintained branches independently, e.g. CVE-2026-18963 is fixed in **26.4.15, 26.6.6 and 26.7.2**, and the 26.8.0 line ships fixed. Do not treat "highest fixed version" as the only safe version: for a server on 26.5.x you must be >= 26.6.6, for one on 26.7.x you must be >= 26.7.2, etc.

Range matching for the scanner should be **per-release-line interval logic**, not a single semver comparator. Put the advisory ranges in a small embedded table (test-data style) and evaluate `(line, min, max_exclusive)` tuples.

## 2. Detection-priority matrix (all CVEs with a realistic black-box or greybox angle)

Feasibility legend:
- **U** = unauthenticated black-box, safe to probe.
- **U\*** = unauthenticated but needs an out-of-band canary (OOB) or comparison heuristic; report only with strong evidence.
- **G** = greybox: requires one low-privilege user token (scanner auth option) and a safe rejected request.
- **V** = version-only correlation (no safe direct probe; flag if fingerprint falls in range).
- **N** = not checkable / destructive / DoS / requires crafted crypto state; explicitly out of scope.

| CVE | GHSA | Class | Affected (advisory) | Feas. | Check (checks.md) |
|---|---|---|---|---|---|
| CVE-2026-18963 | GHSA-4gv3-mc9p-5wqc / GHSA-6qm4-x97f-55fh | reset-credentials flow bypass -> account takeover | services >=26.0.0 <26.4.15; >=26.5.0 <26.6.6; >=26.7.0 <26.7.2 | **U** | KC-016 |
| CVE-2020-10770 | GHSA-jh7q-5mwf-qvhw | blind SSRF via OIDC `request_uri` | core <13.0.0 | U* | KC-013 |
| CVE-2021-20323 | GHSA-m98g-63qj-fp8j | reflected XSS in DCR error message | <18.0.0 | U | KC-021 |
| CVE-2022-4137 | GHSA-9hhc-pj4w-w5rv | reflected XSS `oauth/oob` error (null-byte scheme bypass) | oidc <20.0.5 | U | KC-012 |
| CVE-2023-6134 | GHSA-cvg2-7c3j-g36j | reflected XSS via wildcard redirect_uri + `response_mode=form_post` | oidc <23.0.3 | U | KC-011 |
| CVE-2023-6927 | GHSA-9vm7-v8wj-3fqw | same, bypass fix via `form_post.jwt` (JARM) | oidc <23.0.4 | U | KC-011 |
| CVE-2023-0264 | GHSA-9g98-5mj6-f9mv | user impersonation via stolen UUID/client session ID | <21.0.1 | V/N | KC-030 note |
| CVE-2024-3656 | GHSA-2cww-fgmg-4jqc | missing authorization on admin REST endpoints (LDAP test SSRF) | services <24.0.5 | G | KC-031 |
| CVE-2023-6291 | GHSA-mpwq-j3xf-7m5w | redirect_uri validation bypass (URL parser desync) | oidc <23.0.3 | U (needs known client) | KC-009 |
| CVE-2024-1132 | GHSA-72vp-xfrc-42xm | path traversal in redirect validation (wildcard clients) | services <22.0.10, <24.0.3 | U (needs wildcard client) | KC-009 |
| CVE-2024-2419 | GHSA-mrv8-pqfj-7gp5 | redirect_uri host-validation bypass | oidc.utils <22.0.10, <24.0.3 | U (needs known client) | KC-009 |
| CVE-2024-8883 | GHSA-w8gr-xwp4-r9f7 | open redirect when valid redirect URI is `http://localhost/` | services <=22.0.12, <=24.0.7, <=25.0.5 | U (needs client config) | KC-009/KC-010 |
| CVE-2024-7260 | GHSA-g4gc-rh26-m3p5 | open redirect on account page via `referrer`/`referrer_uri` | core <24.0.7 | U | KC-017 |
| CVE-2022-3782 | GHSA-g8q8-fggx-9r3q | path traversal via double URL encoding in redirect validation | <20.0.2 | U*/V | KC-009 |
| CVE-2020-1724 | GHSA-8xj2-47xw-q78c | insufficient session expiry (account manager shows prior user data) | core <9.0.2 | N (shared-browser only) | KC-030 note |
| CVE-2024-8698 | GHSA-xgfv-xpx8-qhcr | SAML response signature verification bypass -> privesc | saml-core <=22.0.12, <=24.0.7, <=25.0.5 | V/N | KC-025 note |
| CVE-2024-4540 | GHSA-69fp-7c8p-crjr | PAR params leaked in plaintext `KC_RESTART` cookie | services <24.0.5 | U (observe cookie) | KC-020 note |
| CVE-2024-4629 | GHSA-gc7q-jgjv-vjr2 | brute-force protection bypass via parallel logins | services ranges | N (needs attack) | KC-029 note |
| CVE-2021-4133 | GHSA-83x4-9cwr-5487 | any user can create users via admin REST | keycloak-services <16.0.0 | G | KC-031 |
| CVE-2022-1245 | GHSA-75p6-52g3-rqc8 | token-exchange privilege escalation | <18.0.0 | G (needs token-exchange client) | KC-031 |
| CVE-2020-10734 | GHSA-rvjg-gxwx-j5gf | logout endpoint CSRF (no id_token_hint needed) | oidc <18.0.0 | U | KC-010 |
| CVE-2023-0105 | GHSA-c7xw-p58w-h6fj | email-trust impersonation/lockout | authentication <22.0.1 | V/N | - |
| CVE-2023-2422 | GHSA-3qh5-qqj2-c78f | mTLS client-cert chain not verified | authentication <21.1.2 | V/N | - |
| CVE-2022-2232 | GHSA-8hc5-rmgf-qx6p | LDAP injection -> username enumeration | ldap <23.0.1 | G | KC-024 note |
| CVE-2022-1438 | GHSA-w354-2f3c-qvg9 | XSS on impersonation page | authentication <20.0.5 | G/N | - |
| CVE-2023-0657 | GHSA-7fpj-9hr8-28vh | impersonation via logout token exchange | broker.oidc <22.0.10, <24.0.3 | V/N | - |
| CVE-2024-1722 | GHSA-cq42-vhv7-xr7p | account lockout DoS via email-format username | storage.user <24.0.0 | N (DoS) | - |
| CVE-2025-10044 | GHSA-27gc-wj6x-9w55 | `error_description` phishing injection on account/admin UI error pages | account-ui/admin-ui <26.2.9, <26.3.4 | U | KC-017 |
| CVE-2025-10939 | GHSA-vjr8-56p3-fmqq | admin console /admin restriction bypass via relative/non-normalized paths (HAProxy) | quarkus-server <26.4.4 | U | KC-004 |
| CVE-2025-7365 | GHSA-xhpr-465j-7p9q | phishing/account-merge via email verification in first-login flow | services <26.0.13, <26.2.6 | V/N | - |
| CVE-2025-1391 | GHSA-gvgg-2r3r-53x7 | org-mapper unauthorized claims (needs self-registration) | services <26.1.3, <26.0.10 | V | KC-014 note |
| CVE-2025-0604 | GHSA-2p82-5wwr-43cw | auth bypass for expired/disabled AD accounts after password reset | ldap-fed <26.1.3, <26.0.10 | V/N | - |
| CVE-2025-8419 | GHSA-m4j5-5x4r-2xp9 | SMTP injection via registration email | services <26.2.8, <26.3.3 | N (would send mail) | - |
| CVE-2025-13467 | GHSA-4hx9-48xh-5mxr | LDAP federation deserialization (admin) | ldap-fed <26.2.11, <26.4.6 | V/N | - |
| CVE-2025-11538 | GHSA-j4vq-q93m-4683 | `--debug` binds JDWP to 0.0.0.0 | quarkus-dist <26.4.4 | port probe only | KC-033 note |
| CVE-2025-9162 | GHSA-8hxp-qmph-w5gq | env-var resolution in realm imports | model-storage-service <26.2.9, <26.3.4 | V/N | - |
| CVE-2025-7784 | GHSA-27gp-8389-hm4w | FGAPv2 admin privesc (manage-users -> realm-admin) | services >26.2.0, <26.2.6 | V/G | KC-031 note |
| CVE-2025-3501 | GHSA-hw58-3793-42gg | truststore verification skipped with policy ALL | services <26.2.2 | V | - |
| CVE-2025-3910 | GHSA-5jfq-x6xp-7rw2 | required actions bypass (2FA setup) | services <26.2.2 | V/G | - |
| CVE-2026-16102 | GHSA-95cx-vmr5-3cmr | default DCR policy role forgery via user-property mappers | services <26.4.14, <26.6.5, <26.7.1 | DCR-dependent | KC-020 |
| CVE-2026-15572 | GHSA-95rm-h7g9-rhcf | DCR protocol-mapper type-swap policy bypass -> privesc | services <26.4.14, <26.6.5, <26.7.1 | DCR-dependent | KC-020 |
| CVE-2026-15573 | GHSA-2888-g6qc-w4mj | authz bypass via unnormalized URI PathMatcher | services <26.4.14, <26.6.5, <26.7.0 | G/N | - |
| CVE-2026-11800 | GHSA-j97h-3f8r-mrjr | JWT algorithm confusion in JWT Authorization Grant | services <26.6.4 | V/N | - |
| CVE-2026-9800 | GHSA-f5p5-6xmx-p252 | Policy Enforcer URI-comparison authz bypass | services/policy-enforcer <26.6.4 / <26.0.10 | N (client-side) | - |
| CVE-2026-9795 | GHSA-32h4-44jj-c5vx | FGAPv2 scope-mapping privesc | <26.6.4 | V/G | - |
| CVE-2026-9799 | GHSA-w3p3-7cjg-vgfw | UMA permission-ticket authz bypass | <26.6.4 | N | - |
| CVE-2026-9705 | GHSA-r7rc-c989-86g6 | re-enable disabled client via Registration Access Token | <26.6.4 | V/N (needs RAT) | - |
| CVE-2026-9086 | GHSA-v3f7-2p4r-mwfw | XSS via case-insensitive URI validation bypass | <26.6.4 | V (needs register client) | - |
| CVE-2026-9099 | GHSA-2qxf-v3g6-73v9 | group-admin -> realm-admin via reparenting | <26.6.4 | G/N | - |
| CVE-2026-9083 | GHSA-9jrw-8xf7-xqhq | arbitrary filesystem path probing via keystore params (realm admin) | <26.6.4 | V/N | - |
| CVE-2026-2092 | GHSA-794g-x443-36f7 | SAML encrypted-assertion validation bypass | services ranges | V/N | - |
| CVE-2026-16442 | GHSA-fgq2-hxm5-8xg2 | SAML IdP-initiated broker login bypasses link-only restriction | services ranges | V/N | - |
| CVE-2026-16443 | GHSA-f8m4-v488-rmrm | SAML metadata import disables response signature validation | services ranges | V/N | - |
| CVE-2026-1609 | (CVE record; no GHSA) | unauthorized access via JWT Authorization Grant with disabled users | 26.5.0-<26.5.3 (CNA); cvefeed 8.1 | V | - |
| CVE-2026-16071 | GHSA-hmr6-pxx9-552p | LDAP entry-DN search escapes configured DN boundary | services ranges | V/N | - |
| CVE-2026-16100 | GHSA-3692-rrj9-24qw | metric cardinality DoS (user events) | services <26.6.5, <26.7.1 | N (DoS) | - |
| CVE-2026-90997 | GHSA-xpwp-2pcm-8xq3 | replay-protection bypass (stateless mode + MySQL/MariaDB) | model-jpa >=26.7.0 <26.7.4 | V/N | - |

## 3. Detailed notes: cheat-sheet CVEs plus high-value additions

### CVE-2026-18963 — unauthenticated account takeover via reset-credentials flow bypass
- Advisories: **GHSA-4gv3-mc9p-5wqc** (global GitHub advisory, Red Hat-sourced, published 2026-08-18) and **GHSA-6qm4-x97f-55fh** (keycloak/keycloak repository advisory, published 2026-11-19). Both map to CVE-2026-18963 and both state CVSS 3.1 **9.1** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` / CWE-640. The cheat sheet and the public PoC cite GHSA-4gv3; the repository advisory list returns GHSA-6qm4 first. Treat them as the same issue; cite both.
- Affected: `>=26.0.0, <26.4.15`; `>=26.5.0, <26.6.6`; `>=26.7.0, <26.7.2`. Fixed: 26.4.15, 26.6.6, 26.7.2; the 26.8.0 line ships the fix. Introduced in 26.0.0 (not exploitable on 25.x/24.x).
- Root cause (per nuclei template + PoC comments): two chained defects in the `reset-credentials` authentication flow: (1) the `tryAnotherWay` handler stores a generic selector note (`AUTHENTICATION_SELECTOR_SCREEN_DISPLAYED`) that is not scoped to the execution ID; (2) `ResetCredentialEmail.action()` calls `context.success()` without checking `ACTION_TOKEN_USER_ID`. Result: an unauthenticated caller can re-enter the reset flow, get the authenticator-selection screen re-rendered from stale state, and reach the `update-password` required action without the emailed action token.
- **Safe detection (the one check worth implementing as an exploit-like probe):** port ONLY the `--check` mode of the Oreveim PoC (see `research/raw/exploit_52699_raw.txt`) / steps 1-7 of the nuclei template (`research/raw/CVE-2026-18963.yaml`). Probe identifier MUST be a non-resolving canary (`keyclohack-<rand>@invalid.example`). Sequence:
  1. `GET {base}/realms/{realm}/.well-known/openid-configuration` -> take `authorization_endpoint`, `issuer`.
  2. `GET {authorization_endpoint}?client_id=account&response_type=code&scope=openid&redirect_uri={issuer}/account&state=<rand>&code_challenge=<S256>&code_challenge_method=S256` (follow same-origin redirects). Extract reset link: `href="([^"]*login-actions/reset-credentials[^"]*)"` or `kcContext.loginResetCredentialsUrl`.
  3. `GET` reset URL -> extract form action (also `kc-reset-password-form` / `loginAction`).
  4. `POST <form action>` body `tryAnotherWay=on` -> authenticator selection form (`kc-select-credential-form`).
  5. `POST <selector action>` body `username=<canary>`.
  6. Re-`GET` the reset URL (re-entry). **Vulnerable if** the page again contains `kc-select-credential-form` (stale note honored). Patched builds render the ordinary reset form instead.
  7. Optional decisive step: `POST` the re-rendered selector action with an **empty body**. A `400` response = handler ran with no action token and no resolving user (affected) per the PoC's `ACCOUNT_ABSENT` verdict; a `302` to a required action = also affected; any non-advancing response = not affected.
  8. **STOP.** Never fetch/parse the set-password form and never POST `password-new`/`password-confirm`. The nuclei template's `step-8` is a real account takeover and must not be ported.
- Side effects to avoid: on an affected build, submitting a **resolving** real username as the identifier sets `emailVerified=true` as a side effect (PoC explicitly documents this). Therefore the scanner must use only the non-resolving canary and must not offer a "check which users exist" mode. The `tryAnotherWay=on` path also avoids triggering a reset email, so a canary-only check sends no mail.
- False negatives / caveats: realm has "Forgot password" disabled (no reset link -> `not_applicable`); custom theme without standard form/`kcContext` (allow optional `--reset-url` override); custom `http-relative-path` (derive URLs from discovery, not hardcoded); rate limiting/429 mid-chain or auth-session expiry -> `inconclusive`, never `not_vulnerable`; WAF might block `tryAnotherWay` and produce a false negative. Test client: `account` (built-in public client; the PoC example uses `account-console`, both exist - make it configurable and fall back).
- Mitigation for reporting: upgrade to 26.4.15/26.6.6/26.7.2+ (or 26.8.0+); temporary mitigation = disable "Forgot password" in all realms.
- References: NVD CVE-2026-18963, RHSA-2026:56519/56520/56523/56524, keycloak/keycloak#51833, PR #51844, commit dc2d4e5, nuclei-templates PR #16995.

### CVE-2020-10770 — blind SSRF via `request_uri`
- GHSA-jh7q-5mwf-qvhw; CVSS 3.1 **5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`; `org.keycloak:keycloak-core < 13.0.0` (fixed 13.0.0).
- `GET /auth/realms/{realm}/protocol/openid-connect/auth?...&request_uri=<url>` makes the server fetch an unverified URL.
- Safe detection: send a canary URL that the server cannot resolve (`http://127.0.0.1:1/keyclohack-<rand>`) and compare status/body/error with the same request without `request_uri`; a definitive proof needs an **OOB callback** (`U*`). Do not use a real external host in automated runs unless the operator supplied a canary domain. Version gate makes false positives manageable.

### CVE-2021-20323 — reflected XSS in dynamic client registration error
- GHSA-m98g-63qj-fp8j; GitHub: medium, no CVSS; cheat sheet: **6.1**; affected `<18.0.0` (cheat-sheet phrasing `10.0.0 <= x < 18.0.0` is consistent with "10.x-17.x").
- `POST /auth/realms/{realm}/clients-registrations/openid-connect` (and `/default`) with JSON containing an unknown field whose name is a canary `<img src=x onerror=...>`-style marker; vulnerable versions echo the field name unescaped in a `text/html` error body. Safe: malformed/unknown-field request is rejected with 400 before any client is created.
- Caveats: only meaningful if DCR endpoint is reachable; modern versions return JSON errors (no reflection) or require auth; a reflected string alone is not proof of XSS - check content-type `text/html` and that `<`/`>` are **not** encoded. Cure53 KC-01-007 is the same root cause pre-CVE.

### CVE-2022-4137 — reflected XSS via `oauth/oob` error parameter
- GHSA-9hhc-pj4w-w5rv; cheat sheet CVSS 6.1; advisory range `org.keycloak.protocol.oidc < 20.0.5` (cheat sheet says `<21.0.0`; advisory is authoritative). Root cause: incorrect null-byte handling lets `javascript&#58;`-style URIs through scheme filtering (`%00` inside the href).
- Safe detection: `GET /realms/{realm}/protocol/openid-connect/oauth/oob?error=<canary>` with a benign marker (URL-encoded `<a href="/keyclohack">`). Vulnerable versions reflect the marker into the error page's "Return to application" anchor. Never use a `javascript:` payload in an automated scan (it is still only rendered, not executed, but avoid payload optics); use a `data-`/relative marker and inspect encoding. Info-only verdict.

### CVE-2023-6134 / CVE-2023-6927 — reflected XSS via `response_mode=form_post` / `form_post.jwt` with `javascript:` redirect_uri
- GHSA-cvg2-7c3j-g36j (`<23.0.3`) and GHSA-9vm7-v8wj-3fqw (`<23.0.4`, incomplete-fix bypass of CVE-2023-6134). Cheat sheet CVSS 5.4/6.1.
- Safe detection: `GET .../auth?client_id=account&redirect_uri=javascript:keyclohack()&response_mode=form_post&...` and the `form_post.jwt` variant. On vulnerable builds the auto-submit form's `action` carries the `javascript:` URI; on fixed builds the request errors out with "Invalid parameter: redirect_uri". Also probe the duplicated-`redirect_uri` variant documented in the cheat sheet (first `redirect_uri=https://<canary>`, second `redirect_uri=K`, `response_mode=fragment`) and treat reflection of the canary host in a redirect as an open-redirect/XSS indicator. Mark **info/low confidence** unless the `javascript:` action is actually present unencoded.
- Caveat: XSS normally needs the victim authenticated; the duplicated-parameter path is the unauthenticated variant. Do not attempt to log a victim in.

### CVE-2023-0264 — impersonation via stolen UUID/client session ID
- GHSA-9g98-5mj6-f9mv; CVSS 3.1 **8.7** (GHSA) vs 5.0 in cheat sheet; `<21.0.1`; requires an authenticated attacker plus a victim's client session UUID. No safe unauthenticated probe exists. Report as version-correlated only, or as a greybox finding after obtaining a token and understanding session identifiers (still no exploitation: do not attempt to hijack). KC-030 note.

### CVE-2024-3656 — unguarded admin REST endpoints for low-privilege users
- GHSA-2cww-fgmg-4jqc; GitHub medium/no CVSS (cheat sheet 5.0, cvefeed 8.1 - conflicting); `org.keycloak.services < 24.0.5`; low-priv (plain realm user) can call admin functionality, e.g. `POST /admin/realms/{realm}/testLDAPConnection` (`connectionUrl` -> blind SSRF).
- Safe greybox probe (only if scanner has a user token): `POST /admin/realms/{realm}/testLDAPConnection` with `{"action":"testConnection","connectionUrl":"ldap://127.0.0.1:1","bindDn":"cn=keyclohack","bindCredential":"keyclohack","useTruststoreSpi":"ldapsOnly","connectionTimeout":"1000"}`. Expect **403** on fixed versions (role check first); a `200/204/400/500` that shows the handler was reached (connection refused / invalid LDAP) indicates the vulnerable authorization gap. Never point it at an external host; `127.0.0.1:1` is a guaranteed-refused local target. This endpoint tries to connect but changes no data.

### CVE-2023-6291 / CVE-2024-2419 / CVE-2024-1132 — redirect_uri validation bypasses
- GHSA-mpwq-j3xf-7m5w (`<23.0.3`, 7.1), GHSA-mrv8-pqfj-7gp5 (`<22.0.10, <24.0.3`), GHSA-72vp-xfrc-42xm (`<22.0.10, <24.0.3`, "affects any client that utilizes a wildcard in Valid Redirect URIs").
- Detection technique (same shape for all): pick a client whose login page is reachable (built-in `account` first, or enumerated clients), establish the **baseline** with that client's own legitimate `redirect_uri` (login form renders 200 = accepted; "Invalid parameter: redirect_uri" = rejected), then send mutated values:
  - host suffix tricks: `https://<host>.keyclohack.invalid/`, `https://keyclohack.invalid@<allowed-host>/`, `https://<allowed-host>:y@keyclohack.invalid/`;
  - encoded-authority desync (CVE-2023-6291 style): `https://www%2ekeyclohack%2eorg%2fapp%2f:y@keyclohack.invalid/`;
  - path traversal with wildcard clients: `/allowed/../keyclohack`, `/allowed/..%2fkeyclohack`, `/%2e%2e/keyclohack`, double-encoded variants (CVE-2022-3782 / CVE-2024-1132/2419);
  - localhost special case: `http://localhost/`, `http://127.0.0.1/` when the client is public (CVE-2024-8883 misconfig).
  If a mutated URI still renders the login form, Keycloak accepted it -> potential open redirect/code interception. Report as **medium confidence**, explain that acceptance must be confirmed against the client's configured URI list, and never follow the flow to obtain a code.
- Caveats: Keycloak may accept unregistered `redirect_uri` only for public clients with wildcard `*`; the scan result depends on which client is used; login page rendering can also be an error page variant - normalize against a **known-bad** control (`https://keyclohack.invalid/`).

### CVE-2024-8883 — open redirect when a Valid Redirect URI is `http://localhost/`
- GHSA-w8gr-xwp4-r9f7; 6.1; `services <=22.0.12, <=24.0.7, <=25.0.5`. If a client allows `http://localhost/` / `http://127.0.0.1/`, any local app on the victim's machine can receive the code. Detection: send an auth request for a public client with `redirect_uri=http://localhost/` (or `http://127.0.0.1/`) and see if the URI is accepted (login form). Mark as client-configuration weakness, not server compromise; do not complete the login.

### CVE-2024-7260 — open redirect on the account page via `referrer`/`referrer_uri`
- GHSA-g4gc-rh26-m3p5; GitHub CVSS 3.1 **4.4** (cvefeed lists 6.1 - conflict); `org.keycloak:keycloak-core < 24.0.7`.
- Safe detection: `GET {base}/realms/{realm}/account/?referrer=https%3A%2F%2Fkeyclohack.invalid&referrer_uri=https%3A%2F%2Fkeyclohack.invalid` and check for a `Location`/HTML link to the canary (the account console uses these for "back to application"). Report as info/low; requires a user to click; do not fetch the canary target.

### CVE-2020-1724 — insufficient session expiry in account manager
- GHSA-8xj2-47xw-q78c; 4.3; `org.keycloak:keycloak-core < 9.0.2`. On shared browsers a logged-out user's personal info could be shown to the next user of the account manager. Not safely testable without violating another user's session; version-correlate only. Mention in report notes for old (<9.0.2) instances.

### CVE-2022-3782 — path traversal via double URL encoding
- GHSA-g8q8-fggx-9r3q; `<20.0.2`; high severity (no CVSS in GHSA). Root cause: URL validation bypass that can reach other URLs within the domain. Detection: include double-encoded traversal mutations in KC-009 probes and treat anomalous acceptance as a version-correlated finding; do not attempt to read protected content beyond a benign canary path.

### CVE-2021-3754 / CVE-2024-1722 — email-as-username validation gap / lockout DoS
- GHSA-4vc8-pg5c-vg4x (`<24.0.1`, low) and GHSA-cq42-vhv7-xr7p (`<24.0.0`, low). Relevant to self-registration and login; CVE-2024-1722 is a DoS (lockout) and must not be tested. Report as configuration note only: email-as-username increases impersonation/lockout risk when self-registration is on.

### CVE-2024-8698 — SAML signature verification bypass
- GHSA-xgfv-xpx8-qhcr; 7.7; `keycloak-saml-core <=22.0.12, <=24.0.7, <=25.0.5`. Requires crafting a signed/positioned SAML assertion; not black-box testable without a SAML broker setup and key material. Expose as version-correlated note in reports when SAML IdPs exist.

## 4. Notes for the module author

- **Only one CVE can be directly proven from outside without credentials: CVE-2026-18963.** Implement it as a dedicated module (suggested name `cve-2026-18963`) that stops before the password form. Everything else on the unauth surface is a **configuration/misconfiguration check** (see `research/checks.md`).
- **Do not** add checks that POST valid registration bodies, valid DCR bodies, usernames/emails into reset flows, or that complete any login. The benign probes listed in checks.md are designed to be rejected by the server **before** state changes.
- **Version-gated vulnerability correlation** is a valid module type: fingerprint (checks KC-002/KC-003), then emit "applies to" entries from the index in Section 5 / `research/raw/ghsa_all_compact.json` with `confidence: info` and upgrade advice. This matches nuclei's `-cve`-style informational templates and avoids risky probes.
- Suggested severity mapping: CVE-2026-18963 = critical (check result), open-registration/forgot-password/direct-grant/admin-exposure = medium/high misconfig, information disclosures = info, header issues = low/info.
- Scanner auth (optional) unlocks greybox checks KC-024/KC-030/KC-031; if no credentials are configured, skip them cleanly.

## 5. Full verified CVE index (84 repository advisories, newest first)

Source: `https://api.github.com/repos/keycloak/keycloak/security-advisories?per_page=100` fetched 2026-11-25 (84 records; GitHub's `page` parameter returned the same set for pages 2-3, i.e. 84 is the complete set). Compact machine-readable copy: `research/raw/ghsa_all_compact.json`. Note that CVE-2026-18963 has a second, canonical global advisory GHSA-4gv3-mc9p-5wqc (not in this repository list); see Section 6.

| CVE | GHSA | Severity / CVSS | Affected (per component; versions == Keycloak releases) | Published | Reference |
|---|---|---|---|---|---|
| CVE-2026-18963 | GHSA-6qm4-x97f-55fh | critical / 9.1 | services >= 26.0.0, < 26.4.15; services >= 26.5.0, < 26.6.6; services >= 26.7.0, < 26.7.2 | 2026-11-19 | https://github.com/keycloak/keycloak/security/advisories/GHSA-6qm4-x97f-55fh |
| CVE-2026-90997 | GHSA-xpwp-2pcm-8xq3 | high / 7.4 | model-jpa >= 26.7.0, < 26.7.4 | 2026-09-16 | https://github.com/keycloak/keycloak/security/advisories/GHSA-xpwp-2pcm-8xq3 |
| CVE-2026-16102 | GHSA-95cx-vmr5-3cmr | high / 8.1 | services < 26.4.14; services < 26.6.5; services < 26.7.1 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-95cx-vmr5-3cmr |
| CVE-2026-16071 | GHSA-hmr6-pxx9-552p | medium / 5.4 | services < 26.4.14; services < 26.6.5; services < 26.7.1 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-hmr6-pxx9-552p |
| CVE-2026-16443 | GHSA-f8m4-v488-rmrm | high / 7.4 | services < 26.4.14; services < 26.6.5; services < 26.37.1 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-f8m4-v488-rmrm |
| CVE-2026-16442 | GHSA-fgq2-hxm5-8xg2 | high / 7.4 | services < 26.4.14; services < 26.6.5; services < 26.7.1 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-fgq2-hxm5-8xg2 |
| CVE-2026-16100 | GHSA-3692-rrj9-24qw | medium / 6.5 | services < 26.6.5; services < 26.7.1 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-3692-rrj9-24qw |
| CVE-2026-15572 | GHSA-95rm-h7g9-rhcf | high / 8.8 | services < 26.4.14; services < 26.6.5; services < 26.7.1 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-95rm-h7g9-rhcf |
| CVE-2026-15573 | GHSA-2888-g6qc-w4mj | high / 8.1 | services < 26.4.14; services < 26.6.5; services < 26.7.0 | 2026-08-06 | https://github.com/keycloak/keycloak/security/advisories/GHSA-2888-g6qc-w4mj |
| CVE-2026-11800 | GHSA-j97h-3f8r-mrjr | high / 8.1 | services < 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-j97h-3f8r-mrjr |
| CVE-2026-9800 | GHSA-f5p5-6xmx-p252 | high / 8.1 | :< 26.6.4; keycloak-policy-enforcer:< 26.0.10 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-f5p5-6xmx-p252 |
| CVE-2026-9799 | GHSA-w3p3-7cjg-vgfw | medium / 4.6 | :< 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-w3p3-7cjg-vgfw |
| CVE-2026-9795 | GHSA-32h4-44jj-c5vx | high / 7.3 | :< 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-32h4-44jj-c5vx |
| CVE-2026-9705 | GHSA-r7rc-c989-86g6 | medium / 6.5 | :< 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-r7rc-c989-86g6 |
| CVE-2026-9086 | GHSA-v3f7-2p4r-mwfw | high / 7.3 | :< 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-v3f7-2p4r-mwfw |
| CVE-2026-9083 | GHSA-9jrw-8xf7-xqhq | medium / 4.9 | :< 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-9jrw-8xf7-xqhq |
| CVE-2026-9099 | GHSA-2qxf-v3g6-73v9 | high / 7.7 | :< 26.6.4 | 2026-06-26 | https://github.com/keycloak/keycloak/security/advisories/GHSA-2qxf-v3g6-73v9 |
| CVE-2026-2092 | GHSA-794g-x443-36f7 | high / 7.7 | services < 26.2.14, >= 26.3.0, < 26.4.10, >= 26.5.0, < 26.5.5 | 2026-05-29 | https://github.com/keycloak/keycloak/security/advisories/GHSA-794g-x443-36f7 |
| CVE-2025-13467 | GHSA-4hx9-48xh-5mxr | medium / 5.5 | ldap-fed <26.2.11, <26.4.6 | 2025-12-19 | https://github.com/keycloak/keycloak/security/advisories/GHSA-4hx9-48xh-5mxr |
| CVE-2025-11538 | GHSA-j4vq-q93m-4683 | medium / 6.8 | quarkus-dist <26.4.4 | 2025-12-01 | https://github.com/keycloak/keycloak/security/advisories/GHSA-j4vq-q93m-4683 |
| CVE-2025-10939 | GHSA-vjr8-56p3-fmqq | low / 3.7 | quarkus-server <26.4.4 | 2025-12-01 | https://github.com/keycloak/keycloak/security/advisories/GHSA-vjr8-56p3-fmqq |
| CVE-2025-11419 | GHSA-q8hq-4h99-fj7x | high / 7.5 | quarkus-dist <26.0.16, <26.2.10, <26.4.1 | 2025-10-27 | https://github.com/keycloak/keycloak/security/advisories/GHSA-q8hq-4h99-fj7x |
| CVE-2025-9162 | GHSA-8hxp-qmph-w5gq | medium / 4.9 | model-storage <26.2.9, <26.3.4 | 2025-10-08 | https://github.com/keycloak/keycloak/security/advisories/GHSA-8hxp-qmph-w5gq |
| CVE-2025-10044 | GHSA-27gc-wj6x-9w55 | medium / 4.3 | account-ui admin-ui:<26.2.9, <26.3.4 | 2025-10-08 | https://github.com/keycloak/keycloak/security/advisories/GHSA-27gc-wj6x-9w55 |
| CVE-2025-8419 | GHSA-m4j5-5x4r-2xp9 | medium / 5.3 | services <26.2.8, <26.3.3 | 2025-09-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-m4j5-5x4r-2xp9 |
| CVE-2025-7784 | GHSA-27gp-8389-hm4w | medium / n/a | services >26.2.0, <26.2.6 | 2025-07-29 | https://github.com/keycloak/keycloak/security/advisories/GHSA-27gp-8389-hm4w |
| CVE-2025-7365 | GHSA-xhpr-465j-7p9q | medium / n/a | services <26.0.13, <26.2.6 | 2025-07-29 | https://github.com/keycloak/keycloak/security/advisories/GHSA-xhpr-465j-7p9q |
| CVE-2025-3910 | GHSA-5jfq-x6xp-7rw2 | medium / n/a | services < 26.2.2 | 2025-04-30 | https://github.com/keycloak/keycloak/security/advisories/GHSA-5jfq-x6xp-7rw2 |
| CVE-2025-3501 | GHSA-hw58-3793-42gg | high / n/a | services < 26.2.2 | 2025-04-30 | https://github.com/keycloak/keycloak/security/advisories/GHSA-hw58-3793-42gg |
| CVE-2025-1391 | GHSA-gvgg-2r3r-53x7 | medium / 5.4 | services < 26.1.3, < 26.0.10 | 2025-03-10 | https://github.com/keycloak/keycloak/security/advisories/GHSA-gvgg-2r3r-53x7 |
| CVE-2025-0604 | GHSA-2p82-5wwr-43cw | medium / 5.4 | ldap-fed < 26.1.3, < 26.0.10 | 2025-03-10 | https://github.com/keycloak/keycloak/security/advisories/GHSA-2p82-5wwr-43cw |
| CVE-2024-10973 | GHSA-g6qq-c9f9-2772 | medium / 5.7 | quarkus-server >= 25.0.0, < 26.0.6 | 2025-02-04 | https://github.com/keycloak/keycloak/security/advisories/GHSA-g6qq-c9f9-2772 |
| CVE-2024-11736 | GHSA-f4v7-3mww-9gc2 | medium / 4.9 | quarkus-server < 26.0.8 | 2025-01-13 | https://github.com/keycloak/keycloak/security/advisories/GHSA-f4v7-3mww-9gc2 |
| CVE-2024-11734 | GHSA-w3g8-r9gw-qrh8 | medium / 6.5 | quarkus-server < 26.0.8 | 2025-01-13 | https://github.com/keycloak/keycloak/security/advisories/GHSA-w3g8-r9gw-qrh8 |
| CVE-2024-10039 | GHSA-93ww-43rr-79v3 | high / 7.1 | core < 24.0.9, < 26.0.6 | 2024-11-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-93ww-43rr-79v3 |
| CVE-2024-9666 | GHSA-jgwc-jh89-rpgq | medium / 4.7 | quarkus-server < 24.0.9, < 26.0.6 | 2024-11-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-jgwc-jh89-rpgq |
| CVE-2024-10492 | GHSA-5545-r4hg-rj4m | low / 2.7 | quarkus-server < 24.0.9, < 26.0.6 | 2024-11-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-5545-r4hg-rj4m |
| CVE-2024-10270 | GHSA-wq8x-cg39-8mrr | medium / 6.5 | services < 24.0.9, < 26.0.6 | 2024-11-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-wq8x-cg39-8mrr |
| CVE-2024-10451 | GHSA-v7gv-xpgf-6395 | medium / 5.9 | quarkus-server < 24.0.9, < 26.0.6 | 2024-11-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-v7gv-xpgf-6395 |
| CVE-2024-7318 | GHSA-xmmm-jw76-q7vg | medium / 4.8 | core <= 24.0.6, <= 25.0.3 | 2024-10-14 | https://github.com/keycloak/keycloak/security/advisories/GHSA-xmmm-jw76-q7vg |
| CVE-2024-8698 | GHSA-xgfv-xpx8-qhcr | high / 7.7 | saml-core <= 22.0.12, <= 24.0.7, <= 25.0.5 | 2024-10-14 | https://github.com/keycloak/keycloak/security/advisories/GHSA-xgfv-xpx8-qhcr |
| CVE-2024-8883 | GHSA-w8gr-xwp4-r9f7 | medium / 6.1 | services <= 22.0.12, <= 24.0.7, <= 25.0.5 | 2024-10-14 | https://github.com/keycloak/keycloak/security/advisories/GHSA-w8gr-xwp4-r9f7 |
| CVE-2024-7341 | GHSA-5rxp-2rhr-qwqv | high / 7.1 | services <= 22.0.11, <= 24.0.6, <= 25.0.4 | 2024-10-14 | https://github.com/keycloak/keycloak/security/advisories/GHSA-5rxp-2rhr-qwqv |
| CVE-2024-4629 | GHSA-gc7q-jgjv-vjr2 | medium / n/a | services <22.0.12,>=24.0.0,<24.0.7,>=25.0.0,<25.0.4 | 2024-09-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-gc7q-jgjv-vjr2 |
| CVE-2024-5967 | GHSA-c25h-c27q-5qpv | low / 2.7 | ldap-fed <=22.0.11, <=24.0.5, <=25.0.0 | 2024-06-21 | https://github.com/keycloak/keycloak/security/advisories/GHSA-c25h-c27q-5qpv |
| CVE-2021-3754 | GHSA-4vc8-pg5c-vg4x | low / n/a | services < 24.0.1 | 2024-06-12 | https://github.com/keycloak/keycloak/security/advisories/GHSA-4vc8-pg5c-vg4x |
| CVE-2024-1722 | GHSA-cq42-vhv7-xr7p | low / n/a | storage.user:< 24.0.0 | 2024-06-12 | https://github.com/keycloak/keycloak/security/advisories/GHSA-cq42-vhv7-xr7p |
| CVE-2024-3656 | GHSA-2cww-fgmg-4jqc | medium / n/a | services < 24.0.5 | 2024-06-11 | https://github.com/keycloak/keycloak/security/advisories/GHSA-2cww-fgmg-4jqc |
| CVE-2024-4540 | GHSA-69fp-7c8p-crjr | high / n/a | services < 24.0.5 | 2024-06-10 | https://github.com/keycloak/keycloak/security/advisories/GHSA-69fp-7c8p-crjr |
| CVE-2024-1249 | GHSA-m6q9-p373-g5q8 | high / n/a | protocol.oidc:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-m6q9-p373-g5q8 |
| CVE-2024-1132 | GHSA-72vp-xfrc-42xm | high / n/a | services < 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-72vp-xfrc-42xm |
| CVE-2023-6787 | GHSA-c9h6-v78w-52wj | medium / n/a | authentication:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-c9h6-v78w-52wj |
| CVE-2023-0657 | GHSA-7fpj-9hr8-28vh | low / n/a | broker.oidc:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-7fpj-9hr8-28vh |
| CVE-2023-6717 | GHSA-8rmm-gm28-pj8q | high / n/a | validation:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-8rmm-gm28-pj8q |
| CVE-2024-2419 | GHSA-mrv8-pqfj-7gp5 | high / n/a | protocol.oidc.utils:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-mrv8-pqfj-7gp5 |
| CVE-2023-6544 | GHSA-46c8-635v-68r2 | medium / n/a | services.clientregistration:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-46c8-635v-68r2 |
| CVE-2023-6484 | GHSA-j628-q885-8gr5 | low / n/a | events.log:< 22.0.9 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-j628-q885-8gr5 |
| CVE-2023-3597 | GHSA-4f53-xh3v-g8x4 | medium / n/a | authentication:< 22.0.10, < 24.0.3 | 2024-04-17 | https://github.com/keycloak/keycloak/security/advisories/GHSA-4f53-xh3v-g8x4 |
| CVE-2023-6927 | GHSA-9vm7-v8wj-3fqw | medium / n/a | protocol.oidc:< 23.0.4 | 2024-01-22 | https://github.com/keycloak/keycloak/security/advisories/GHSA-9vm7-v8wj-3fqw |
| CVE-2023-6291 | GHSA-mpwq-j3xf-7m5w | high / 7.1 | protocol.oidc:< 23.0.3 | 2023-12-19 | https://github.com/keycloak/keycloak/security/advisories/GHSA-mpwq-j3xf-7m5w |
| CVE-2023-6134 | GHSA-cvg2-7c3j-g36j | medium / n/a | protocol.oidc:< 23.0.3 | 2023-12-18 | https://github.com/keycloak/keycloak/security/advisories/GHSA-cvg2-7c3j-g36j |
| CVE-2022-2232 | GHSA-8hc5-rmgf-qx6p | low / n/a | storage.ldap:< 23.0.1 | 2023-11-29 | https://github.com/keycloak/keycloak/security/advisories/GHSA-8hc5-rmgf-qx6p |
| CVE-2023-4918 | GHSA-5q66-v53q-pm35 | high / 8.8 | userprofile:22.0.2 | 2023-09-12 | https://github.com/keycloak/keycloak/security/advisories/GHSA-5q66-v53q-pm35 |
| CVE-2023-0105 | GHSA-c7xw-p58w-h6fj | medium / n/a | authentication:< 22.0.1 | 2023-07-18 | https://github.com/keycloak/keycloak/security/advisories/GHSA-c7xw-p58w-h6fj |
| CVE-2023-2585 | GHSA-f5h4-wmp5-xhg6 | medium / n/a | protocol.oidc:< 21.1.2 | 2023-06-28 | https://github.com/keycloak/keycloak/security/advisories/GHSA-f5h4-wmp5-xhg6 |
| CVE-2023-1664 | GHSA-5cc8-pgp5-7mpm | low / n/a | authentication:< 21.1.2 | 2023-06-28 | https://github.com/keycloak/keycloak/security/advisories/GHSA-5cc8-pgp5-7mpm |
| CVE-2023-2422 | GHSA-3qh5-qqj2-c78f | high / 7.1 | authentication:< 21.1.2 | 2023-06-28 | https://github.com/keycloak/keycloak/security/advisories/GHSA-3qh5-qqj2-c78f |
| CVE-2022-4361 | GHSA-3p62-6fjh-3p5h | low / n/a | protocol.saml:< 21.1.2 | 2023-06-28 | https://github.com/keycloak/keycloak/security/advisories/GHSA-3p62-6fjh-3p5h |
| CVE-2023-0264 | GHSA-9g98-5mj6-f9mv | high / 8.7 | < 21.0.1 | 2023-03-02 | https://github.com/keycloak/keycloak/security/advisories/GHSA-9g98-5mj6-f9mv |
| CVE-2022-1438 | GHSA-w354-2f3c-qvg9 | medium / n/a | authentication:< 20.0.5 | 2023-02-27 | https://github.com/keycloak/keycloak/security/advisories/GHSA-w354-2f3c-qvg9 |
| CVE-2022-4137 | GHSA-9hhc-pj4w-w5rv | high / n/a | protocol.oidc:< 20.0.5 | 2023-02-27 | https://github.com/keycloak/keycloak/security/advisories/GHSA-9hhc-pj4w-w5rv |
| CVE-2022-1274 | GHSA-m4fv-gm5m-4725 | medium / n/a | services < 20.0.5 | 2023-02-27 | https://github.com/keycloak/keycloak/security/advisories/GHSA-m4fv-gm5m-4725 |
| CVE-2023-0091 | GHSA-v436-q368-hvgg | low / n/a | < 20.0.3 | 2023-01-12 | https://github.com/keycloak/keycloak/security/advisories/GHSA-v436-q368-hvgg |
| CVE-2022-3916 | GHSA-97g8-xfvw-q4hg | medium / n/a | < 20.0.2 | 2022-12-13 | https://github.com/keycloak/keycloak/security/advisories/GHSA-97g8-xfvw-q4hg |
| CVE-2022-3782 | GHSA-g8q8-fggx-9r3q | high / n/a | < 20.0.2 | 2022-12-13 | https://github.com/keycloak/keycloak/security/advisories/GHSA-g8q8-fggx-9r3q |
| CVE-2022-0225 | GHSA-755v-r4x4-qf7m | medium / n/a | :< 20.0.0 | 2022-11-24 | https://github.com/keycloak/keycloak/security/advisories/GHSA-755v-r4x4-qf7m |
| CVE-2022-2668 | GHSA-wf7g-7h6h-678v | low / n/a | < 19.0.2 | 2022-09-22 | https://github.com/keycloak/keycloak/security/advisories/GHSA-wf7g-7h6h-678v |
| CVE-2022-2256 | GHSA-w9mf-83w3-fv49 | medium / n/a | :< 19.0.2 | 2022-09-22 | https://github.com/keycloak/keycloak/security/advisories/GHSA-w9mf-83w3-fv49 |
| CVE-2022-1245 | GHSA-75p6-52g3-rqc8 | medium / n/a | services < 18.0.0 | 2022-04-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-75p6-52g3-rqc8 |
| CVE-2021-3424 | GHSA-mwm4-5qwr-g9pf | low / n/a | services < 18.0.0 | 2022-04-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-mwm4-5qwr-g9pf |
| CVE-2021-3827 | GHSA-4pc7-vqv5-5r3v | medium / n/a | protocol.saml:< 18.0.0 | 2022-04-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-4pc7-vqv5-5r3v |
| CVE-2020-10734 | GHSA-rvjg-gxwx-j5gf | low / n/a | protocol.oidc:< 18.0.0 | 2022-04-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-rvjg-gxwx-j5gf |
| CVE-2021-20323 | GHSA-m98g-63qj-fp8j | medium / n/a | :< 18.0.0 | 2022-04-25 | https://github.com/keycloak/keycloak/security/advisories/GHSA-m98g-63qj-fp8j |
| CVE-2021-4133 | GHSA-83x4-9cwr-5487 | high / n/a | services < 16.0.0 | 2021-12-20 | https://github.com/keycloak/keycloak/security/advisories/GHSA-83x4-9cwr-5487 |

**Advisory data quality note**: the ranges above are verbatim from the GitHub advisory API after shortening the Maven package prefixes. A few records have malformed or typo'd ranges in the source (e.g. CVE-2026-16443 lists '<26.37.1', CVE-2026-9800 has no component name for the first range, CVE-2024-1730-family advisories list several independent release lines in one string). Parse as advisory text and normalize per release line (see Section 1) before using in code.

## 6. Additional verified Keycloak CVEs not in the repository advisory list

Verified via GitHub global advisory API (`api.github.com/advisories?cve_id=...`), the CVE Services API (`cveawg.mitre.org`) and cvefeed.io. These fill gaps for older releases and freshly assigned CVEs.

| CVE | Advisory / source | Severity / CVSS | Affected | Class | Safe check |
|---|---|---|---|---|---|
| CVE-2020-10770 | GHSA-jh7q-5mwf-qvhw | medium / 5.3 | core <13.0.0 | blind SSRF via OIDC `request_uri` | KC-013 (U*, OOB helpful) |
| CVE-2020-1724 | GHSA-8xj2-47xw-q78c | medium / 4.3 | core <9.0.2 | insufficient session expiry (account manager) | version-only (auth) |
| CVE-2024-7260 | GHSA-g4gc-rh26-m3p5 | medium / 4.4 (cvefeed 6.1) | core <24.0.7 | account-page open redirect via referrer/referrer_uri | KC-017 (U) |
| CVE-2023-6841 | CVE record (cvefeed 7.5) | high | keycloak <24.0.0 | DoS via unbounded attributes | not testable (DoS) |
| CVE-2024-4028 | CVE record (cvefeed 3.8) | low | keycloak 18.0.8 area | stored XSS in admin console (privileged) | version-only |
| CVE-2025-12150 | CVE record (cvefeed 3.1) | low | keycloak <26.4.4 | WebAuthn attestation policy bypass | version-only |
| CVE-2025-12390 | CVE record (cvefeed 6.0) | medium | keycloak <26.0.0 | offline session takeover via reused auth-session ID | version-only |
| CVE-2025-12110 | CVE record (cvefeed 5.4) | medium | keycloak <26.4.3 | offline session stays valid after scope removal | version-only |
| CVE-2025-11429 | CVE record (cvefeed 5.4) | medium | keycloak <26.4.1 | "Remember Me" disable not enforced on existing sessions | version-only |
| CVE-2025-2559 | CVE record (cvefeed 4.9) | medium | 23.0.0-<26.0.11, 26.1.0-<26.1.5 | JWT token-cache exhaustion DoS | not testable (DoS) |
| CVE-2026-1609 | CVE record (cvefeed 8.1) | high (cvefeed) | 26.5.0-<26.5.3 | unauthorized access via JWT Authorization Grant with disabled users | version-only |
| ~~CVE-2023-4727~~ | cvefeed entry | - | - | **Not Keycloak** (dogtag-pki / RH Certificate System token auth bypass) - cvefeed product mapping error, do not include | - |

## 7. Unverified, conflicting or noteworthy claims from sources

1. **CVE-2026-18963 GHSA id ambiguity**: cheat sheet and the Oreveim/exploit-db PoC cite GHSA-4gv3-mc9p-5wqc; GitHub's repository advisory API returns GHSA-6qm4-x97f-55fh. Both map to CVE-2026-18963 with identical ranges/score. Cite GHSA-4gv3 as the canonical pre-existing advisory and mention GHSA-6qm4 (repo advisory, published 2026-11-19) for completeness. The cheat sheet's fix list (26.4.15, 26.6.6, 26.7.2, 26.8.0) is confirmed by the advisory ranges and PoC header.
2. **CVE-2022-4137 affected range conflict**: cheat sheet says `<21.0.0`; advisory says `org.keycloak.protocol.oidc < 20.0.5` (published 2023-02-27). Use the advisory range; treat 20.5.x-20.x as fixed.
3. **CVE-2023-0264 CVSS conflict**: cheat sheet 5.0 / PR:L; GHSA 8.7 / PR:L + UI:R. Use GHSA 8.7 for reporting, note the NVD discrepancy.
4. **CVE-2024-3656 CVSS conflict**: GitHub medium/no score, cheat sheet 5.0, cvefeed 8.1. Report "medium (GitHub), score disputed".
5. **CVE-2024-7260 CVSS conflict**: GitHub 4.4, cvefeed 6.1. Report 4.4 (GitHub) with note.
6. **CVE-2023-6134/6927 CVSS**: GitHub advisories have no CVSS score; cheat sheet lists 5.4/6.1. Mark "NVD/GHSA score unavailable - source: cheat sheet".
7. **cure53 KC-01-006 (X-Forwarded-Host open redirect) has no CVE**; KC-01-002 (X-Forwarded-For spoofing), KC-01-003 (missing headers), KC-01-007 (DCR XSS precursor to CVE-2021-20323), KC-01-008 (refresh token rotation) and KC-01-009 (PBKDF2 iterations) are findings, not CVEs. Include them as misconfig checks (KC-028, KC-027), not CVE entries.
8. **Sources that could not be verified / blocked**:
   - `sentinelone.com/vulnerability-database/cve-2026-18963/`: HTTP 429 + Vercel "Security Checkpoint" on every attempt (both raw curl and the harness fetch tool). No data extracted.
   - `vulners.com`: Cloudflare challenge page cached in `research/raw/vulners.txt`; no data.
   - `ejnlabs.com` cached page: only the marketing title ("Keycloak Penetration Testing UK, From £2,970"); no technical content.
   - `github.com/keycloak/keycloak/security/advisories` HTML page: cached copy truncated by JS/100KB; the API superseded it.
   - cvefeed.io product page: only 20 of 83 CVEs per page; pages 1-2 cached/extracted; remaining pages not fetched (repository advisory API + CVE Services covered the important ones).
9. **cvefeed-only entries that are real Keycloak CVEs but lack a GitHub advisory**: CVE-2023-6841, CVE-2024-4028, CVE-2025-12150, CVE-2025-12390, CVE-2025-12110, CVE-2025-11429, CVE-2025-2559, CVE-2026-1609 - verified through cveawg/CVE records (Section 6). They are not in the 84-row index because Keycloak does not publish repository advisories for them.
10. **cvefeed CVE-2023-4727 is not a Keycloak issue** (dogtag-pki). Excluded.
11. **Not verified and deliberately excluded**: CVE-2026-1609 GHSA mapping (none published at fetch time), CVE-2023-4727, and any CVE mentioned only in blog/Telegram sources without an authoritative record.
12. **nuclei template caveat**: PR #16995 (`http/cves/2026/CVE-2026-18963.yaml`, author DhiyaneshDk) performs a real password change in `step-8` against `username=admin`/`realm=master`. It also posts a **real username** (`admin`) in `step-4`, which on an affected build sets `emailVerified=true` as a side effect. Only steps 1-7 are acceptable, and only if reworked to use a non-resolving canary identifier (as the Oreveim `--check` mode does).
