# Keycloak cheat-sheet coverage

This document maps every section of the user supplied
`research/raw/cheat_sheet.txt` (Keycloak Pentest CheatSheet) plus the verified
advisory research in `research/findings.md` / `research/checks.md` to the modules
that keyclohack ships.

Module kinds:

| Kind | Id prefix | Source |
|------|-----------|--------|
| Native core checks (recon + configuration) | `core-` | `internal/checks/recon.go`, `internal/checks/config.go` |
| Native vulnerability checks | `core-` | `internal/checks/vuln/` |
| Declarative modules | `keycloak-` | `modules/keycloak/*.yaml` (embedded) |

All vulnerability/configuration checks are non-destructive: no users, clients or
realms are created, no email is sent and no data is modified (the SAML audit sends
no SAML messages). Credential brute force is off by default; when enabled it does
submit credentials (`--brute`, opt-in and rate-limited), runs against every
discovered realm (or one with `--brute-realm`), and uses the configured user
list plus, when an admin token is available, enabled realm users from the Admin
API. The browser flow only renders/submits the normal login form. --self is an
opt-in, state-changing self-registration exercise: it creates one temporary
user per eligible realm, obtains that user's token and audits userinfo, roles,
account/admin API access and JWT signature validation. The generated
username/e-mail/password and result are redacted from the console/report by
default; use --show-secrets to preserve them. --self is explicitly opt-in and
state-changing; protect reports that contain revealed credentials. Modules that could change state are marked
`unsafe` and skipped unless `--unsafe` is given; no bundled module currently needs
that flag.

---

## 1. Module inventory

### 1.1 Native vulnerability checks (17)

| Module id | Severity | CVE / class | Active or version-based |
|-----------|----------|-------------|--------------------------|
| `core-cve-2026-18963` | critical | CVE-2026-18963 account takeover | active safe chain, version fallback |
| `core-open-redirect-logout` | medium | pre-18 logout open redirect, CVE-2020-10734 family | active |
| `core-open-redirect-post-logout` | medium | 18.x/19+ post-logout redirect abuse | active |
| `core-redirect-uri-wildcard` | high | permissive redirect URI allowlist (CVE-2023-6291, CVE-2024-2419, CVE-2024-1132, CVE-2024-8883 family) | active |
| `core-xss-cve-2023-6134` | medium | CVE-2023-6134 reflected XSS | active |
| `core-xss-cve-2023-6927` | medium | CVE-2023-6927 reflected XSS | active |
| `core-xss-cve-2022-4137` | medium | CVE-2022-4137 oauth/oob reflected XSS | active |
| `core-xss-cve-2021-20323` | medium | CVE-2021-20323 DCR reflected XSS | active |
| `core-ssrf-cve-2020-10770` | medium | CVE-2020-10770 blind SSRF via request_uri | version-gated, OOB canary optional |
| `core-broken-access-cve-2024-3656` | medium | CVE-2024-3656 admin REST authorization gap | version-gated + endpoint existence |
| `core-session-hijack-cve-2023-0264` | low | CVE-2023-0264 session hijack | version-based only, no exploitation |
| `core-admin-path-bypass` | high | admin console path-normalization bypass, CVE-2025-10939 family | active |
| `core-cve-2024-8883` | medium | CVE-2024-8883 open redirect via localhost redirect_uri | active (benign canary host) |
| `core-cve-2020-27838` | medium | CVE-2020-27838 client-registration information exposure | active (read-only) |
| `core-cve-2026-117691` | critical | CVE-2026-117691 SAML HTTP-Redirect signature bypass | version-gated; SAML usage confirmed via admin API before a critical claim |
| `core-cve-2026-127227` | critical | CVE-2026-127227 post-broker-login completion-state account takeover | version-gated; safe precondition probe (IdP login link + reset-credentials reachable) — lab-verified 26.8.2 vs 26.8.3 |
| `core-cve-2018-14655` | medium | CVE-2018-14655 legacy form_post state XSS | active with strict executable-reflection check |

`core-keycloak-detected`, `core-oidc-discovery`, `core-client-enumeration`,
`core-version-fingerprint`, `core-admin-console-reachable`, `core-open-registration`,
`core-forgot-password-enabled`, `core-direct-grant-enabled`,
`core-security-headers`, `core-cve-database`, `core-spa-keycloak-config`,
`core-authenticated-config-audit` (admin token only; read-only),
`core-saml-metadata-audit` (public IdP/SP descriptor), `core-oidc-discovery-audit`,
`core-jwks-audit` and `core-jwt-signature-selftest` (token-gated, read-only).

### 1.3 Declarative YAML modules (17)

| Module id | Severity | Fires on a default healthy instance | Purpose |
|-----------|----------|-------------------------------------|---------|
| `keycloak-serverinfo-unauthorized` | critical | no (401) | unauthorised /admin/serverinfo |
| `keycloak-userinfo-without-token` | high | no (401) | userinfo claims without a token |
| `keycloak-token-endpoint-cors-misconfig` | medium | no (no ACAO on the actual response) | token endpoint reflects Origin with credentials (hardening review; verify impact per grant/client) |
| `keycloak-dynamic-client-registration-exposed` | info | yes (intended exposure note) | DCR parsing anonymous metadata requests |
| `keycloak-oauth-oob-endpoint-present` | info | yes (intended recon) | deprecated oauth/oob handler still served |
| `keycloak-uma2-configuration-exposed` | info | yes (intended recon) | UMA 2.0 discovery published |
| `keycloak-saml-descriptor-exposed` | info | yes (intended recon) | SAML IdP metadata published |
| `keycloak-device-authorization-enabled` | info | yes (intended recon) | device grant advertised |
| `keycloak-oidc-request-uri-enabled` | info | yes (intended recon) | request_uri supported by discovery |
| `keycloak-login-theme-version-hint` | info | yes (intended recon) | theme resource names as version hint |
| `keycloak-account-console-exposed` | info | yes (intended recon) | account console enabled |
| `keycloak-legacy-auth-prefix-detected` | info | no (404) | legacy /auth context path also served |
| `keycloak-legacy-admin-console-theme` | info | no (v2 theme) | legacy admin console theme |
| `keycloak-json-file-exposure` | low | no (404) | exposed keycloak.json adapter configuration |
| `keycloak-admin-console-config-disclosure` | low | no (404) | admin console configuration disclosure |
| `keycloak-oidc-unsigned-alg-none` | medium | no | discovery advertises unsigned (alg=none) ID tokens |
| `keycloak-admin-console-config-secret-leak` | critical | no | unauthenticated console config exposes a client secret (issue #45728) |

The eight modules that fire on a healthy default installation are deliberately
informational exposure/fingerprint observations, worded that way in their
description and impact. They are not vulnerability claims.

---

## 2. Cheat-sheet coverage matrix

### 2.1 Basic information

| Cheat-sheet item | Covered by | Notes |
|------------------|------------|-------|
| Realm-scoped endpoint layout /realms/{realm}/... | `core-keycloak-detected`, `core-oidc-discovery`, all native checks | Discovery is performed once and shared; module requests are derived from the discovery document when available. |
| /auth prefix deployments | `keycloak-legacy-auth-prefix-detected`, target discovery (base URL probing with and without /auth) | Fingerprint only; the absence of /auth is not proof of a version. |
| /admin/{realm}/console/ | `core-admin-console-reachable`, `core-admin-path-bypass` | Reachability is informational; only a blocked-baseline bypass is reported. |

### 2.2 Version detection

| Cheat-sheet item | Covered by | Detection notes | False-positive caveats |
|------------------|------------|-----------------|------------------------|
| GET /admin/serverinfo | `keycloak-serverinfo-unauthorized` (unauth exposure), `core-version-fingerprint` (version), `core-cve-database` (correlation) | 200 with `systemInfo` is a critical exposure; 401 is the expected healthy state. With `--admin-user/--admin-password` or `--admin-token` the version becomes exact and unlocks the CVE database. | A WAF login page returning 200 is not serverinfo; the module requires the `systemInfo` marker. |
| /auth prefix | `keycloak-legacy-auth-prefix-detected` | 200 on /auth/realms/... indicates WildFly style (<17) or a custom relative path / proxy rewrite. | Modern versions can also use /auth via `--http-relative-path`; never concludes a version alone. |
| Admin console and frontend resources | `keycloak-legacy-admin-console-theme`, `keycloak-login-theme-version-hint`, `core-version-fingerprint` | Extracts theme names: `admin/keycloak/` (legacy, <19), `admin/keycloak.v2/` (19+), `account/keycloak.v3` (21.1+, default 24), `login/keycloak.v2` (19+). | Custom themes, CDN/proxy rewrites and resource hashes are not version numbers; treat as hints only. |
| Logout behavior | `core-open-redirect-logout`, `core-open-redirect-post-logout`, `core-version-fingerprint` hints | Single redirect_uri followed -> pre-18 behaviour; post_logout_redirect_uri + client_id accepted with confirmation page -> 19+; the redirect checks only report an off-site 302. | A 200 logout confirmation page is normal, not an open redirect. |
| Version detection via known CVEs | `core-cve-2026-18963`, `core-cve-database` | Only CVE-2026-18963 can be actively proven unauthenticated. Everything else is version-correlated (confidence `firm` because the detected version is exact) and auto-dropped when an active module covers the same CVE. | A failed active check is not version evidence; never downgrade a version range from a negative probe. |
| Recommended fingerprinting order | Implementation order mirrors it: discovery -> /auth probe -> theme hints -> logout behaviour -> CVE correlation. | — | — |

### 2.3 Account takeover - CVE-2026-18963

| Aspect | Implementation |
|--------|----------------|
| Module | `core-cve-2026-18963` (native, critical, CVSS 9.1, advisory GHSA-4gv3-mc9p-5wqc / GHSA-6qm4-x97f-55fh) |
| Affected | `>=26.0.0 <26.4.15`, `>=26.5.0 <26.6.6`, `>=26.7.0 <26.7.2`; fixed in 26.4.15, 26.6.6, 26.7.2 (and 26.8.0+) |
| Safe chain | discovery -> authorization request (PKCE S256, random state) -> login page -> reset-credentials link (anchor or kcContext.loginResetCredentialsUrl) -> reset form -> POST tryAnotherWay=on -> authenticator selector -> POST non-resolving canary username only -> re-entry GET -> POST an empty body to the re-rendered selector action. HTTP 400 means the reset-email handler ran without an action token and without a resolving user; a redirect that reaches a set-password form is also proof. |
| Hard stops | The chain never fills or submits a password form (after a redirect it may only inspect the rendered page to confirm the flow advanced), never submits password-new/password-confirm, never uses a resolving identifier, never asks Keycloak to send mail and is bounded to fewer than 10 requests. The nuclei template step 8 (actual password set) is deliberately not ported. |
| Fallback | When the active check is inconclusive (Forgot password disabled, custom theme, throttling, network) and the detected version is inside an affected range, a tentative HIGH finding is emitted stating the active check was inconclusive. The fallback never fires when the active check concluded the realm is safe. |
| False positives | A patched build renders no selector form on re-entry (or a 200 non-advancing empty POST), so it is classified not vulnerable. Proxy caching is avoided with unique state, nonce and canary values per run. |

### 2.3b Account takeover - CVE-2026-127227 (identity brokering)

| Aspect | Implementation |
|--------|----------------|
| Module | `core-cve-2026-127227` (native, critical, CVSS 9.6, CWE-841; fixed upstream in 26.8.3 by commit af9472e7, which also fixes CVE-2026-114461) |
| Affected | `<26.8.3` — no lower bound: the vendor also shipped 26.4.19 / RH-SSO 7.6.15 fixes as separate product versions |
| Preconditions | An enabled identity-provider login link on the realm login page (`/broker/{alias}/login`) AND the reset-credentials (Forgot password) flow reachable. The attacker additionally needs a valid external-IdP account linked to a local user — the check never uses any account. |
| Safe probe | Authorization request (PKCE S256, random state, `account` client first) -> login page scan for enabled IdP anchors -> GET `/realms/{realm}/login-actions/reset-credentials` accepting HTTP 200 with the choose-user form (or a non-redirecting form response) as Forgot-password-enabled. Bounded by the shared flow request budget. |
| Grading | Version >= 26.8.3: silent. Version in range + both preconditions: CRITICAL/certain. IdP link only (reset probe failed): CRITICAL/tentative (the domain-renaming variant of the same root cause does not need Forgot password). Reset only: HIGH/tentative, name "CVE-2026-127227: affected version, brokering unconfirmed". Neither precondition and version-only: HIGH/tentative fallback. Version unknown: silent unless both preconditions are positively confirmed (CRITICAL/tentative). |
| Hard stops | No login is ever completed, no victim username is submitted, no broker login is started and no state changes; the probe only reads the anonymous login page and the reset-credentials entry response. |
| Lab | research/cve/cve-2026-127227-lab.md — the supplied dinosn PoC confirmed the takeover on 26.8.2 (exit 0, token subject = victim) and was refused on 26.8.3 (victim-submission POST 400, no code from the parked completion URL); the check returned CRITICAL/certain and silent respectively. |

### 2.4 SSRF - CVE-2020-10770

| Aspect | Implementation |
|--------|----------------|
| Module | `core-ssrf-cve-2020-10770` (native, medium, CVSS 5.3, GHSA-jh7q-5mwf-qvhw) |
| Affected | `<13.0.0` |
| Detection | Authorization request with `request_uri` set to an inert canary (`http://127.0.0.1:1/...`) by default, or to the operator supplied `--oob-url`. Reported as tentative because the SSRF is blind. |
| False-positive caveats | No finding is produced when the version is known and outside the range, or when no version and no OOB canary are available. A single GET only; no external egress without --oob-url. |

### 2.5 Open redirect

| Cheat-sheet item | Module | Detection notes | False-positive caveats |
|------------------|--------|-----------------|------------------------|
| Logout open redirect (pre-18, `redirect_uri`) | `core-open-redirect-logout` | GET logout?redirect_uri=https://example.com/ without following redirects; finding only on 3xx to example.com. | A 200 logout confirmation page is not a finding (observed on 26.3.1). |
| Logout after 18.0.0 (post_logout_redirect_uri + id_token_hint) | `core-open-redirect-post-logout` (client_id variant; no id_token_hint probe) | The scanner never obtains a real id_token_hint, so the 18.x-specific flow is only covered indirectly; the check tries registered clients then account with post_logout_redirect_uri and reports only an immediate off-site redirect. | Missing id_token_hint must fail closed; a 400 "Invalid redirect_uri" (observed on 26.3.1) is the healthy answer. |
| Logout after 19.0.0 (client_id variant) | `core-open-redirect-post-logout` | Same request shape as the 19+ POC. | Confirmation page (200) is acceptable; only an automatic off-site 302 is reported. |
| redirect_uri wildcard | `core-redirect-uri-wildcard` | For every known client (account, security-admin-console, admin-cli plus discovered clients) sends an authorization request with a random https://example.com/kc-<rand> redirect_uri and reports a client that renders the login page (accepted) instead of a redirect_uri validation error. | Keycloak may render a 200 error page; acceptance requires a form and the absence of "Invalid parameter: redirect_uri". A wildcard entry may be intentional for subdomains; the finding is high severity because code interception follows from accepting an arbitrary foreign URI. |
| redirect_uri duplication | `core-xss-cve-2023-6134`, `core-xss-cve-2023-6927` (duplicated redirect_uri variants) | Both XSS modules send single and duplicated redirect_uri requests; the duplicated parameter variant is the unauthenticated path from the cheat sheet. The open-redirect flavour of duplication (response_mode=fragment) is not separately reported; the 26.3.1 calibration rejects it with a redirect_uri validation error. | A reflected canary host alone is not an open redirect; only an off-site 3xx is reported by the logout modules. |

### 2.6 XSS

| Cheat-sheet CVE | Module | Affected (verified) | Vulnerable signal | False-positive caveats |
|-----------------|--------|---------------------|-------------------|------------------------|
| CVE-2021-20323 | `core-xss-cve-2021-20323` | `>=10.0.0 <18.0.0` | A JSON field name marker is reflected unescaped in an HTML (`text/html`) DCR error response. | A JSON error body, an HTML-encoded reflection, 401/403 or 404 is not XSS. The POST body is an invalid client representation and is rejected before any client creation. |
| CVE-2022-4137 | `core-xss-cve-2022-4137` | `<20.0.5` (cheat sheet said <21.0.0; the advisory range is authoritative) | The oauth/oob error page renders an anchor href that resolves to `javascript:` after NUL stripping and entity decoding. | Merchant reflection in a text node is not XSS; the module only accepts executable anchor hrefs. The javascript payload is inert in the scanner (no browser). |
| CVE-2023-6134 | `core-xss-cve-2023-6134` | `<23.0.3` | Authorization request with response_mode=form_post and redirect_uri=javascript:... renders a form whose action starts with `javascript:`. | Requires the unauthenticated duplicated-parameter variant (also sent). A 400 "Invalid parameter: redirect_uri" or the string inside a hidden input is not a finding. |
| CVE-2023-6927 | `core-xss-cve-2023-6927` | `<23.0.4` | Same signal with response_mode=form_post.jwt (bypass of the CVE-2023-6134 fix). | Same caveats; both variants are sent. |

### 2.7 Improper authorization / impersonation

| Cheat-sheet item | Covered by | Notes |
|------------------|------------|-------|
| CVE-2023-0264 session hijack | `core-session-hijack-cve-2023-0264` | Version-based only, tentative low finding when the detected version is `<21.0.1` (CVSS 8.7 per GHSA; the cheat sheet said 5.0). No token replay, no impersonation and no victim data access is attempted. |
| Profile data modification via the account console | `keycloak-account-console-exposed` + `core-security-headers` | Only the exposure of the account console (302 to login) is observable unauthenticated. Editing profile data, email impersonation against email-mapped clients and LDAP edit-mode abuse require an authenticated user and remain a manual/greybox test; see `research/checks.md` KC-017/KC-024. |

### 2.8 Broken access control

| Cheat-sheet item | Module | Detection notes | False-positive caveats |
|------------------|--------|-----------------|------------------------|
| CVE-2024-3656 (low-priv users can call admin REST, e.g. testLDAPConnection SSRF) | `core-broken-access-cve-2024-3656` | Version-gated (`<24.0.5`) plus evidence that `/admin/realms/{realm}/testLDAPConnection` exists (401 without a token). Reported tentative MEDIUM. No LDAP request is sent. | Confirmation needs a low-privilege bearer token (greybox); the unauth 401 only proves the endpoint exists. A realm that removed the endpoint is skipped. |
| Admin console access bypass (`//admin;/`, matrix parameters) | `core-admin-path-bypass` | GET the plain /admin/{realm}/console/ baseline; only when the baseline is blocked (403/404) are the variants (`//admin;/`, `/admin;/`, `/admin/..;/`, encoded `%3B` and dot-segment forms) tested. A 200/3xx variant reports a HIGH finding. | If the baseline is already reachable (200/302) the test is inconclusive and nothing is reported (26.3.1: baseline 200, variants 500/405/404). This is also the safe pattern for CVE-2025-10939 style proxy bypasses. |

### 2.9 Client_id enumeration

| Cheat-sheet item | Covered by | Notes |
|------------------|------------|-------|
| Client ids from discovery, scopes_supported and built-ins | `core-client-enumeration` | Uses the token endpoint error oracle (unknown client -> invalid_client) over a bounded built-in list plus discovered scopes. Results feed `core-redirect-uri-wildcard`, `core-open-redirect-post-logout` and YAML `{{client_id}}`. |
| Discovery document recon | `core-oidc-discovery`, `keycloak-device-authorization-enabled`, `keycloak-uma2-configuration-exposed`, `keycloak-oidc-request-uri-enabled` | Informational endpoint inventory. scopes_supported does not directly list clients; the enumeration module treats entries as candidates only. |

### 2.10 Interesting routes

| Cheat-sheet route | Covered by | Notes |
|-------------------|------------|-------|
| /realms/{realm}/.well-known/openid-configuration | `core-oidc-discovery` | 200 JSON inventory, informational. |
| /realms/{realm}/protocol/openid-connect/auth | `core-cve-2026-18963`, `core-redirect-uri-wildcard`, `core-xss-*`, `keycloak-login-theme-version-hint` | Used as the probe surface; no login is ever completed. |
| .../logout | `core-open-redirect-logout`, `core-open-redirect-post-logout` | See section 2.5. |
| .../token | `core-direct-grant-enabled`, `keycloak-token-endpoint-cors-misconfig` | One canary password-grant attempt by the core module; CORS check sends only a rejected request. |
| .../oauth/oob | `keycloak-oauth-oob-endpoint-present`, `core-xss-cve-2022-4137` | Presence is informational; the XSS module only inspects the error reflection. |
| /realms/{realm}/clients-registrations/default and /openid-connect | `keycloak-dynamic-client-registration-exposed`, `core-xss-cve-2021-20323` | Only malformed bodies are sent; no client is ever created. Anonymous/open DCR cannot be proven without creating a client, so that is documented as a manual policy review instead of an automated claim. |
| /realms/{realm}/account/ | `keycloak-account-console-exposed` | 302 to the login page confirms the account console. |
| /admin/{realm}/console/ | `core-admin-console-reachable`, `core-admin-path-bypass`, `keycloak-legacy-admin-console-theme` | Reachability + theme + bypass checks. |
| /realms/{realm}/protocol/openid-connect/registrations (account registration) | `core-open-registration` | Registration form served without authentication -> medium misconfiguration. |
| SAML descriptor | `keycloak-saml-descriptor-exposed` | Metadata inventory; SAML signature CVEs are version-correlated, not actively probed. |
| JWKS / certs | not automated | JWKS is public by design; algorithm inspection is documented as a manual note in `research/checks.md` KC-026. |

### 2.11 Greybox testing

| Cheat-sheet item | Automated coverage | Manual counterpart |
|------------------|--------------------|--------------------|
| Check version and match known CVEs | `core-version-fingerprint` + `core-cve-database` (version-based correlation, auto-dropped when an active module covers the CVE) | Confirm advisory mapping with `research/findings.md`. |
| Go through all client_id values | `core-client-enumeration` + `core-redirect-uri-wildcard` | Review Valid Redirect URIs in the admin console. |
| Make sure account fields are disabled | Not observable unauthenticated; `keycloak-account-console-exposed` shows the console is enabled | Authenticated profile/USER_PROFILE review. |
| Check redirect_uri wildcards | `core-redirect-uri-wildcard` | Exact URI review per client. |
| LDAP User Federation edit mode READ_ONLY | Not observable unauthenticated | Admin console / LDAP mapping review (see KC-017). |

---

## 3. Additional CVEs from research/findings.md

The cheat sheet is a subset of the verified advisory set. The following
additional CVEs are relevant and covered as follows.

| CVE | Coverage |
|-----|----------|
| CVE-2020-10734 (logout CSRF, <18.0.0) | `core-open-redirect-logout` requests the same unauthenticated logout endpoint; version-correlated note through the CVE database. |
| CVE-2023-6291, CVE-2024-2419, CVE-2024-1132, CVE-2024-8883, CVE-2022-3782 (redirect_uri validation bypass family) | `core-redirect-uri-wildcard` detects permissive redirect acceptance for known clients. Mutation-specific payloads (authority desync, encoded traversal, localhost URIs) are not sent automatically; they are documented in `research/checks.md` KC-009 for manual follow-up. |
| CVE-2025-10939 (admin console restriction bypass via relative paths, keycloak-quarkus-server <26.4.4) | `core-admin-path-bypass` covers the blocked-baseline -> reachable-variant pattern and cites the advisory. |
| CVE-2024-4540 (PAR parameters in plaintext KC_RESTART, <24.0.5) | Not automated: inspecting or storing session cookies would violate the no-secret-in-evidence rule. Version note only. |
| CVE-2024-7260 (account page open redirect via referrer, <24.0.7) | Not automated; the account console is only checked for exposure. A referrer probe is documented in KC-017 for manual testing. |
| CVE-2021-20323 / CVE-2022-4137 / CVE-2023-6134 / CVE-2023-6927 | Active native XSS probes, see section 2.6. |
| CVE-2024-8698, CVE-2026-2092, CVE-2026-16442, CVE-2026-16443 (SAML) | Version-correlated only; `keycloak-saml-descriptor-exposed` provides context that SAML is deployed. Assertion forging is out of scope. |
| CVE-2025-11538 (debug port bound to 0.0.0.0, <26.4.4) | Not automated; a TCP port probe is out of scope for an HTTP scanner. Version note only. |
| CVE-2026-16102, CVE-2026-15572, CVE-2026-9705, CVE-2026-9086 (DCR manipulation) | Version-correlated plus the DCR exposure note; proving them requires creating or modifying dynamic clients, which the safety model forbids. |
| Remaining 84+ GHSA advisories in `research/findings.md` | `core-cve-database` correlates the detected version with the full embedded advisory table (188 Keycloak advisory entries) and reports version-based findings with confidence `firm`, dropped automatically when an active module covers the same CVE. |

---

## 3.1 Upstream-parity additions (v1.8.0)

Informed by [research/upstream/batch-a.md](../research/upstream/batch-a.md),
[research/upstream/batch-b.md](../research/upstream/batch-b.md) and the
ProjectDiscovery Keycloak nuclei templates (saved under
`research/upstream/nuclei/`):

| Area | Added in v1.8.0 | Source |
|------|-----------------|--------|
| Browser login flow credential testing | `--brute-mode browser` (kc-form-login -> POST -> 302), required-action detection, lockout handling; all discovered realms by default | kcbrute, neuronaddict |
| ROPC pending required action | `invalid_grant` + "Account is not fully set up" reported as valid credential | keyclaw, kcbrute |
| Authenticated configuration audit | realm brute-force/SSL/password policy; client redirect/web-origin/grant/PKCE/scope/logout/SAML hardening; simple client-policy coverage downgrade | Phase Two client checker |
| SAML metadata audit | public IdP/SP descriptor: certificate expiry, SHA-1, HTTP SSO/ACS/SLO, signing requirements | foxcornlab SAML scanner + Phase Two |
| CVE-2026-117691 | version-gated grading with SAML usage confirmation through the admin API; below-26.4 ungraded note | foxcornlab SAML scanner |
| Unauthenticated exact version | theme `resources/<version>/` fingerprint from `/welcome`, `/` and login page — best effort: some builds use a resource hash instead of the version (verified on 26.3.1 dev), never overrides authenticated serverinfo | foxcornlab SAML scanner |
| Legacy/nuclei checks | CVE-2024-8883, CVE-2020-27838, CVE-2018-14655, exposed keycloak.json, admin console config disclosure, OIDC alg=none advertising | nuclei-templates, neuronaddict |
| Recon wordlist | realm list expanded from 23 to 82 names | KeySniper |
| JWT/OIDC/key auditing | OIDC discovery hardening, JWKS key hygiene, JWT none/algorithm-confusion self-test, realm key/token lifecycle, CVE-2026-11800 IdP precondition, console-config secret leak | Phase Two OIDC Discovery Inspector/JWKS Verifier, Skycloak JWT research, Keycloak issues #45728/#49220, CVE-2026-11800 PoC |

Not ported: password-changing takeover and post-ATO shell (KeySniper), anonymous
DCR create/delete proof, SAML attack traffic, client-secret retrieval and local
`kc.sh` execution; see the research reports for the safety rationale.

## 3.2 JWT, OIDC and signing-key checks (v1.9.0)

| Check | Module | What it catches |
|-------|--------|-----------------|
| OIDC discovery hardening | `core-oidc-discovery-audit` | issuer mismatch/HTTP issuer, missing/non-S256 PKCE, implicit response types, HMAC-only/none signing advertisements, plaintext endpoints/JWKS, request_uri registration, RFC 9207 issuer response |
| JWKS key hygiene | `core-jwks-audit` | public `oct` keys, private key components, RSA < 2048 bits, expired/expiring x5c certs, missing/duplicate kid |
| JWT validation self-test | `core-jwt-signature-selftest` | resource endpoint accepts `alg:none` or HS256 signed with the realm public key (requires the scanner's own token; read-only; tokens never stored) |
| Realm JWT/key settings | `core-authenticated-config-audit` | symmetric/none default signature algorithm, weak/expired active realm key, long access/SSO/offline lifetimes, missing refresh-token rotation/reuse limits, CVE-2026-11800 IdP precondition |
| Admin console secret leak | `keycloak-admin-console-config-secret-leak` (YAML) | unauthenticated `/admin/<realm>/console/config` returns a client secret (Keycloak issue #45728) |
| Admin API client secret leak | `core-authenticated-config-audit` | client list response contains a raw `secret` (issue #49220) |
| Existing unsigned-ID-token check | `keycloak-oidc-unsigned-alg-none` (YAML) | `id_token_signing_alg_values_supported` contains none |

Sources and the full field checklist: [research/upstream/jwt-keys.md](../research/upstream/jwt-keys.md).
Safety: discovery/JWKS checks are unauthenticated GETs; the JWT self-test only uses the
scanner's own token against a read-only endpoint and reports only acceptance of a forged
variant; no key extraction, no token minting for other users and no state changes.

## 3.3 Full CVE coverage matrix (v1.10.0)

A separate researched matrix covers **381 Keycloak CVEs** from OpenCVE/Feedly,
Vulmon, GitHub keycloak/keycloak CVE issues, Exploit-DB/NVD, Cloud-IAM and the
embedded GHSA/OSV DB. It records min/max affected versions, category, severity,
version-DB coverage, dedicated module, public-PoC status and sources.

- [reports/cve-matrix.html](../reports/cve-matrix.html) — filterable HTML
- [reports/cve-matrix.md](../reports/cve-matrix.md) — Markdown
- [reports/cve-matrix.csv](../reports/cve-matrix.csv) — CSV
- [reports/cve-matrix.json](../reports/cve-matrix.json) — JSON
- [research/cve/README.md](../research/cve/README.md) — sources, method, caveats

The matrix also records the minimum **access** required to trigger each CVE
(unauth, user, admin, unknown/component-specific); the HTML has an access filter
and a per-row detail drawer with the exact prerequisite notes.

Every entry with a version-usable range is covered by `core-cve-database`
(the generic version-correlation module). Dedicated active/config checks exist
for 21 CVEs; 5 CVEs have a known public PoC/exploit reference and 3 are lab-verified (CVE-2026-1529, CVE-2026-18963, CVE-2026-127227). The matrix also records minimum required access (unauth/user/admin/unknown) for every row. Multi-branch rows with a bare upper bound (for example CVE-2023-6544's < 22.0.10) show an unbounded Min rather than a misleading lower bound from another branch. CISA Vulnrichment enrichment (SSVC exploitation/automatable/technical impact, KEV, ADP CVSS/CWE) is cached in research/cve/vulnrichment.json and exposed through the Can exploit column/filter: ready, check, poc, version or none. Adapter,
dependency and ungraded entries are marked `DB ~` and are not mapped to
Keycloak-server versions to avoid false positives. OX Radar and Feedly blocked
automated access (Cloudflare 403); their CVE population is covered via the other
sources/NVD.

## 3.4 kcwarden configuration-auditor integration (v1.11.0)

The full **iteratec/kcwarden** configuration auditor and monitor feature set is
reimplemented in Go under `internal/kcwarden` and exposed through:

- 53 native `kcw-*` modules (30 client, 13 realm, 9 identity-provider, 1 scope),
- 8 configurable monitors,
- offline `keyclohack download` / `audit` / `review` /
  `generate-config-template` commands,
- live scan integration when an admin token is available (one shared
  `partial-export` fetch per target),
- kcwarden-compatible YAML allowlists/monitors and CSV reports,
- `core-kcwarden-audit-health` for export/config failures.

Parity: client findings matched upstream on its stock fixture (112/112 with the
default config, 247/247 with ignore-disabled-clients); monitor output matched on
33 upstream configurations including entity/severity/message fields.

Full mapping, CLI differences and caveats: [KCWARDEN.md](KCWARDEN.md).
Upstream: iteratec/kcwarden (Apache-2.0); attribution in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## 3.5 OAuth/OIDC enumeration and proxy-SSRF features

Added from the Pentest Book OIDC/OAuth pages and the HackTricks SSRF
absolute-form request-line section:

- OIDC/OAuth capability extraction in recon (claims, response types/modes,
  client auth methods, PKCE methods, DCR/PAR/device/CIBA, WebFinger).
- Discovery hardening findings for DCR, legacy grants, device/CIBA/PAR
  exposure and token-endpoint CORS.
- Authorization-endpoint client-enumeration oracle in addition to the token
  endpoint oracle.
- Active `core-oauth-redirect-uri-bypass` matrix (admin token, rejected control
  required, only `.invalid` hosts, no login/code exchange).
- `core-absolute-url-request-line-ssrf` raw absolute-form probe with forced
  loopback canary confirmation and optional `--oob-url` probe.

Details and excluded client-side/credentialed attacks:
[OAUTH-OIDC-SSRF.md](OAUTH-OIDC-SSRF.md).

## 3.6 Article-driven hardening checks

From the supplied Medium/blog Keycloak writeups: source-map exposure,
plaintext/cookie transport security, verbose error/stack-trace exposure,
X-Forwarded-*/Forwarded header trust, stricter security-header value checks,
default-credential brute support, PKCE plain and token-exchange discovery
findings, and a corrective CORS check (actual token response required, not just
OPTIONS preflight). CVE-2021-20323, CVE-2020-10770, CVE-2020-27838,
CVE-2024-8698 and CVE-2026-18963 are covered by existing active/version checks.

Per-article status: [ARTICLES-COVERAGE.md](ARTICLES-COVERAGE.md).

## 3.7 2026 host-header and runtime-tactic additions

- `core-host-header-reset-poisoning` (High): reset-credentials form action
  checked with X-Forwarded-Host, Forwarded, X-Forwarded-Server, X-Original-Host,
  X-Host, X-Forwarded-For and Forwarded-Host; detects the fixed-host-header
  bypass pattern without submitting the form or sending email.
- `core-cve-2024-11736-config` (Medium, admin token): flags ${...}
  environment/property placeholders in client Admin and logout URLs without
  triggering the outbound callback.
- `core-cve-2026-114938` (Critical, admin token): Java4Shell runtime check reads
  javaVersion from /admin/serverinfo; affected OpenJDK 17/21/25/27 builds are
  reported, with the AVX-512 VBMI/CPU caveat documented.

## 4. Deliberately not implemented

These are excluded for safety, DoS or victim-interaction reasons. Do not add them
as automated checks:

| Class | Examples | Reason |
|-------|----------|--------|
| Completing CVE-2026-18963 | nuclei step 8 / PoC --set-password | Would change the victim password and lock the account out. |
| Account lockout / brute-force bypass | CVE-2024-1722, CVE-2024-4629 | DoS / lockout risk; credential testing is the brute-force module's opt-in job. |
| Email sending / phishing chains | CVE-2025-8419, CVE-2025-7365, CVE-2025-10044 above info level | Sends mail or needs victim interaction. |
| Resource exhaustion | CVE-2023-6841, CVE-2025-2559, CVE-2026-16100, CVE-2025-11419 | DoS. |
| SAML assertion forgery | CVE-2024-8698, CVE-2026-2092, CVE-2026-16442/16443 | Requires forged assertions and trust material. |
| Dynamic client manipulation | CVE-2026-16102, CVE-2026-15572, CVE-2026-9086, CVE-2026-9705 | Requires creating/modifying clients or Registration Access Tokens. |
| Destructive admin actions | CVE-2025-13467, CVE-2026-9083, CVE-2025-9162 | Admin-level deserialization / file probing / imports. |
| Session hijack exploitation | CVE-2023-0264, CVE-2020-1724, CVE-2025-12390 | Victim session/personal data involvement; version/correlation only. |
| Forged-token attacks | CVE-2026-11800, CVE-2026-90997 | Requires token forging/replay infrastructure. |
| Default credentials | admin/admin style logins | Owned by the brute-force module with explicit opt-in. |

---

## 5. Calibration log (Keycloak 26.3.1, 2026-11-25)

Target: `http://127.0.0.1:8090` (throwaway local instance, master realm plus a
demo realm). Version 26.3.1 was confirmed through authenticated
`/admin/serverinfo`; unauthenticated serverinfo answered 401.

| Check | Observed behaviour | Result |
|-------|--------------------|--------|
| CVE-2026-18963 chain | Login page exposed the reset link; tryAnotherWay rendered the selector; canary username POST returned the "email sent" page; re-entry re-rendered the selector; empty selector POST returned HTTP 400. | AFFECTED, critical/certain, no password step, fewer than 10 requests. For calibration the master realm's Forgot password setting had to be enabled; it was left enabled so the demo shows the active finding. |
| Logout redirect_uri | HTTP 200 logout confirmation page (not a redirect). | no finding |
| Logout post_logout_redirect_uri + client_id | HTTP 400 (redirect not allowed). | no finding |
| redirect_uri wildcard | account, security-admin-console and admin-cli all answered 400 "Invalid parameter: redirect_uri". | no finding |
| CVE-2023-6134 / 6927 | 400 "Invalid parameter: redirect_uri", no javascript form action; both single and duplicated redirect_uri variants. | no finding |
| CVE-2022-4137 | 200 page, payload HTML-escaped, no executable anchor. | no finding |
| CVE-2021-20323 | 400 JSON error body from both DCR endpoints (escaped field name, not HTML). | no finding |
| CVE-2020-10770 | Version 26.3.1 is outside <13.0.0. | no finding |
| CVE-2024-3656 | testLDAPConnection answers 401; version outside affected range. | no finding |
| CVE-2023-0264 | Version outside <21.0.1. | no finding |
| admin path bypass | Baseline /admin/master/console/ returns 200; variants return 500/405/404/302. | inconclusive, no finding |
| Info YAML modules | request_uri-enabled, oauth-oob-present, DCR exposure note, login-theme hint, device grant, SAML descriptor, account console and UMA2 fired as informational exposure/recon. | expected |
| Conditional YAML modules | serverinfo-unauthorized, userinfo-without-token, token-endpoint-cors-misconfig, legacy-auth-prefix-detected, legacy-admin-console-theme stayed silent. | expected on a healthy default |

Regular calibration command:

```shell
go run . scan -u http://127.0.0.1:8090 --admin-user admin --admin-password admin --show-evidence
```

Hermetic coverage lives in `internal/checks/vuln/vuln_test.go`:
CVE-2026-18963 vulnerable fixture, patched fixture and version fallback, logout
open redirect, redirect_uri wildcard, and the XSS reflection checks. The YAML
suite is validated by the same test file (schema, unique ids, keycloak tag,
documentation fields).

---

## 6. Version range corrections applied

| CVE | Cheat sheet | Verified range used | Source |
|-----|-------------|---------------------|--------|
| CVE-2022-4137 | <21.0.0 | `<20.0.5` | GHSA-9hhc-pj4w-w5rv |
| CVE-2023-0264 | <21.0.1, CVSS 5.0 | `<21.0.1`, CVSS 8.7 | GHSA-9g98-5mj6-f9mv |
| CVE-2026-18963 | ranges without GHSA | three ranges, two GHSAs (4gv3-mc9p-5wqc, 6qm4-x97f-55fh) | advisories |
| CVE-2021-20323 | 10.0.0 <= x < 18.0.0 | `<18.0.0` | GHSA-m98g-63qj-fp8j |
| CVE-2023-6134 / 6927 | <23.0.3 / <23.0.4 | unchanged | GHSA-cvg2-7c3j-g36j, GHSA-9vm7-v8wj-3fqw |
| CVE-2024-3656 | <24.0.5, conflicting CVSS | `<24.0.5`, CVSS 5.0 reported with caveat | GHSA-2cww-fgmg-4jqc |

---

## 7. Maintenance

- Add or adjust declarative checks without touching Go code; see
  `docs/MODULES.md` for the schema, variables and matcher semantics.
- Native vulnerability checks live in `internal/checks/vuln/` and are registered
  from `Modules()` in `internal/checks/vuln/register.go`.
- The advisory table behind `core-cve-database` is maintained separately from
  these checks; active modules always take precedence over its version-based
  correlation findings.
