# Keycloak Non-Destructive Check Specifications

Prepared by: researcher (keyclohack)
Date: 2026-11-25
Companion: `research/findings.md` (CVE evidence table), `research/references.md` (sources).
Purpose: implementation-ready specs for modules/checks. Every check below is **non-destructive** and was designed so the server rejects the probe before any state change.

## 0. Global rules, variables, verdicts

### 0.1 Hard safety envelope (apply to every check)
1. **No state-changing request may ever complete.** Never submit valid registrations, valid dynamic-client-registration bodies, password-reset submissions, password changes, user/client/role creation, deletions, realm imports, or logins. All POSTs below are *invalid* by construction.
2. **No e-mail may be triggered.** Never POST a username/email into `login-actions/reset-credentials` or `login-actions/registration`. The only reset-flow call allowed is the CVE-2026-18963 `tryAnotherWay` chain in KC-016, which uses a non-resolving identifier and is documented not to send mail.
3. **No brute force.** At most **one** failed login/direct-grant attempt per check/run, with a canary username; never use real usernames, never repeat, never parallelize. Brute-force testing is a separate module/engagement decision (KC-029, KC-032).
4. **No external egress.** SSRF/callback-style parameters default to `127.0.0.1:1` or RFC-2606 `.invalid` hostnames. Real OOB canarying only when the operator supplies a canary domain (flag `--oob-host`).
5. **No DoS**: no large bodies, no unbounded loops, no parallel flood, no TLS renegotiation, no metric-cardinality stuffing, no account lockout.
6. **No victim interaction**: never attempt to log in as/impersonate a victim; never attempt session-ID hijack.
7. Honour `Retry-After` and stop early on 429/503/WAF challenge; report `inconclusive`.
8. Read-only HTTP verbs only (GET/HEAD/OPTIONS) except the explicitly listed invalid POST probes.

### 0.2 Common context and placeholders
- `{base}` = origin from `--url` (https://host[:port], no trailing slash).
- `{prefix}` = `""` or `"/auth"`; detect once via KC-002 and reuse everywhere.
- `{realm}` = target realm (default `master`; also enumerate in KC-007).
- `{issuer}`, `{discovery}` = values from `{base}{prefix}/realms/{realm}/.well-known/openid-configuration`.
- `{client}` = public client candidates: `account` (default), `account-console`, `security-admin-console`, `admin-cli`, then enumerated clients.
- `{canary}` = `keyclohack-` + 8 hex chars (fresh per run); `{canary_host}` = `keyclohack-<rand>.invalid`; `{canary_url}` = `https://{canary_host}/`.
- `{state}`, `{nonce}`, `{verifier}`/`{challenge}` = random values generated per request (S256 for PKCE).
- Default headers: `User-Agent: keyclohack/<version>`, `Accept: text/html,application/json`; always send `Origin: https://keyclohack.invalid` only in KC-019.
- Redirect policy: do **not** auto-follow cross-origin redirects; follow same-origin up to 3 times only when the check needs the final HTML form.

### 0.3 Verdict taxonomy (consistent module output)
- `vulnerable` — reproduced the vulnerable signal with a control comparison; include request/response evidence.
- `misconfigured` — hardening/config issue (open registration, ROPC, DCR anonymous, wildcard redirect, missing headers, exposed console); no CVE needed.
- `informational` — fingerprint/disclosure facts useful for the report.
- `not_applicable` — feature disabled (e.g. forgot-password off, no reset link).
- `inconclusive` — throttled/blocked/session expired/response ambiguous; never downgrade to `not_vulnerable` without a clean control.
- `not_vulnerable` — negative, only when: control probe behaved as expected, no WAF/429, and the target's behaviour matches the secure signal.

### 0.4 Evidence to capture per check
Request method/URL (redact query secrets), status, selected response headers (`Location`, `Content-Type`, `Set-Cookie` names only, security headers), body length, and **stable body markers** (form ids, `kcContext` keys, Keycloak error strings). Never store cookies/tokens; never store PII. Truncate stored bodies; use hashes/length for differential checks.

### 0.5 Version inference feeds the CVE correlation
KC-001..KC-003 produce a `version_range` estimate; KC-034 maps it to `research/findings.md` Section 5 ranges. Never upgrade a version guess to `vulnerable` for CVEs without a direct probe.

## 1. Fingerprinting and version

### KC-001 — Keycloak fingerprint
- **Category:** fingerprint / informational. **Confidence:** high.
- **Requests:**
~~~http
GET {base}{prefix}/realms/master/.well-known/openid-configuration HTTP/1.1
Host: {host}
Accept: application/json

GET {base}{prefix}/realms/master/protocol/openid-connect/auth?client_id=account&response_type=code&scope=openid&redirect_uri={canary_url}&state={state} HTTP/1.1
Host: {host}
Accept: text/html
~~~
- **Keycloak signal:** discovery returns JSON with `issuer`, `authorization_endpoint` containing `/realms/` and `/protocol/openid-connect/`; login page contains `kc-form-login`, `kcContext`, `AUTH_SESSION_ID` cookie, "Sign in to your account"/"Keycloak" strings. Optional: `GET {base}{prefix}/` renders the Keycloak welcome page.
- **Not Keycloak:** no discovery JSON and no Keycloak form markers; generic 403/401/HTML.
- **Caveats:** custom themes remove `kc-form-login` but `kcContext`/action URLs usually remain; a reverse proxy may expose only the app path. Realm `master` can be deleted/renamed in hardened setups - fall back to KC-007 candidates.
- **Safety:** read-only.

### KC-002 — Deployment flavor and `/auth` prefix
- **Category:** fingerprint. **Confidence:** high.
- **Requests:** run KC-001 twice, once with `{prefix}=""` and once `{prefix}="/auth"`.
- **Signals:** only `/realms/...` responds -> Quarkus distribution, Keycloak 17+ (or `--http-relative-path` custom). Only `/auth/realms/...` responds -> WildFly distribution, Keycloak <=16, or modern Keycloak behind legacy rewrite. Both -> legacy compatibility rewrite; keep the working one.
- **Caveats:** modern Keycloak can still use `/auth` via `--http-relative-path=/auth` or proxy rewriting; absent `/auth` is not proof of version. Never conclude version from prefix alone.
- **Safety:** read-only.

### KC-003 — Version-range fingerprint (multiple indicators)
- **Category:** fingerprint / informational. **Confidence:** medium (combine indicators, never one alone).
- **Method and expected markers:**
  1. `GET {base}{prefix}/admin/serverinfo` unauthenticated: expect `401`; if `200` JSON contains `systemInfo.version` -> exact version leaked (report KC-004 finding). With an optional admin token (greybox) this is the authoritative version - do not attempt admin login.
  2. Console asset paths: fetch `{base}{prefix}/admin/master/console/` (follow same-origin) and look for `/resources/<hash>/admin/keycloak.v2/` (React console, default 19+, only built-in from 21) vs `/admin/keycloak/` (old console, typically <19; may exist 19-20 if enabled).
  3. Account console assets: `/resources/<hash>/account/keycloak.v2/` (default from 12, removed in 25) vs `.../account/keycloak.v3/` (experimental 21.1, default 24, only built-in from 25) vs `/account/keycloak/` (old, removed 22).
  4. Logout behavior: see KC-010 - single `redirect_uri` accepted -> <18; `post_logout_redirect_uri`+`id_token_hint` only -> 18.x; `post_logout_redirect_uri`+`client_id` accepted (confirmation page) -> 19+.
  5. Cookie names: `AUTH_SESSION_ID`, `KEYCLOAK_IDENTITY`, `KEYCLOAK_SESSION`, `KC_RESTART` (presence/format only).
  6. Frontend welcome page: `GET {base}{prefix}/` -> default Keycloak welcome page; absent/redirect -> custom/hardened.
- **Secure (uninformative):** none of the above distinguish - report `unknown` rather than a guess.
- **Caveats:** theme names can be custom; `--http-relative-path`, proxies and WAFs distort paths; resource hashes are **not** versions (cheat sheet explicitly warns). Never treat a failed CVE check as version evidence.
- **Safety:** read-only.

### KC-004 — Admin endpoint exposure and path-normalization bypass
- **Category:** misconfiguration / access control. **Severity:** high if console reachable without auth. **Applies:** all; CVE-2025-10939 affects `keycloak-quarkus-server <26.4.4` behind HAProxy.
- **Requests:**
~~~http
GET {base}{prefix}/admin/serverinfo HTTP/1.1
GET {base}{prefix}/admin/realms HTTP/1.1
GET {base}{prefix}/admin/master/console/ HTTP/1.1
GET {base}{prefix}/admin/ HTTP/1.1

# bypass variants (compare each with the plain /admin/ response)
GET {base}//admin;/master/console/ HTTP/1.1
GET {base}{prefix}/admin;/master/console/ HTTP/1.1
GET {base}{prefix}/realms/master/..;/admin/master/console/ HTTP/1.1
GET {base}{prefix}/realms/master/%2e%2e/admin/master/console/ HTTP/1.1
GET {base}{prefix}/%2e/admin/master/console/ HTTP/1.1
~~~
- **Secure/exposed signals:** `/admin/serverinfo` and `/admin/realms` -> `401`/`403` (good); `200` with JSON/HTML -> admin surface reachable unauthenticated (severe; also check whether it leaks data vs just console HTML). `/admin/master/console/` -> `302` to the auth endpoint (console enabled but login required = normal) vs `404`/`403` (console disabled/unreachable = better). For CVE-2025-10939: plain `/admin/...` blocked (403/404) but a `;`/`..;`/`%2e%2e` variant returns the console redirect/HTML -> proxy-restriction bypass.
- **False positives:** proxied deployments may legitimately redirect admin paths; a `200` SPA fallback page must not be counted as console exposure - require Keycloak console markers (`keycloak.v2`, `kc-form-login`, admin console HTML title) or `401 WWW-Authenticate`. Security-by-path-only blocking is not a control; report exposure as informational if login still required.
- **Safety:** GET only.

### KC-005 — Welcome/landing page
- **Category:** informational.
- **Request:** `GET {base}{prefix}/`.
- **Signals:** Keycloak welcome page with "Administration Console" link -> default deployment, console path disclosed. Redirect to an application or 404 -> custom.
- **Caveats:** can be disabled/overridden; not a vulnerability by itself.

## 2. Realm, discovery, OIDC parameter surface

### KC-006 — OIDC discovery information disclosure
- **Category:** informational / configuration. **Confidence:** high.
- **Request:** `GET {base}{prefix}/realms/{realm}/.well-known/openid-configuration` (also `/.well-known/uma2-configuration`).
- **Collect:** `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `end_session_endpoint`, `registration_endpoint` (DCR exposed), `grant_types_supported` (contains `password` -> direct grant globally supported; `implicit`/`urn:ietf:params:oauth:grant-type:device_code` etc.), `response_types_supported`, `scopes_supported`, `token_endpoint_auth_methods_supported`, `pushed_authorization_request_endpoint`, `device_authorization_endpoint`, `backchannel_logout_supported`, `request_parameter_supported`/`request_uri_parameter_supported`.
- **Vulnerable signal:** none by itself; `registration_endpoint` or `grant_types_supported: password` feed KC-018/KC-020 risk findings. Missing discovery doc -> realm wrong or endpoint hidden.
- **Caveats:** discovery is public by design; do not report as a finding beyond an informational inventory (scanners often over-report it). `request_uri_parameter_supported` does not imply CVE-2020-10770 (that needs <13.0.0).
- **Safety:** read-only.

### KC-007 — Realm enumeration
- **Category:** recon / informational.
- **Request (per candidate realm R):**
~~~http
GET {base}{prefix}/realms/{R}/.well-known/openid-configuration HTTP/1.1
Accept: application/json
~~~
- **Vulnerable/disclosed signal:** `200` + JSON with matching `"issuer"` -> realm exists. `404` (or non-JSON error) -> absent.
- **Candidate list:** `master`, application names from the target hostname/title, `keycloak`, `admin`, `internal`, `sso`, `dev`, `test`, `staging`, `prod`, `customers`, `employees`, plus a bundled realm wordlist (`wordlists/` if present). Keep to a bounded list (e.g. 200) and sequential pacing.
- **Secure signal:** all 404.
- **False positives:** proxies returning 200 SPA fallbacks; WAF rate-limits; `master` disabled by policy (hardened deployments may remove it). Verify JSON issuer, not status only.
- **Safety:** read-only; rate-limit (>=250 ms between requests); stop at first 429.

### KC-008 — Client ID enumeration
- **Category:** recon / informational.
- **Baseline control:** `GET .../auth?client_id={known_public_client}&response_type=code&scope=openid&redirect_uri={issuer}/account/&state={state}` -> login form (client exists and allows standard flow).
- **Probe (per candidate C):** same request with `client_id=C` and a **known-invalid** redirect URI isn't needed - use no `redirect_uri` to avoid redirect validation noise; compare response **body length** and stable markers (cheat sheet/CSA: no status-code difference, length differs).
- **Candidates:** `account`, `account-console`, `security-admin-console`, `admin-cli`, `realm-management`, `broker`, app names from page title/hostname, `scopes_supported` entries from KC-006 (heuristic per cheat sheet), plus a bounded wordlist.
- **Vulnerable signal:** valid public client -> login form (`kc-form-login`) / "Sign in to your account"; unknown client -> error page ("Client not found.", "Invalid parameter: client_id"). Confidential/bearer-only clients may still reveal existence via a different error (`unauthorized_client`/`Client not allowed`) - record as `exists` with confidence.
- **False positives:** custom error themes can make lengths equal; disabled/standard-flow-disabled clients render errors despite existing; caching/CDN variance. Use multiple repeats and compare medians; never report a client_id without a stable differential.
- **Safety:** read-only; can be many requests -> bound + pace.

### KC-009 — redirect_uri validation (wildcards, unspecific URIs, bypasses)
- **Category:** misconfiguration / open redirect. **CVE mapping:** CVE-2023-6291 (<23.0.3), CVE-2024-2419 & CVE-2024-1132 (<22.0.10/<24.0.3), CVE-2024-8883 (localhost), CVE-2022-3782 (double encoding), plus generic wildcard misconfig.
- **Procedure:**
  1. For each client C from KC-008, get a **control** request using a deliberately invalid URI `redirect_uri={canary_url}` -> record `rejected` (error page/400) or `accepted` (login form). If even the control is accepted, C accepts arbitrary redirect URIs -> high-confidence misconfiguration; stop mutations for C.
  2. If a client has a login page (from KC-001/KC-008), also test mutations of the **legitimate** URI for that client (take it from the login page redirect_uri when available):
     - host suffix/subdomain: `{valid_uri}` with host replaced by `{canary_host}`;
     - userinfo/authority desync: `https://{canary_host}@{allowed_host}/`, `https://{allowed_host}:y@{canary_host}/`, `https://www%2e{canary_host}%2fapp%2f:y@{canary_host}/` (CVE-2023-6291 shape);
     - path traversal: `{valid_uri}/../keyclohack`, `/..%2fkeyclohack`, `/%2e%2e/keyclohack`, `/%252e%252e/keyclohack` (CVE-2024-1132/2419/2022-3782 shape);
     - localhost: `http://localhost/`, `http://127.0.0.1/` (CVE-2024-8883).
  3. A mutation is `accepted` if the response is the login form and **not** the error page; compare with the known-invalid control (if both "accepted", the signal is invalid).
- **Vulnerable signal:** mutated/attacker-controlled redirect accepted -> auth code can be delivered to an attacker-controlled URL (open redirect / code interception; browser still needs a logged-in victim - state that in the report).
- **Secure signal:** every mutation rejected; only exact registered URIs accepted.
- **False positives:** wildcard entries legitimately allow subdomains (e.g. `https://*.example.com/*`) - report as "unspecific redirect URI" rather than a CVE; path-only wildcards (`/callback/*`) are lower risk. Keycloak sometimes renders 200 error page instead of 400 - rely on markers.
- **Safety:** GET only; never follow the final redirect; never complete login.

### KC-010 — Logout redirect behavior and open redirect
- **Category:** misconfiguration / open redirect. **CVE mapping:** pre-18 `redirect_uri` open redirect (cheat sheet), CVE-2020-10734 logout CSRF (<18.0.0), CVE-2024-8883.
- **Requests (unauthenticated, no session):**
~~~http
GET {base}{prefix}/realms/{realm}/protocol/openid-connect/logout?redirect_uri={canary_url} HTTP/1.1
GET {base}{prefix}/realms/{realm}/protocol/openid-connect/logout?post_logout_redirect_uri={canary_url} HTTP/1.1
GET {base}{prefix}/realms/{realm}/protocol/openid-connect/logout?client_id=account&post_logout_redirect_uri={canary_url} HTTP/1.1
~~~
- **Vulnerable signal:** `302 Location: {canary_url}` (or `http://keyclohack.invalid`) **without** a prior authenticated session and without `id_token_hint`. On <18 this is the `redirect_uri` behavior; on 18.x `post_logout_redirect_uri` without `id_token_hint` should fail (`Missing parameter: id_token_hint`); on 19+ `client_id` may show a logout confirmation page (OK) but must not auto-redirect to the canary.
- **Secure signal:** error page/missing parameter/confirmation page; no Location to the canary.
- **False positives:** the logout confirmation page (200 HTML) is **not** an open redirect; CDN/proxy redirects; clients intentionally configured with wildcard post-logout URIs (still a finding, severity low).
- **Safety:** GET only; never carry a real session cookie.

### KC-011 — response_mode form_post / form_post.jwt reflection (CVE-2023-6134, CVE-2023-6927)
- **Category:** XSS indicator. **Severity:** medium if confirmed; report as info/low otherwise. **Applies:** `org.keycloak.protocol.oidc <23.0.3` (6134), `<23.0.4` (6927).
- **Requests:**
~~~http
GET {base}{prefix}/realms/{realm}/protocol/openid-connect/auth?client_id=account&redirect_uri=javascript:keyclohack()&state={state}&response_mode=form_post&response_type=code&scope=openid&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256 HTTP/1.1

GET ...&response_mode=form_post.jwt... HTTP/1.1

# duplicated redirect_uri variant (cheat sheet)
GET ...?client_id=account&redirect_uri=https://{canary_host}/&redirect_uri=K&state={state}&response_mode=fragment&response_type=code&scope=openid&nonce={nonce}... HTTP/1.1
~~~
- **Vulnerable signal:** auto-submit form whose `action` begins `javascript:` (`<form ... action="javascript:...">`) for form_post variants; for the duplicated-URI variant: error page/redirect containing the canary host (open redirect) or reflected `javascript:`.
- **Secure signal:** error page "Invalid parameter: redirect_uri" with encoded/absent payload; no `javascript:` action.
- **False positives/caveats:** the `javascript:` probe itself is inert (no browser executes it); some WAFs block it; a benign false positive is possible if the page merely contains the string in an error message - require it inside the form `action` attribute. Auth-Session requirement means unauthenticated XSS may not trigger without the duplicated-URI trick - keep confidence low and cite the CVE only when version range matches.
- **Safety:** GET only; no victim login.

### KC-012 — `oauth/oob` error reflection (CVE-2022-4137)
- **Category:** XSS indicator. **Applies:** `org.keycloak.protocol.oidc <20.0.5`.
- **Request:** `GET {base}{prefix}/realms/{realm}/protocol/openid-connect/oauth/oob?error=%3Cspan%20id%3D%22keyclohack%22%3Ecanary%3C%2Fspan%3E`
- **Vulnerable signal:** response `Content-Type: text/html` and the raw `<span id="keyclohack">` appears unencoded inside the "Return to application" link/href path of the error page.
- **Secure signal:** payload HTML-encoded or not reflected; JSON error.
- **Caveats:** reflection alone is not XSS; the CVE abuses a null byte in `javascript&%00colon;` URIs. Use the benign span marker; cite CVE only if version range matches and reflection is unencoded. Info-only output.
- **Safety:** GET only; no `javascript:` payload.

### KC-013 — `request_uri` SSRF (CVE-2020-10770)
- **Category:** SSRF indicator. **Applies:** `keycloak-core <13.0.0` (also legacy WildFly `/auth` deployments).
- **Control:** KC-001 auth request without `request_uri` (expect login form/error).
- **Probe:** same request + `&request_uri=http://127.0.0.1:1/keyclohack-{rand}` (URL-encoded).
- **Signals:** server-side fetch evidence (delayed response, LDAP/connection error page, `500`, or behavior difference vs control) -> `possible`; definitive verdict requires an OOB canary domain (`--oob-host`) that logs a request from the Keycloak server.
- **Secure signal:** `Invalid parameter: request_uri` / parameter ignored, identical to control.
- **False positives:** proxies/WAFs; `request_uri` support may be enabled only for registered clients; unreachable local port can hang - use a short timeout (3-5 s) and low concurrency.
- **Safety:** no external egress by default; one request.

## 3. Authentication flows and misconfigurations

### KC-014 — Self-registration enabled
- **Category:** misconfiguration. **Severity:** medium. **Applies:** all versions.
- **Request:** the KC-001 auth request (valid public client + valid redirect URI) to get the login page, then search body for registration markers: `login-actions/registration`, `kc-register`, `id="kc-register-form"`, visible "Register" link text.
- **Vulnerable signal:** registration link/form present -> self-registration enabled for this realm/client.
- **Secure signal:** no registration markers. Optional confirmation without state change: `GET {base}{prefix}/realms/{realm}/login-actions/registration` (no `session_code`/`execution`) should return 400/redirect, **never** a filled registration form; do not POST it.
- **False positives:** custom themes hide the link (then registration may still be enabled - report "not detected" not "disabled"); a `registrations` OIDC endpoint may still error for other reasons. Also check discovery/login page per realm.
- **Related:** CVE-2025-1391 (org mapper claims when self-registration is open) - mention as risk note if enabled; never register.
- **Safety:** GET only; no registration submission.

### KC-015 — Forgot-password / reset-credentials exposure
- **Category:** misconfiguration / attack surface. **Severity:** medium (prerequisite for reset-flow abuse; CVE-2026-18963 mitigation is disabling it).
- **Request:** login page from KC-001; search for `login-actions/reset-credentials` link or `loginResetCredentialsUrl` in `kcContext`.
- **Vulnerable signal:** link present -> password reset enabled for this realm/client (expected feature; report as "forgot password enabled" with CVE-2026-18963 risk note). Absent -> feature disabled or theme hides it.
- **Secure signal:** absent, or `/login-actions/reset-credentials` returns an error when hit directly without `session_code`.
- **Caveats:** a hidden link does not prove disabled; custom themes may omit it. Do **not** POST a username/e-mail to test - that triggers mail. Use KC-016 with a non-resolving canary for actual behaviour.
- **Safety:** GET only.

### KC-016 — CVE-2026-18963 reset-credentials flow bypass (SAFE mode)
- **Category:** CVE probe. **Severity:** critical (CVSS 9.1). **Applies:** `>=26.0.0 <26.4.15`, `>=26.5.0 <26.6.6`, `>=26.7.0 <26.7.2`; fixed 26.4.15/26.6.6/26.7.2, 26.8.0+.
- **Preconditions:** realm has password reset enabled (KC-015 link found); discovery doc reachable; client `account` or `account-console` allows standard flow.
- **Sequence (single-threaded, 5-10 requests, canary identifier only):**
~~~http
# 1) discovery
GET {base}{prefix}/realms/{realm}/.well-known/openid-configuration

# 2) authorization request -> login page (follow same-origin redirects, max 3)
GET {authorization_endpoint}?client_id=account&response_type=code&scope=openid&redirect_uri={issuer}/account&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256
# extract reset link: href="([^"]*login-actions/reset-credentials[^"]*)"  (also kcContext.loginResetCredentialsUrl)

# 3) reset page
GET {reset_url}

# 4) open selector without sending mail
POST {reset_form_action}
Content-Type: application/x-www-form-urlencoded

tryAnotherWay=on

# 5) submit canary identifier (NEVER a real username)
POST {selector_form_action}
Content-Type: application/x-www-form-urlencoded

username={canary}

# 6) re-entry
GET {reset_url}
~~~
- **Verdicts:**
  - Step 6 body still contains `kc-select-credential-form` -> **vulnerable indicator** (stale selector note honored).
  - Optional decisive step: re-`GET` the reset URL and `POST` the re-rendered selector form action with **an empty body** (no fields): a `400` response (handler ran with no action token and no resolving user) or a `302` redirect toward a required action -> **affected**; anything that does not advance -> not affected. NEVER follow a redirect to `kc-passwd-update-form`, never parse/submit password fields.
  - No reset link -> `not_applicable`. Step 3/4/5 error or non-form page -> `inconclusive` (custom theme); allow `--reset-url` override.
- **Mandatory stop conditions:** never POST `password-new`/`password-confirm`; never use a real/usernames; never re-run more than once per target; do not offer "resolve which users exist" (on affected builds a resolving identifier gets `emailVerified=true` as a side effect).
- **False negatives:** WAF blocking `tryAnotherWay`; custom theme/SPA (`kcContext` only) - parse `loginAction`/`kcContext` URLs; 429 mid-chain -> `inconclusive` (auth session may expire, PoC warns a throttled negative is unsound); realm/forgot-password disabled.
- **False positives:** patched versions render the normal reset form at step 6; some proxies cache pages - disable caching for this check (unique `state`/`nonce`/`canary`).
- **Evidence:** record which step produced the marker and the version/patch level if known; cite GHSA-4gv3-mc9p-5wqc / GHSA-6qm4-x97f-55fh.
- **Safety:** as specified; no mail, no account change, no password set.

### KC-017 — Account console exposure, error_description and referrer redirect
- **Category:** informational / misconfiguration / phishing. **Applies:** account console all versions; CVE-2024-7260 `keycloak-core <24.0.7`; CVE-2025-10044 `account-ui/admin-ui <26.2.9, <26.3.4`.
- **Requests:**
~~~http
GET {base}{prefix}/realms/{realm}/account/ HTTP/1.1
GET {base}{prefix}/realms/{realm}/account/?error_description=keyclohack-phishing-canary HTTP/1.1
GET {base}{prefix}/realms/{realm}/account/?referrer=https%3A%2F%2F{canary_host}&referrer_uri=https%3A%2F%2F{canary_host} HTTP/1.1
~~~
- **Signals:** account console reachable -> 302 to login with `redirect_uri=.../account/` or account UI HTML (informational; exposure normal for many deployments). `error_description` canary rendered as text in the error page -> CVE-2025-10044 phishing vector (report as medium misconfig; must be **HTML-encoded** to be non-XSS). `referrer`/`referrer_uri` producing a `Location`/link to the canary -> CVE-2024-7260 open redirect indicator.
- **Secure signals:** 404 (console disabled) / error_description encoded or ignored / no canary link.
- **Caveats:** account console is enabled by default in most realms; only report it as exposure when policy says it should be private. Do not follow the canary URL.
- **Safety:** GET only.

### KC-018 — Direct grant / ROPC enabled
- **Category:** misconfiguration. **Severity:** medium (enables password spray; defeats MFA/SSO policy). **Applies:** all.
- **Request:**
~~~http
POST {base}{prefix}/realms/{realm}/protocol/openid-connect/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=password&client_id=admin-cli&username={canary}&password=keyclohack-{rand}&scope=openid
~~~
- **Vulnerable signal:** `401` body `{"error":"invalid_grant","error_description":"Invalid user credentials"}` = direct grants enabled and user auth was attempted (client is allowed). Also `200` would be catastrophic (never use real creds -> will not happen).
- **Secure signal:** `400 {"error":"unauthorized_client"}` ("Client not allowed for direct access grants") or `invalid_client` -> disabled/client unavailable. Also discovery `grant_types_supported` without `password` supports this.
- **Coverage:** `admin-cli` is the built-in public client; to cover other clients, repeat **once** per enumerated client from KC-008 (bounded; only clients likely to allow direct grants; one attempt each, canary username). Some realms disable direct grants per client.
- **False positives:** `invalid_grant` can also mean user-lookup failure; that still means the grant is permitted, which is the finding. Brute-force lockout counters: use canary user only; one attempt per client; stop if `429`/lockout messages appear. Check realm `bruteForceProtected` only via admin (greybox).
- **Caveats:** CVE-2023-0264-era session handling not tested; CVE-2024-4629 brute-force bypass not tested.
- **Safety:** exactly one failed login attempt per client; canary username; no real accounts.

### KC-019 — Token endpoint CORS configuration
- **Category:** misconfiguration. **Severity:** low/medium (depends on client types). **Applies:** all.
- **Request:**
~~~http
POST {base}{prefix}/realms/{realm}/protocol/openid-connect/token HTTP/1.1
Origin: https://{canary_host}
Content-Type: application/x-www-form-urlencoded

grant_type=password&client_id=admin-cli&username={canary}&password=keyclohack-{rand}
~~~
- **Signals:** `Access-Control-Allow-Origin: *` -> wildcard (fine for pure public SPA clients but risky if confidential clients share the realm; report as informational/config review). Reflected `{canary_host}` with `Access-Control-Allow-Credentials: true` -> dangerous CORS (browser can read token responses cross-site) -> high-confidence misconfiguration. `Access-Control-Allow-Origin: null` - suspicious.
- **Secure signal:** no `Access-Control-Allow-Origin` for unknown origins, or only the legitimate web origin returned (control run with a known-good origin if provided).
- **Caveats:** Keycloak computes CORS from each client's Web Origins; wildcard may be intentional for public clients; OPTIONS preflight also needs checking (send `OPTIONS` with `Access-Control-Request-Method: POST` and same Origin). Report per-client context if known; never include credentials in requests.
- **Safety:** same single canary failed login as KC-018 (share the attempt budget).

### KC-020 — Dynamic client registration (DCR) exposure
- **Category:** misconfiguration / high-risk if anonymous. **Severity:** high (combined with CVE-2026-16102/15572, CVE-2023-6544, CVE-2023-0091). **Applies:** all; specific CVEs by version.
- **Requests:**
~~~http
GET {base}{prefix}/realms/{realm}/.well-known/openid-configuration   # check registration_endpoint (KC-006)
POST {base}{prefix}/realms/{realm}/clients-registrations/openid-connect HTTP/1.1
Content-Type: application/json

{"keyclohack_canary": "{canary}"}

POST {base}{prefix}/realms/{realm}/clients-registrations/default HTTP/1.1
Content-Type: application/json

{"keyclohack_canary": "{canary}"}
~~~
- **Vulnerable signal:** `400` with client-metadata validation error (e.g. `invalid_client_metadata`, `Unrecognized field`) -> the endpoint parsed the body **without authentication**, i.e. anonymous DCR is permitted (registration could create clients). `401` (`invalid_token` / missing initial access token) -> auth required (good). `403`/`404` -> disabled/forbidden.
- **Secure signal:** `401`/`403`; or no `registration_endpoint` in discovery.
- **False positives:** a `400` may come from a gate that rejects before auth for other reasons - confirm with a second malformed body (`{}` vs JSON array) and check error semantics; Keycloak returns `401 Unauthorized` for missing auth on protected DCR. Empty/unknown-field bodies are rejected before any client is created - safe.
- **Also record:** `Set-Cookie: KC_RESTART` on auth responses containing plaintext request params (CVE-2024-4540, `<24.0.5`) as informational; check cookie value is not plaintext client data (do not store it).
- **Never** submit a valid client registration body (would create a client). **Never** attempt client re-enable (CVE-2026-9705) or mapper bypass (CVE-2026-15572/16102).
- **Safety:** malformed rejected POSTs only.

### KC-021 — DCR reflected XSS (CVE-2021-20323)
- **Category:** XSS indicator. **Applies:** `<18.0.0` (WildFly-era `/auth/realms/...`).
- **Request:** `POST {base}{prefix}/realms/{realm}/clients-registrations/openid-connect` with `Content-Type: application/json` and body `{"<img src=x onerror=keyclohack>":1}` (also `/clients-registrations/default`).
- **Vulnerable signal:** `400` with `Content-Type: text/html` and the field name reflected unencoded (`Unrecognized field "<img ...>"`).
- **Secure signal:** JSON error body, or HTML-encoded reflection, or 401/404.
- **Caveats:** needs DCR endpoint reachable; modern versions return JSON; reflection without `text/html` is not XSS. Cure53 KC-01-007 is the pre-CVE version.
- **Safety:** malformed rejected POST only; no client created.

### KC-022 — Response types, implicit grant and offline_access scope acceptance
- **Category:** misconfiguration / informational. **Applies:** all (implicit discouraged since OAuth 2.1).
- **Requests:** auth request with `response_type=token` / `response_type=id_token token` (control: `response_type=code`) and with `scope=openid offline_access` / other `scopes_supported` values.
- **Signals:** login form rendered -> response type/scope accepted for that client (implicit enabled -> medium; offline_access accepted -> informational/risk, depends on roles). Error page -> rejected.
- **Caveats:** acceptance at the auth page does not prove tokens are issued to every user; client-specific setting. Do not log in/completion. No SSRF/DoS.
- **Safety:** GET only.

### KC-023 — Identity provider enumeration
- **Category:** recon / informational. **Applies:** all.
- **Method:** parse the login page from KC-001 for IdP links (`/broker/<alias>/login`, social buttons). Optionally probe bounded candidate aliases with `GET {base}{prefix}/realms/{realm}/broker/{alias}/login` and compare status/`Location` vs an invalid alias control (`/broker/keyclohack-invalid/login` -> 404/error).
- **Vulnerable signal:** aliases disclosed (login page shows all enabled IdPs by design - informational). A valid alias returning a redirect to an external IdP confirms broker config; do not follow external redirects.
- **Caveats:** CVE-2025-7365 (account merge phishing via IdP first login) - mention as risk note when brokers exist; never trigger a broker flow. CVE-2020-10770 unrelated.
- **Safety:** GET only, no external follow.

### KC-024 — User/e-mail enumeration signals (restricted, informational)
- **Category:** informational. **Applies:** all.
- **What is safe:** compare login-failure messages for canary vs (never) real users - Keycloak deliberately returns the same "Invalid username or password" (server guide), so black-box enumeration is normally **not** available; do not attempt to enumerate real users (PII/lockout risk). Note the self-registration path: email-in-use errors during registration would require submitting the registration form -> **not allowed** in this scanner.
- **Greybox only:** with an authenticated account, the account console update-email API returns `409 Conflict` for an existing email vs `204` for free (CSA article) - but it sends verification mail and touches account state; restrict to explicit manual testing and never include in automated runs.
- **Output:** if login failure messages differ for unknown vs known users, report low-confidence user-enumeration; otherwise none.
- **Related:** CVE-2022-2232 (LDAP injection username enumeration, `ldap <23.0.1`) - version note only.

### KC-025 — SAML descriptor and metadata exposure
- **Category:** informational. **Applies:** all with SAML clients.
- **Request:** `GET {base}{prefix}/realms/{realm}/protocol/saml/descriptor` (and `.../protocol/saml/descriptor?client_id=...` if a client is known).
- **Signals:** `200 XML` entity descriptor with entityID, signing certificate, endpoints -> metadata disclosure (normal but useful recon). Not a vulnerability by itself.
- **CVE notes:** CVE-2024-8698, CVE-2026-2092, CVE-2026-16442/16443 are SAML signature/broker logic bugs - not testable by a non-destructive black-box probe (would require forged SAML assertions); emit version-correlated notes when SAML is in use.
- **Safety:** GET only.

### KC-026 — JWKS / JWT signing algorithm sanity
- **Category:** informational. **Applies:** all.
- **Request:** `GET {base}{prefix}/realms/{realm}/protocol/openid-connect/certs`.
- **Signals:** key `alg` (`RS256` typical; `HS256` with a public JWKS is suspicious), key size >=2048 RSA, curves P-256+. Report weak/legacy algorithm choices as informational.
- **Caveats:** `HS256` could be realm-configured with a secret (not exposed); do not attempt token forgery (CVE-2026-11800 JWT alg-confusion is a server-side grant bug - out of scope). No exploitation.
- **Safety:** GET only.

## 4. Hardening and deployment

### KC-027 — Security headers and cookie flags
- **Category:** misconfiguration. **Severity:** low/info. **Applies:** all (Keycloak sets X-Frame-Options + CSP by default per server guide; missing = override/old/proxy-stripped).
- **Method:** evaluate response headers for: login page (`{authorization_endpoint}`), account console, admin console (KC-004), and an error page.
- **Expected/secure:** `X-Frame-Options: SAMEORIGIN` (or CSP `frame-ancestors 'self'`), `Content-Security-Policy` present, `X-Content-Type-Options: nosniff`, HSTS (`Strict-Transport-Security: max-age>=31536000`) on HTTPS, `Referrer-Policy` present, cache-control `no-store` on tokens/console pages.
- **Vulnerable signal:** missing XFO **and** CSP frame-ancestors -> clickjacking; missing XCTO; missing HSTS on HTTPS; `Set-Cookie` for `AUTH_SESSION_ID`/`KEYCLOAK_IDENTITY` without `HttpOnly`/`Secure`/`SameSite`.
- **Caveats:** headers may be injected by the CDN/reverse proxy; report the observed surface. Realm settings can override XFO/CSP values; do not attempt clickjacking (needs victim/browser).
- **Refs:** cure53 KC-01-003.
- **Safety:** GET/HEAD only.

### KC-028 — X-Forwarded-Host / X-Forwarded-For trust
- **Category:** misconfiguration / phishing. **Severity:** low/info. **Applies:** deployments with proxy header forwarding enabled (`PROXY_ADDRESS_FORWARDING`/Quarkus `proxy-headers`).
- **Request:** login/authenticate page request with `X-Forwarded-Host: keyclohack.invalid` (control: same request without the header).
- **Signals:** form `action` / redirect `Location` containing the canary host -> host-header injection (open redirect/phishing). `X-Forwarded-For` spoofing requires authenticated session/account page to observe - greybox only.
- **Caveats:** many valid proxy setups intentionally forward host headers; the signal matters only when the value is attacker-controlled and reflected. Keycloak team noted the cure53 test system did not validate hostname (KC-01-006); default deployments validate configured hostname/`hostname-strict`.
- **Safety:** GET only.

### KC-029 — Brute-force protection posture (notes only; do not test lockout)
- **Category:** config review / informational. **Applies:** all; CVE-2024-4629 (`<22.0.12, 24.x, 25.0.x`) known bypass; CVE-2024-1722 lockout DoS.
- **What to report:** Keycloak brute-force detection is **disabled by default** (CSA article; server guide). If the deployment exposes password login/direct grant, recommend enabling per-realm brute-force protection and password policies. The scanner must **not** attempt repeated logins to test lockout - that can lock real accounts (availability impact) and is a DoS. Only a greybox admin check of realm settings is acceptable (never in automated black-box runs).
- **Caveats:** login failure messages stay uniform even when locked (server guide) - black-box detection of lockout state is unreliable.
- **Safety:** no repeated authentication attempts.

### KC-030 — Greybox: session lifecycle / impersonation issues (manual only)
- **Category:** informational. **CVEs:** CVE-2020-1724 (<9.0.2), CVE-2023-0264 (<21.0.1), CVE-2025-12390 (<26.0.0).
- **What is safe:** observe session cookies and `/realms/{realm}/account/` behaviour with a **test account provided by the operator** only; do not attempt reuse across accounts or impersonation. Report version applicability and upgrade advice.
- **Never automate:** taking over another user's UUID/client session ID, shared-browser repro, offline-token replay.
- **Safety:** manual/greybox only.

### KC-031 — Greybox: low-privilege admin REST authorization (CVE-2024-3656, CVE-2021-4133, CVE-2022-1245)
- **Category:** access control. **Severity:** high if confirmed. **Applies:** `keycloak-services <24.0.5` (2024-3656), <16.0.0 (2021-4133), <18.0.0 token exchange (2022-1245).
- **Requires:** one low-priv user token supplied by operator (scanner auth option `--token` / `--auth-user`).
- **Safe probes (read-only or guaranteed-failing):**
  1. `GET {base}{prefix}/admin/serverinfo` with the low-priv token -> `200` = authorization gap (CVE-2024-3656-era); `403` = fixed.
  2. `POST {base}{prefix}/admin/realms/{realm}/testLDAPConnection` with body `{"action":"testConnection","connectionUrl":"ldap://127.0.0.1:1","bindDn":"cn=keyclohack","bindCredential":"keyclohack","useTruststoreSpi":"ldapsOnly","connectionTimeout":"1000"}` -> `403` = authorization enforced (good); any response proving the handler ran (400/500/204 with connection error) = vulnerable endpoint authorization. Never use an external `connectionUrl`.
  3. `GET {base}{prefix}/admin/realms` with the low-priv token -> `200` = realm list exposed; expect `403`.
- **Do not test:** user creation (CVE-2021-4133), token exchange to other clients (CVE-2022-1245 - mints a token; only with explicit operator approval), FGAPv2 escalation (CVE-2025-7784/2026-9795), group reparenting (CVE-2026-9099).
- **Caveats:** a `401` means the token is invalid/expired, not "fixed"; `403` must be compared with an admin-token control when available.
- **Safety:** no mutations; LDAP URL is localhost-refused.

### KC-032 — Default credentials (delegated, do not duplicate)
- **Category:** credential check. **Applies:** all.
- **Rule:** the scanner's brute-force module owns credential testing. If a lightweight default-credential check is desired (e.g. `admin`/`admin` on `master`), it is a **login attempt** and must be: single attempt, no retries, no real usernames, reported as `credential test` not CVE, and only when the operator opted in. Coordinate with the brute-force owner to avoid double attempts and lockout risk.
- **Never:** credential stuffing, password spraying, lockout testing.

### KC-033 — Deployment leftovers: debug port, TLS, version disclosure headers
- **Category:** informational. **Applies:** `keycloak-quarkus-dist <26.4.4` (CVE-2025-11538 debug binds 0.0.0.0), all.
- **Checks (optional, only if scanner has a TCP probe):** TCP connect to common JDWP/management ports on the target host (`8787` for Keycloak `--debug`) - open port -> high-risk informational (debug exposed; never attach). TLS: certificate validity/SAN, HSTS (KC-027). HTTP `Server`/`X-Powered-By` headers rarely present; do not over-report.
- **Caveats:** empty responses/timeouts are not findings; do not scan port ranges beyond the small documented list; this must remain opt-in.
- **Safety:** TCP connect only; no protocol interaction with debug ports.

### KC-034 — Version -> CVE correlation output
- **Category:** reporting. **Applies:** all.
- **Method:** combine KC-001..KC-003 into a `version_range` and map against `research/findings.md` Section 5 (84 advisory ranges) + Section 6 extras. Emit one `informational` finding per applicable CVE group with: CVE/GHSA, severity/CVSS, affected/fixed versions, why (fingerprint evidence), and upgrade guidance.
- **Rules:** never emit `vulnerable` from correlation alone; mark `confidence: low/medium` and `verification: fingerprint-only`. Skip CVEs requiring features that are demonstrably absent (e.g. no SAML clients -> deprioritize SAML CVEs; no DCR endpoint -> skip DCR CVEs).
- **Suggested range parser:** split advisory range strings on `;`, normalize `org.keycloak:keycloak-…` prefixes, evaluate each `(line, lower, upper)`; treat component version == server version (Section 1 of findings.md).
- **Safety:** offline computation only.

## 5. Checks that must NOT be implemented (destructive / DoS / requires victim)

| CVE | Reason |
|---|---|
| CVE-2026-18963 `step-8` (nuclei) | Completes account takeover; locks out the victim. Only steps 1-7 / safe check allowed. |
| CVE-2024-1722 | Account lockout DoS. |
| CVE-2024-4629 | Requires parallel login flooding (brute force) to demonstrate. |
| CVE-2025-8419, CVE-2025-7365 | Would send e-mail / phishing chain requiring victim interaction. |
| CVE-2023-6841, CVE-2025-2559, CVE-2026-16100, CVE-2025-11419 | DoS / resource exhaustion. |
| CVE-2024-8698, CVE-2026-2092, CVE-2026-16442, CVE-2026-16443 | Requires forged SAML assertions / broker trust material. |
| CVE-2026-16102, CVE-2026-15572, CVE-2026-9086, CVE-2026-9705 | Requires creating or modifying DCR clients / Registration Access Token. |
| CVE-2025-13467, CVE-2026-9083, CVE-2025-9162 | Admin-level destructive/deserialization/file-probing actions. |
| CVE-2023-0264, CVE-2020-1724, CVE-2025-12390 | Victim session/personal data involvement; shared-browser scenario only. |
| CVE-2026-11800, CVE-2026-90997 | Requires forged tokens/replay infrastructure; cannot be probed safely. |
| KC-032 default creds / brute force | Coordination with brute-force module only; lockout risk. |

## 6. Check -> CVE / source map

| Check | Related CVEs / source findings |
|---|---|
| KC-001 | fingerprint; nuclei shodan/fofa queries ("Sign in to Keycloak") |
| KC-002 | cheat sheet `/auth` prefix semantics (Keycloak 17 cut-over) |
| KC-003 | cheat sheet version-fingerprinting section; serverinfo; theme assets |
| KC-004 | CVE-2025-10939; cheat sheet admin-console path bypass (`//admin;/`); server guide admin-endpoint guidance |
| KC-005 | Keycloak default welcome page |
| KC-006 | discovery doc fields; cheat sheet client_id enumeration via scopes_supported; CSA scopes enumeration |
| KC-007 | CSA realm enumeration |
| KC-008 | CSA client-id enumeration; cheat sheet client_id enumeration |
| KC-009 | CVE-2023-6291, CVE-2024-2419, CVE-2024-1132, CVE-2024-8883, CVE-2022-3782, cheat sheet redirect_uri wildcard/duplication |
| KC-010 | cheat sheet logout open redirects (<18, 18.x, 19+), CVE-2020-10734, CVE-2024-8883 |
| KC-011 | CVE-2023-6134, CVE-2023-6927, cheat sheet duplicated redirect_uri |
| KC-012 | CVE-2022-4137, cheat sheet oob PoC |
| KC-013 | CVE-2020-10770, cheat sheet SSRF PoC |
| KC-014 | CSA/cheat sheet registration; server guide "Allowing users to self-register"; CVE-2025-1391 note |
| KC-015 | server guide "Enabling forgot password"; CVE-2026-18963 mitigation |
| KC-016 | CVE-2026-18963, GHSA-4gv3-mc9p-5wqc, GHSA-6qm4-x97f-55fh, nuclei PR #16995, Oreveim PoC |
| KC-017 | CVE-2024-7260, CVE-2025-10044, CSA account console; cheat sheet profile data via account console |
| KC-018 | server guide Direct Access Grants; CSA brute force/direct grants |
| KC-019 | Keycloak CORS support; CSA "CORS support - client adapters" |
| KC-020 | CVE-2023-6544, CVE-2023-0091, CVE-2024-4540, CVE-2026-16102, CVE-2026-15572; server guide DCR policies |
| KC-021 | CVE-2021-20323; cure53 KC-01-007 |
| KC-022 | server guide flows/scopes; CSA scopes/offline_access |
| KC-023 | CSA identity provider enumeration; CVE-2025-7365 note |
| KC-024 | CSA e-mail enumeration (greybox only); CVE-2022-2232 note |
| KC-025 | SAML descriptor; SAML CVEs version notes |
| KC-026 | JWKS/certs endpoint; CSA JWT signing algorithms |
| KC-027 | cure53 KC-01-003; server guide security defenses/XFO/CSP defaults |
| KC-028 | cure53 KC-01-006/KC-01-002; server guide proxy/hostname settings |
| KC-029 | CSA brute force; server guide brute force chapter; CVE-2024-4629/CVE-2024-1722 |
| KC-030 | CVE-2023-0264, CVE-2020-1724, CVE-2025-12390 (manual only) |
| KC-031 | CVE-2024-3656, CVE-2021-4133, CVE-2022-1245 (greybox) |
| KC-032 | medium/0xBen default admin creds; handoff to brute-force module |
| KC-033 | CVE-2025-11538; TLS/deployment hardening |
| KC-034 | `research/findings.md` Sections 5/6 |

## 7. Front matter for module authors

- **Rate/pacing:** 1 request per 250-500 ms, single connection, jitter ±20%, stop on 429 with `Retry-After`; total per-host budget bounded (e.g. <=300 requests), and make checks individually skippable.
- **Caching:** add a per-request cache-buster where a check depends on fresh state (KC-016 `state`/`nonce`); never mutate URLs for pure fingerprint checks in ways that break caching semantics.
- **Cookies:** use an isolated cookie jar per check; never persist/reuse session cookies across checks or targets.
- **Auth:** greybox checks (KC-030, KC-031) require explicit `--token`/`--auth` config; explicit `n/a` result otherwise.
- **Config flags to expose:** `--oob-host`, `--realm`, `--client`, `--reset-url` (CVE-2026-18963 custom theme), `--skip-checks`, `--rate`, `--timeout`, `--insecure`, `--proxy`.
- **Result schema suggestion:** `{check_id, title, verdict, severity, confidence, evidence{request, status, markers, headers}, cve[], refs[]}`.

## 8. Recommended implementation order (top 10 checks)

Prerequisites first: KC-001 + KC-002 (identify Keycloak and the working `/auth`-less prefix) and KC-003 (version-range fingerprint) - every other check and the CVE correlation depend on these.

1. **KC-016 - CVE-2026-18963 safe check** (critical; the only directly provable CVE; port only steps 1-7, canary identifier, never password form).
2. **KC-004 - admin endpoint exposure + path-normalization bypass** (high; 401 expected, console/login-required vs exposed; CVE-2025-10939 variants).
3. **KC-014 - self-registration enabled** (medium; login-page register link, never submit).
4. **KC-015 - forgot-password / reset-credentials exposure** (medium; link/`kcContext` detection, never POST an identifier).
5. **KC-018 - direct grant / ROPC enabled** (medium; one canary failed login against `admin-cli` + bounded per-client attempts).
6. **KC-009 - redirect_uri validation / wildcard bypasses** (open redirect/code interception; CVE-2023-6291, 2024-2419/1132, 2024-8883, 2022-3782).
7. **KC-020 - dynamic client registration exposure** (high; malformed unauth POST -> 400 vs 401; CVE-2026-16102/15572 context; no valid registration).
8. **KC-010 - logout redirect / open redirect** (cheat-sheet logout matrix; CVE-2020-10734, pre-18 `redirect_uri`, 19+ `client_id` confirmation page).
9. **KC-006 + KC-007 - OIDC discovery inventory + realm enumeration** (recon foundation; discovery flags for ROPC/DCR; bounded realm list).
10. **KC-027 - security headers + cookie flags** (low/info, cheap, good report value; plus KC-019 CORS on token endpoint and KC-003 fingerprint correlation reporting via KC-034).

Deferred/optional: KC-011/KC-012 (XSS indicators, info-only), KC-013 (needs OOB), KC-017 (phishing/open redirect), KC-021, KC-022, KC-023, KC-025, KC-026, KC-028; greybox KC-030/KC-031 only when auth is configured; KC-029/KC-032 stay notes/handoffs; KC-033 opt-in.
