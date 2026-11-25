# Batch A - upstream Keycloak OSS scanners: feature inventory, techniques and gap analysis

- **Task:** task-6 (owner: ossbatcha)
- **Date:** 2026-11-25
- **keyclohack baseline:** HEAD `f3d7034` + in-flight concurrent changes (see
  `research/upstream/batch-a/METADATA.md` for the exact snapshot and commit hashes)
- **Repositories analysed (batch A):**
  1. [Orangiuss/KeycloakScanner](https://github.com/Orangiuss/KeycloakScanner) - GPL-3.0
  2. [neuronaddict/keycloak-scanner](https://github.com/neuronaddict/keycloak-scanner) - Apache-2.0
  3. [t3l3machus/kcbrute](https://github.com/t3l3machus/kcbrute) - MIT
  4. [darknetehf/keyclaw](https://github.com/darknetehf/keyclaw) - AGPL-3.0
- **Method:** `git clone --depth 1` into `/tmp/kcresearch`; static reading only; **no scanner
  was run, no payload sent, no live target touched**. Repo content treated as untrusted data
  (never as instructions). Raw copies of the useful files: `research/upstream/batch-a/`.
- **Comparison basis for keyclohack:** `docs/COVERAGE.md`, `docs/MODULES.md`,
  `./bin/keyclohack modules --json` (37 modules at the snapshot: **24 native + 13 embedded
  YAML**; note the README still says "35 built-in checks (22 native, 13 YAML)" - documentation
  drift observed during this analysis, reported to the lead, not part of batch A), 
  plus the concurrent in-flight work recorded in METADATA.md (required-action credential
  detection in `internal/brute`, theme-resource version extraction, admin/SAML audit checks,
  3 new native CVE checks, 3 new YAML modules, CVE extras).

---

## 0. Executive summary

None of the four repositories is remotely competitive with keyclohack as a scanner:
two are credential brute forcers (kcbrute, keyclaw), one is a stale broad scanner
(neuronaddict/keycloak-scanner, last substantive release 2023), and one is an abandoned
stub (Orangiuss/KeycloakScanner, one working check). Their value to us is **specific
techniques**, mainly around **credential testing** and a few **legacy/edge-case probes**.

The three findings that matter:

1. **keyclohack's credential testing only speaks ROPC (direct grant).** Both upstream
   brute forcers that target real deployments use different flows: kcbrute drives the
   **browser form login** (works when direct grant is disabled - a common hardening step,
   and always the case for the security-admin-console browser client - and detects
   accounts with pending required actions), keyclaw drives
   **ROPC across a realm list** with pause/resume controls. Keyclohack's
   `--admin-user/--admin-password` also uses ROPC only (`internal/target/discover.go:390`),
   so on a realm without direct grant the exact-version authenticated scan silently
   degrades. This is the highest-value gap.
2. **A correctness bug in the ROPC brute forcer:** a valid credential for an account with
   pending required actions comes back as HTTP 400 `invalid_grant` /
   `"Account is not fully set up"`. At the snapshot keyclohack classified that as a normal
   failed attempt, so it **missed real valid credentials**. kcbrute handles the browser-flow
   equivalent, and keyclaw's README even documents the exact error string - but keyclaw
   only prints it as "Unexpected response". Cheap fix, high value. **In flight:** while this
   report was being finalised, a concurrent workstream added exactly this detection to the
   working tree (`Result.PendingAction`, `isPendingRequiredAction`, `newPendingActionFinding`
   in `internal/brute/{brute,token,finding}.go`); the remaining work is verification
   (redaction, false-positive controls, tests), not implementation.
3. **Two upstream active probes we deliberately do not ship:** anonymous **dynamic client
   registration** (create + delete, neuronaddict) and **JWT alg:none acceptance**
   (neuronaddict none-sign scan). Both are realistically portable as opt-in
   (`--unsafe` / token-gated) native modules. Everything else upstream does is either
   covered, weaker than what we have, or not worth copying.

### Top 10 gaps (prioritised)

| # | Gap | Upstream evidence | Recommendation | Priority |
|---|-----|-------------------|----------------|----------|
| 1 | No browser/form-login credential testing (only ROPC); fails on realms with direct grant disabled, which is exactly where brute force matters | kcbrute `kc-form-login` flow; neuronaddict `LoginScanner`/`KeyCloakApi.auth` | Native: shared browser-login helper + `--brute-flow browser` | **P0** |
| 2 | ROPC brute misses valid credentials with pending required actions (`invalid_grant` + "Account is not fully set up") | kcbrute required-action `Location` regex; keyclaw source comment lines 325-327 | Native, tiny fix in `internal/brute/token.go` - **in flight** (concurrent work added `PendingAction` detection while this report was finalised); verify acceptance criteria | **P0** |
| 3 | `--admin-user/--admin-password` cannot authenticate when direct grant is disabled (no form-login fallback) -> no exact version, no authenticated checks | kcbrute/neuronaddict browser login | Native: fall back to browser login + authorization-code exchange | **P1** |
| 4 | No active proof of anonymous dynamic client registration (only the parse-error exposure note) | neuronaddict `ClientRegistrationScanner` (create, verify 201, delete) | Native `unsafe` module, opt-in, guaranteed cleanup | **P1** |
| 5 | No active JWT `alg:none` forgery acceptance test (metadata-only YAML exists) | neuronaddict `none_sign_scanner` + `jwt_attack.py` | Native, token-gated, read-only replay of scanner's own token | **P2** |
| 6 | No active check for CVE-2018-14655 (legacy `response_mode=form_post` state XSS, affected 3.4.3/4.0.0.Beta2/4.3.0, fixed 4.6.0) | neuronaddict `form_post_xss_scanner` (naive substring check) | YAML, strict version gate + executable-context matcher | **P2** |
| 7 | Realm metadata recon incomplete: no `GET /realms/{realm}` (public_key, token-service, account-service) and no JWKS key inventory | neuronaddict `RealmScanner`/`WellKnownScanner` | YAML exposure note + native discovery enrichment | **P3** |
| 8 | Brute ergonomics: single realm only per run, no combo file, no resume | keyclaw `--realms`, `--user-password-file`, `--start-from` | Native config/CLI parity | **P2** |
| 9 | Legacy `/realms` realm-list probe is not attempted (speculative endpoint) | Orangiuss `get_realms` | Do **not** adopt as evidence; optional debug-only probe | **P3** |
| 10 | (No action) Threaded brute force, mediator scan graph, exit-code semantics, per-target report folders | kcbrute/keyclaw threads; neuronaddict mediator; Orangiuss scans/{url} | Deliberately not adopted (safety / already better) | - |

### What not to adopt (anti-patterns observed upstream)

- TLS verification disabled by default in a brute forcer (`verify=False`, kcbrute:146,179) - MITM exposure on the exact traffic containing credentials.
- Plaintext passwords in debug logs and tokens/secrets printed in findings (keyclaw.py:59 `logger.debug(... password: {password})`, keyclaw.py:311 logs password + response body; neuronaddict prints `access_token`/`refresh_token` at `login_scanner.py:65-68` and the client `secret` at `security_console_scanner.py:36-39`).
- Unthrottled threads on login attempts (kcbrute default 10 threads, no delay; keyclaw up to 32) - account lockout / DoS / alerting risk. keyclohack's sequential rate-limited design is correct; keep it.
- Naive positive heuristics: "HTTP 200 on the authorization endpoint = open redirect" (neuronaddict `open_redirect_scanner.py:35`) and "state payload substring in body = XSS" (neuronaddict `form_post_xss_scanner.py:40`) both produce false positives. keyclohack's off-site-302 requirement and executable-context requirement are the standard to keep.
- Hard-coded `/auth` context path (neuronaddict) breaks modern deployments; keyclohack's auto-detection is better.
- Copying GPL-3.0 / AGPL-3.0 code into an MIT project (Orangiuss, keyclaw). Reimplement independently.

---

## 1. Repository-by-repository inventory

### 1.1 Orangiuss/KeycloakScanner (Python, GPL-3.0, abandoned stub)

**Purpose / claim:** "Keycloak security scanner" that finds the Keycloak version and
scans for CVEs; takes one URL or a URL list.

**Reality:** 176-line script written in one day (commit message "V0.0", 2024-06-10,
1 star). Most advertised functionality is a stub:

| Function | State |
|----------|-------|
| `get_keycloak_version()` (`keycloakscanner.py:22-24`) | `pass` - never implemented. Every downstream version comparison therefore sees `None`. |
| `get_realms()` (:9-19) | `GET {url}/realms` and `r.json()` - a speculative unauth realm-list probe; not a documented Keycloak endpoint on modern releases (returns 404/error). |
| `get_openid_configuration()` (:27-38) | `GET {url}/realms/{realm}/.well-known/openid-configuration` - redundant with our discovery. |
| `get_login_page()` (:41-58) | Bug: `if r.status_code != 200 or r.status_code != 400: return None` is always true, so it always returns `None`. |
| `parse_login_page()` (:61-79) | Regex `<head>(.*?)</head>` then all `<link href>` - the intent is theme/resource fingerprinting (we already have stronger theme checks). Crashes on pages without `<head>`. |
| `prepare_scan()` (:82-90) | Creates `scans/{url}` by raw string interpolation (URL with `/` or `..` controls the path). |
| `cve_2022_4137_check()` (`cves_check.py:22-55`) | **The only implemented check.** Sends one GET to `/realms/{realm}/protocol/openid-connect/oauth/oob?error=<url-encoded anchor with %00 JavaScript>` and looks for two exact reflected strings. Never sends credentials, never changes state - but the implementation is a fixed-string reflection test with no executable-context validation, and the "version < 20.0.5" branch is dead code (version is always `None`) plus a lexical string compare (`"26.3.1" < "20.0.5"` is true!). |
| `cve_2024_1132_check`, `cve_2022_4361_check`, `cve_2022_3782_check`, `cve_2020_27838_check` | `pass` stubs. |
| Bottom of `keycloakscanner.py` (:176) | Unconditional debug GET to `http://localhost:8080/auth/realms/master/...` on every run. |

**CLI:** `python3 keycloakscanner.py -u URL | -l urls.txt [-c] [-v]`
(`-c/--cves-check`, `-v` repeatable). Writes nothing except the broken `scans/{url}`
directory helper and the (empty) `scans/exemple_scan.json`.

**Payload worth keeping:** the CVE-2022-4137 `oauth/oob` error payload
`%3Ca%20href=%22javascript%26%00colon;alert(document.domain)%22%3EReturn%20to%20application%3C/a%3E`
and matcher strings - useful as a cross-check corpus for our native CVE-2022-4137 module,
which already validates the anchor resolves to `javascript:` after NUL-stripping/entity
decoding (strictly better than the upstream substring test).

**Safety:** read-only GETs only; no credential submission, no state change.

**Licence:** GPL-3.0 (copyleft, cannot copy into MIT keyclohack).

**Value to us:** low. One payload sample; a warning about unfinished scanners and
dead version comparisons.

### 1.2 neuronaddict/keycloak-scanner (Python, Apache-2.0, v1.1.0, 69 stars)

**Purpose:** "scan keycloak for known vulnerabilities" - a broad, modular scanner with a
mediator/dependency-graph architecture. Last release 1.1.0; CHANGELOG: client registration
scanner, fail-fast, proxy, login scanner, JWT none-sign scanner.

**How it works:** `MasterScanner` -> `Mediator` -> each `Scanner` declares the typed
results it *needs* (Realm, WellKnown, Client, Credential, SecurityConsole, ...) and the
result type it *produces*; the mediator fans out values to dependent scanners. Sessions
are provided per scanner (`SessionProvider`) so proxy and `--ssl-noverify` apply.
Exit codes: 4 if any vulnerability was found, 8 if errors only, 0 clean (`--no-fail`
forces 0). Most request builders hard-code the legacy `/auth` prefix (`RealmScanner`,
`WellKnownScanner`, the `ClientScanner` auth-endpoint probe, `SecurityConsoleScanner`),
while some mix in root-path URLs (`{base}/realms/{realm}/clients-registrations/default/...`),
so a scan only works when the deployment matches whichever layout each builder chose.

**Scans / endpoints / payloads:**

| Scanner | Requests | Result |
|---------|----------|--------|
| `RealmScanner` | `GET {base}/auth/realms/{realm}` for each `--realms` entry | 200 -> realm JSON; logs `public_key` (`realm_scanner.py:25-36`). |
| `WellKnownScanner` | `GET {base}/auth/realms/{realm}/.well-known/openid-configuration` | Discovery JSON. |
| `ClientScanner` | `GET {base}/auth/realms/{realm}/{client}`; `GET {base}/realms/{realm}/clients-registrations/default/{client}`; auth endpoint with `client_id`, treats 302/400 as existing | Client existence heuristics; fetches client registration **config** (can contain `secret`). Default clients: `account, admin-cli, broker, realm-management, security-admin-console`. |
| `LoginScanner` | For each `grant_types_supported`: ROPC POST to token endpoint (`client_id`, empty secret). Plus form login: GET authorization endpoint with `response_type=code`, `code_challenge_method=S256`, static challenge; BeautifulSoup parses form `action`; POSTs `username/password` with `session_code`, `execution`, `tab_id` taken from the action query | Any HTTP 302 on the form POST = valid credentials (also logs URL). |
| `ClientRegistrationScanner` | `POST {registration_endpoint}` JSON (or guessed `/auth/realms/{realm}/clients-registrations/openid-connect`): `{"application_type":"web","redirect_uris":["<callback>/callback"],"client_name":"keycloak-client-<uuid>","logo_uri":"<callback>/logo.png","jwks_uri":"<callback>/public_keys.jwks"}`; optional Bearer credential; on 201 stores `registration_client_uri`/`registration_access_token`, then **DELETEs** the client | Vulnerability if a client was created; supports `--registration-callback-list`. |
| `SecurityConsoleScanner` | `GET {base}/auth/realms/{realm}/clients-registrations/default/security-admin-console` | 200 -> vulnerability flag; prints `secret` when present (`security_console_scanner.py:28-39`). |
| `OpenRedirectScanner` | GET authorization endpoint with `redirect_uri=https://devops-devsecops.org/auth/{realm}/{client}/` | Flags on HTTP 200 only (`open_redirect_scanner.py:29-38`) - no Location check, false-positive prone. |
| `FormPostXssScanner` | GET authorization endpoint with `response_type=token`, `response_mode=form_post`, `state=<raw breakout payload>`; tests whether `state` is reflected verbatim (CVE-2018-14655) | Flags if the raw payload substring appears in the body (`form_post_xss_scanner.py:29-45`) - naive, no executable-context validation. |
| `NoneSignScanner` | Needs username/password + the leaked security-admin-console secret; ROPC token, decode refresh JWT, re-encode with `alg=none` (`jwt_attack.py`), replay as `grant_type=refresh_token` | Vulnerability if the server accepts the unsigned refresh token. |

**CLI:** `keycloak-scanner BASE_URL --realms master --clients account,... [--proxy URL]
[--username U --password P] [--ssl-noverify] [--verbose] [--no-fail] [--fail-fast]
[--version] [--registration-callback URL | --registration-callback-list FILE]`.
Exit codes 4 (vuln) / 8 (error).

**Safety:** mixed and mostly dangerous:
- credential submission in two flows (lockout risk);
- **creates a real client** in `ClientRegistrationScanner` and deletes it best-effort
  (deletion failure leaves state behind; registration_access_token is required);
- downloads and prints client secrets/tokens (`access_token`, `refresh_token` in
  `find`/verbose output);
- forges a JWT with `alg=none` from its own token (no victim data involved).

**Licence:** Apache-2.0 (MIT-compatible reuse with attribution).

**Value to us:** the best single source of ideas in batch A: login-flow credential test,
client registration config/secret exposure (now covered read-only by our in-flight
CVE-2020-27838 check), anonymous DCR creation proof, alg:none acceptance test, realm
metadata/public_key recon. Also valuable as an example of what *not* to do: hard-coded
`/auth`, naive 200-based open-redirect, naive reflection-based XSS, secrets/tokens in
output.

### 1.3 t3l3machus/kcbrute (Python, MIT)

**Purpose:** a focused brute forcer that attacks the **standard Keycloak browser login
flow** (admin console or any login page URL). Created 2025-03, MIT, clearly scoped.

**How it works (single attempt, `kcbrute.py:113-170`):**
1. `GET <login_url>` with `allow_redirects=False` (fresh each attempt) -> HTML login page.
2. Parse the `action` attribute of `<form id="kc-form-login">`
   (`extract_login_action`, :113-117); collect Set-Cookie name/value pairs from the
   response headers (:186-193).
3. `POST <action_url>` form body `username=<u>&password=<p>&credentialId=` with
   `allow_redirects=False` (:138-146).
4. **Success detection:**
   - HTTP 302 **and** a `KEYCLOAK_IDENTITY` cookie in the response `Set-Cookie`
     -> valid credentials (:147-152); or
   - HTTP 302 whose `Location` matches
     `login-actions/required-action?execution=(CONFIGURE_TOTP|UPDATE_PASSWORD|UPDATE_PROFILE|VERIFY_EMAIL|webauthn-register|webauthn-register-passwordless|update_user_locale|delete_credential)`
     -> valid credentials **with pending required actions**, printed with the action name
     (:154-160). This is the key behaviour we lack.
   - Anything else = failure (printed only with `-v`).
5. Threads: `ThreadPoolExecutor` + `BoundedSemaphore`; default **10**, configurable
   `-t`; a daemon thread prints progress every 5 s; `-s` stops after first success
   (global `stop_event`).

**CLI:**
```
python3 kcbrute.py -l <full OIDC authorization URL incl. client_id/redirect_uri/state/
nonce/code_challenge> -u usernames.txt -p passwords.txt [-t THREADS] [-r] [-s] [-q] [-v]
```
`-r/--accept-risk` is a legal/consent gate; `-q` hides the banner; `-v` shows failed attempts.

**Safety:** explicitly warns it can lock accounts when brute-force detection is enabled.
Worse: TLS verification is hard-disabled (`verify=False`, :146/:179), no rate limit/pause,
no 429 or lockout handling, and it prints the winning password (deliverable). User-Agent is
spoofed to Firefox.

**Licence:** MIT (code reusable with notice).

**Value to us:** the **browser-login brute recipe** (form action parse, POST, 302 +
`KEYCLOAK_IDENTITY`, required-action Location list), plus the consent-gate UX idea.
Its client URL format (full authorization URL) is also a useful manual escape hatch.

### 1.4 darknetehf/keyclaw (Python, AGPL-3.0, modern)

**Purpose:** small modern ROPC brute forcer against the Keycloak token endpoint; created
2025-12, actively maintained to 2026-07.

**How it works:** `POST {url}/realms/{realm}/protocol/openid-connect/token` form
`client_id=admin-cli&grant_type=password&username=...&password=...` per attempt
(`keyclaw.py:77-87`). One `requests.Session` per worker thread; custom headers merged;
`--pause` sleeps per request; `ThreadPoolExecutor` with a 20-permit semaphore; tqdm
progress bar; iterates realms list, then users x passwords (or a `user:password` combo
file); `--start-from` skips the first N password/combination lines before submitting the
rest (line-based resume, not attempt-based); `--stop-on-success` cancels pending futures.

**Status handling (`keyclaw.py:314-338`):** 200 -> "Valid credentials possibly found";
401 -> failure (silent); 400 -> **printed as "Unexpected response"** with the JSON body -
this is exactly where Keycloak reports `{"error":"invalid_grant","error_description":
"Account is not fully set up"}` for **correct** credentials with pending required actions
(the repo's own comment at :325-327 documents this string); any other status
(429/5xx/proxy) -> aborts the whole run.

**CLI:** `--url` (required, base URL), `--realms` comma list (default master),
`--threads` 1-32 (default 1), `--pause` ms per thread, `--header "K: V"` repeatable,
`--user U` XOR `--user-password-file F` (combo, delimiter `:/--delimiter`),
`--password-file F` (with `--user`), `--start-from N`, `--stop-on-success`.

**Safety:** credential submission with threading (lockout risk), but it throttles with
`--pause` and stops on unexpected status. **Anti-pattern:** debug logging includes the
plaintext password (keyclaw.py:78) and full response bodies. AGPL-3.0.

**Value to us:** ROPC brute ergonomics (pause, resume, realm list, combo file), the
required-action error string confirmation, and the "stop on unexpected status" safety
default.

---

## 2. Feature matrix (four upstream repos vs keyclohack)

Legend: **Y** = implemented, **P** = partial/heuristic, **-** = absent,
**+** = keyclohack stronger than all upstream.

| Capability | Orangiuss | neuronaddict | kcbrute | keyclaw | keyclohack |
|---|---|---|---|---|---|
| Keycloak / discovery detection | P | Y | - | - | **Y+** |
| Legacy `/auth` vs root context path | - (hard-coded confusion) | - (hard-coded `/auth`) | n/a | n/a | **Y+** (auto-detect) |
| Reverse-proxy prefix discovery | - | - | n/a | n/a | **Y+** |
| Realm enumeration / wordlist | P (speculative `/realms`) | - (caller list) | - | - | **Y+** |
| Realm JSON (`public_key`) recon | - | **Y** | - | - | - (P3 gap) |
| OIDC client enumeration | - | P (registration/auth heuristics) | - | - | **Y+** (token-endpoint oracle) |
| Client registration config/secret exposure (CVE-2020-27838) | stub | **Y** | - | - | in-flight native check |
| Version fingerprinting | stub | - | - | - | **Y+** (serverinfo/themes/logout) |
| Embedded CVE audit (version correlation) | - | - | - | - | **Y+** (188 advisories) |
| Open registration / forgot-password / account console / direct grant / headers / WAF checks | - | - | - | - | **Y+** |
| CVE-2022-4137 XSS check | **Y** (only working check) | - | - | - | **Y+** (executable context) |
| CVE-2023-6134 / 6927 form_post XSS | - | - | - | - | **Y+** |
| CVE-2021-20323 DCR reflected XSS | - | - | - | - | **Y+** |
| CVE-2020-10770 request_uri SSRF | - | - | - | - | **Y+** |
| CVE-2024-3656 / 2023-0264 / 2025-10939 / 2026-18963 chains | - | - | - | - | **Y+** |
| Legacy CVE-2018-14655 form_post state XSS | - | P (naive reflection) | - | - | - (P2 gap) |
| Open redirect via authorization `redirect_uri` | - | P (HTTP 200 heuristic) | - | - | **Y+** (off-site 302, version-gated) |
| Anonymous DCR creation proof (create + cleanup) | - | **Y** | - | - | - (P1 gap) |
| JWT `alg:none` **acceptance** (active forgery) | - | **Y** (with creds+secret) | - | - | - (P2 gap; metadata-only YAML exists) |
| OIDC discovery metadata `alg:none` advertisement | - | - | - | - | **Y** (new in-flight YAML) |
| ROPC / direct-grant credential testing | - | **Y** (single credentials) | - | **Y** (brute) | **Y+** (rate-limited, budgeted, lockout + 429 aware, user-enum mode) |
| **Browser form-login credential testing** | - | **Y** (single credentials) | **Y** (brute) | - | - (**P0 gap**) |
| Required-action credentials detected as valid | - | P (302 only) | **Y** | P (error recognized, not counted) | **in-flight native fix** (`PendingAction`) |
| Admin-auth fallback when direct grant disabled | - | - | n/a | n/a | - (**P1 gap**) |
| Credential pair ordering | - | - | P (user x pass cartesian or form flow) | P (single user x passwords, or exact user:pass pairs) | **Y+** (dedicated combo + spray modes) |
| Username enumeration via error oracle | - | - | - | - | **Y+** |
| Threads / concurrency | - | - | 10 default | 1-32 | **sequential by design (safer)** |
| Rate limiting / pause between attempts | - | - | - | `--pause` ms | **Y+** (rate + delay + Retry-After) |
| Lockout / disabled-account detection & stop | - | - | - | - | **Y+** |
| Resume / start-from | - | - | - | **Y** (line-based skip) | - (P2 gap) |
| Combo user:password file | - | - | - | **Y** | - (P2 gap) |
| Multiple realms per run | - | Y (scan graph) | - | **Y** (comma list) | P (single `--brute-realm`) |
| Proxy support | - | **Y** | - | P (requests env) | **Y+** |
| TLS verification control | - | **Y** (`--ssl-noverify`) | always off (unsafe) | on only | **Y+** (`-k`) |
| Custom headers | - | - | fixed UA | **Y** | **Y+** (`-H`) |
| Machine-readable output | - | P (console/log only) | - | - | **Y+** (JSON/MD/HTML/SARIF) |
| CI exit codes | - | Y (4/8) | - | - | **Y+** (`--fail-on`) |
| Tests | - | Y (unit + docker itests) | - | - | **Y+** (hermetic) |
| Extensibility without rebuild | - | - | - | - | **Y+** (YAML modules, CVE DB) |
| Licence | GPL-3.0 | Apache-2.0 | MIT | AGPL-3.0 | MIT |

---

## 3. Technique deep dives (with code references)

Paths below are relative to the raw copies: `research/upstream/batch-a/...`.

### 3.1 Browser flow credential testing (kcbrute; neuronaddict login scanner)

**Why it matters:** Keycloak's token endpoint ROPC (direct grant) is frequently disabled on
hardened realms and is disabled for the `security-admin-console` client by default. The
normal admin login is a browser authorization-code flow. keyclohack can therefore:
- not test admin-console credentials at all,
- not obtain an admin token with `--admin-user/--admin-password` when direct grant is off,
- and miss all accounts that have pending required actions even when ROPC works.

**Request sequence that worked upstream (and is safe to reimplement):**

1. Build the authorization URL from discovery:
   `<authorization_endpoint>?client_id=security-admin-console&redirect_uri=<base>/admin/master/console/&state=<rand>&nonce=<rand>&response_type=code&scope=openid&code_challenge=<S256>&code_challenge_method=S256`
   (kcbrute asks the operator to paste exactly this URL; we can derive it, keeping
   `--login-url` only as an escape hatch).
2. `GET` it without following redirects. Response is the login HTML page containing
   `<form id="kc-form-login" action=".../login-actions/authenticate?session_code=...&execution=...&tab_id=...">`
   plus hidden fields and the session cookies.
3. `POST` the form `action` URL with `username`, `password`, `credentialId=` (and hidden
   fields if any), same cookie jar, `allow_redirects=false`.
4. Classify:
   - `302` + `Set-Cookie: KEYCLOAK_IDENTITY=...` -> **valid credentials** (kcbrute:147-152).
   - `302` + `Location` containing
     `login-actions/required-action?execution=` with one of
     `CONFIGURE_TOTP|UPDATE_PASSWORD|UPDATE_PROFILE|VERIFY_EMAIL|webauthn-register|webauthn-register-passwordless|update_user_locale|delete_credential`
     -> **valid credentials with pending required actions** (kcbrute:154-160).
   - `200` re-render of the login form (typically with `kc-feedback`/error text) -> invalid.
   - lockout text on the page ("temporarily disabled", "too many") -> stop per configured
     policy (keyclohack already has lockout wording logic in `internal/brute/token.go`).
5. For the authenticated-scan use case, continue the flow: follow the `302` to the
   `redirect_uri`, capture the `code`, and exchange it at the token endpoint with the same
   PKCE verifier and `client_id` to get an access token for `/admin/serverinfo`.
   The cookie-only success signal is enough for brute force, but the code exchange is what
   makes it useful for `--admin-user` fallback (gap G3).

**Implementation notes for keyclohack:**
- Native (multi-step + cookie jar + form parsing + budgets) - YAML cannot express it.
- The repo already has a regex-based form parser (`internal/checks/vuln/helpers.go:146`
  `firstForm`, `:246` `findResetLink`) and a cookie-carrying flow helper (`checkFlow`);
  extract those into a shared internal package (e.g. `internal/htmlform` / `internal/loginflow`)
  rather than adding a dependency - `go.mod` is stdlib + cobra + yaml only, and
  `golang.org/x/net/html` is not present. Keep it that way.
- Reuse `internal/brute/limiter.go`, attempt budget, `context` cancellation, lockout
  detection and redaction; add a fresh session per attempt (kcbrute re-fetches the login URL
  per attempt to get a new `session_code`; kcbrute clears `KEYCLOAK_IDENTITY` between
  attempts).
- Config surface: `--brute-flow ropc|browser` (default `ropc` for compatibility),
  optional `--brute-login-url` (full authorization URL, kcbrute style) and
  `--brute-login-client` (default `security-admin-console`, fallback `account`).
- Never print or store the password in evidence (the brute package already redacts;
  keep the same test coverage).

### 3.2 ROPC brute practices and the required-action signal (keyclaw, kcbrute)

- keyclaw confirms Keycloak's direct-grant response for correct credentials with pending
  required actions: HTTP 400, `{"error":"invalid_grant","error_description":"Account is not
  fully set up"}` (`keyclaw.py:325-327`). This is a **valid-credential signal**, not a
  failure. At snapshot HEAD, keyclohack's `handleOAuthError` (`internal/brute/token.go:239`)
  mapped all `invalid_grant` to "wrong credentials" and incremented `bulkFailures`. While
  this report was being finalised a concurrent workstream added the fix in the working tree
  (`Result.PendingAction`, `isPendingRequiredAction` matching "account is not fully set up",
  `newPendingActionFinding`); treat the recommendation below as the verification checklist.
- Recommended fix: before the generic `invalid_grant` branch, match
  `error_description` case-insensitively against `"account is not fully set up"`
  (and optionally Keycloak's `"Account is disabled"` as a *disabled-account* signal,
  not a credential finding). Report a finding (severity high is defensible for a valid
  admin credential; at minimum medium) with evidence limited to realm/client/username and
  the literal error string, and continue `--brute-continue` semantics.
- Related: kcbrute's required-action `Location` regex is the browser-flow equivalent and
  should be reused verbatim in G1.
- keyclaw ergonomics worth copying (independently):
  - per-thread pause - we already have a global rate limiter, no need for threads;
  - `--start-from` resume - add `brute.start_from` that skips the first N input pairs
    deterministically (index arithmetic over the pair sequence);
  - comma-separated `--realms` - make `--brute-realm` repeatable/comma-aware so one run
    can cover several realms with a shared attempt budget;
  - combo file `user:password` (`--brute-user-password-file`, delimiter configurable) -
    matches how operators keep engagement credential lists.

### 3.3 Anonymous dynamic client registration active test (neuronaddict)

**Evidence:** `scanners/clientregistration_scanner.py` - POSTs a full client representation
to the discovery `registration_endpoint`, treats HTTP 201 as success, stores
`registration_client_uri` and `registration_access_token`, then deletes the client with
`DELETE <registration_client_uri>` + `Authorization: Bearer <registration_access_token>`
(`scan_base/types.py:155-156`). Supports a callback URL list because Keycloak's client
registration policies often restrict redirect hosts.

**Why it is worth adding:** it is the only way to *prove* anonymous dynamic client
registration. keyclohack currently sends a deliberately malformed body and reports an
exposure note (byte-wise correct: parse-before-auth is not proof of creation), and the
in-flight CVE-2020-27838 native check covers the **read-only** client-registration
disclosure endpoint. Creation proof remains uncovered.

**Proposed native module (opt-in, `unsafe: true`):**
- Preconditions: discovery advertises `registration_endpoint`; `--unsafe` given.
- Create exactly one client per realm with a canary representation:
  `{"clientId":"keyclohack-<rand>","name":"keyclohack-<rand>","application_type":"web",
  "redirect_uris":["https://keyclohack.invalid/callback"],"public_client":true,
  "protocol":"openid-connect"}` (avoid `logo_uri`/`jwks_uri` - no external references,
  no `keycloak.invalid`-style DNS egress).
- Always `defer` the DELETE using the returned token; if DELETE fails report a warning in
  evidence ("client <id> may remain - manual cleanup required"). Never store the
  registration_access_token or client secret in evidence (redact).
- Report critical only on 201; on 401/403 record a note ("DCR requires an initial access
  token") and exit cleanly.
- Add a hermetic httptest fixture for created/denied/cleanup-failure cases.
- Honest wording: the finding is "anonymous dynamic client registration is enabled"; note
  that the client was deleted (or may remain) and that the realm policy should require an
  initial access token / trusted-host policy.

### 3.4 JWT `alg:none` acceptance test (neuronaddict)

**Evidence:** `jwt_attack.py` decodes a refresh token without verification, re-encodes it
with `algorithm='none'`, and replays it via `grant_type=refresh_token`; a successful refresh
is reported (`none_sign_scanner.py:48-69`). Requires credentials plus the leaked
security-admin-console client secret upstream; keyclohack already has legitimate ways to
get a token (brute success, `--admin-token`, future browser-flow login).

**Proposed native module (token-gated):**
- Only runs when an access/refresh token is available from the scanner's own scan
  (never a user-supplied victim token; never replayed against a different target).
- Test A: forged **access token** (same payload, header `{"alg":"none"}` or
  `{"alg":"none","typ":"JWT"}`, empty signature) -> `GET userinfo`; success = HTTP 200
  with a `sub` claim.
- Test B: forged **refresh token** -> `POST token endpoint` `grant_type=refresh_token`;
  success = HTTP 200 with a new `access_token`.
- Read-only, no state change, but it is a forgery attempt: gate behind `--unsafe`
  (conservative) and/or a dedicated `--jwt-forgery` flag; keep the token out of logs and
  evidence.
- Complementary, not a duplicate: the in-flight YAML
  `keycloak-oidc-unsigned-alg-none` only inspects discovery metadata
  (`id_token_signing_alg_values_supported` contains `"none"`).
- Severity: high when accepted (token forgery/authentication bypass); otherwise no finding.

### 3.5 Legacy CVE-2018-14655 check (neuronaddict)

- Authenticated/reflected XSS via the `state` parameter when
  `response_mode=form_post` is used; affected Keycloak 3.4.3.Final, 4.0.0.Beta2,
  4.3.0.Final, fixed in 4.6.0.Final (Snyk/RHSA-2018:3592/3593/3595,
  GHSA-458h-wv48-fq75). The embedded CVE database currently has **no** CVE-2018-14655
  entry (grep of `internal/cvedb/cves.json`, 188 entries) - verify whether
  `scripts/update-cve-db.py` missed it because the GHSA record carries no OSV ranges.
- Upstream detection is a naive substring match on the reflected payload
  (`form_post_xss_scanner.py:29-45`) and its itest is skipped unless `ITESTS_XSS=true`
  (unvalidated). Do **not** copy it as-is.
- Recommended YAML check (P2, legacy only):
  - `affected: [">=0.0.0 <4.6.0"]` (only fires when version is known to be in range; if
    no version, run but report tentative);
  - GET authorization endpoint with `response_type=token`, `response_mode=form_post`,
    `client_id={{client_id}}`, `nonce=<rand>`, `state=<canary with quote breakout +
    inert script marker>`;
  - matcher: body contains the raw breakout token (e.g. `kc-canary"><script>...
    </script>`) **and** not the HTML-escaped form; a control request with a benign state
    must not match. Prefer a native check if cookie/session state is needed; a single GET
    suffices for the reflected variant.
- Only relevant for very old WildFly deployments; low frequency but cheap.

### 3.6 Recon endpoints not currently covered

- `GET /realms/{realm}` returns the realm representation, including `public_key`
  (Keycloak's realm-level RSA public key), `token-service`, `account-service`,
  `tokens-not-before` (neuronaddict README output shows all four). keyclohack's discovery
  module parses the full OIDC document but not this realm JSON. Value: recon enrichment and
  a public-key inventory for JWT tests; it is not a vulnerability by itself. A YAML module
  can report it as an informational exposure/recon note (200 + JSON matcher for
  `"realm"` and `"public_key"`), and discovery can record the public key as metadata.
- `GET /realms/{realm}/protocol/openid-connect/certs` (JWKS, referenced by discovery
  `jwks_uri`): parse `kid`/`kty`/`alg`/`use` for a key inventory. Useful context for
  the alg:none/HMAC-confusion discussion (KC-026 is currently manual-only). Low priority.
- CVE-2020-27838 registration endpoints
  (`/realms/{realm}/clients-registrations/default/{client}`) are now covered by the
  in-flight native check for `security-admin-console` and `account`; consider extending
  it to discovered clients (bounded) if it stays read-only and redacts secrets - the
  upstream scanner only checked `security-admin-console`.

### 3.7 Session / proxy / threading / rate-limit comparison

| Concern | Upstream best practice | keyclohack state |
|---------|------------------------|------------------|
| Fresh login session per attempt | kcbrute re-fetches the login URL each attempt and clears `KEYCLOAK_IDENTITY` | N/A yet (ROPC is stateless); required for G1 |
| Cookie handling | kcbrute naive header parsing (can break on `,` in cookie values); neuronaddict requests.Session | keyclohack has a cookie jar in `internal/httpclient` - use it |
| Concurrency | kcbrute 10, keyclaw 1-32 | keyclohack deliberately sequential + rate limited; keep it |
| Throttle control | keyclaw `--pause` ms | keyclohack `--brute-rate`/`--brute-delay` + 429 Retry-After handling (stronger) |
| Stop conditions | kcbrute `-s` first success; keyclaw stops on unexpected status | keyclohack lockout/429/consecutive-failure budgets (stronger) |
| Proxy/TLS | neuronaddict `--proxy`, `--ssl-noverify` | keyclohack `--proxy` (+env), `-k` (equivalent/better) |
| Output safety | none of the four redacts secrets/tokens | keyclohack has redaction tests; keep the requirement for G1/G4/G5 |

### 3.8 Why the architecture/QA of upstream does not transfer

- neuronaddict's mediator graph is elegant for 2020 but pointless for us: our engine already
  runs independent modules concurrently over a pre-built `target.Target` (discovery,
  realms, clients, version, endpoints), with per-module timeouts/panic isolation and a
  report layer. No action.
- Upstream test coverage is thin (neuronaddict has mocks; Orangiuss/kcbrute/keyclaw have
  none). Their itests run against Keycloak 13.0.1 (neuronaddict docker-compose), which is
  why the hard-coded `/auth` prefix still works for them and why their assumptions are
  stale. Our hermetic `httptest` fixtures plus the 26.3.1 calibration instance are the
  correct environment.
- Exit-code semantics (neuronaddict 4/8) are a nice CI affordance but we already have
  `--fail-on` (exit 2) with severity control; no change needed.

---

## 4. Gap analysis vs keyclohack, with concrete recommendations

### 4.0 Baseline: what keyclohack already does better (do not regress)

Non-destructive-by-default module engine with `--unsafe` gating; discovery incl. reverse-proxy
prefixes and SPA bundle adapter config; realm/client enumeration (token-endpoint oracle,
wordlist, SPA ids); version fingerprinting and 188-entry CVE correlation; active checks for
the current CVE set; 13 embedded YAML modules in the built binary plus 3 more in-flight YAML
files on disk; console/JSON/MD/
HTML/SARIF reporting; rate-limited brute force with combo/spray/user-enum modes, lockout and
429 handling, redacted output; hermetic tests. Upstream has **nothing** comparable in
reporting, CVE breadth or safety engineering.

### 4.1 P0 - do next

**G1. Browser form-login credential testing (`--brute-flow browser`).**
- Evidence: kcbrute `kcbrute.py:113-170` (form `kc-form-login`, POST, 302 +
  `KEYCLOAK_IDENTITY`, required-action Location); neuronaddict `LoginScanner` (`login_scanner.py:43-47`, 302 = valid credentials)
  + `KeyCloakApi.auth` (`keycloak_api.py:52-78`, form action + `session_code`/
  `execution`/`tab_id`).
- Current: only ROPC against the token endpoint (`internal/brute/token.go`).
- Recommendation: **native**. New `internal/brute/browser.go` (or `internal/loginflow`
  package shared by brute + admin auth) + config/CLI `--brute-flow`, optional
  `--brute-login-url`/`--brute-login-client`; reuse `internal/httpclient` cookie jar,
  limiter, budget, cancellation, note/finding plumbing.
- Acceptance criteria (hermetic fixture): wrong creds -> no finding, attempt counted;
  right creds -> finding + redacted evidence; required-action 302 -> valid-credential
  finding naming the action; lockout page -> abort with note; 429 -> Retry-After honored;
  no password/token in JSON/Markdown/console evidence.
- Risk: credential submission (same as ROPC brute; opt-in, rate-limited, stop-on-lockout).

**G2. Treat "Account is not fully set up" as a valid credential in ROPC brute (in flight - verify).**
- Evidence: keyclaw source comment `keyclaw.py:325-327`; kcbrute required-action path.
- Current: `invalid_grant` -> `bulkFailures`/`actContinue` (false negative).
- Status: the implementation is in flight in the working tree
  (`internal/brute/token.go`, `brute.go`, `finding.go`; comments cite KeySniper/keyclaw).
  Verify it against the criteria below instead of duplicating it: 400/invalid_grant with
  "account is not fully set up" -> valid-credentials finding (severity high; include the
  "pending required actions" caveat); keep "Account disabled" as a lockout/disabled signal,
  not a credential finding; redact the password in evidence like the existing brute findings.
- Acceptance: fixture returns that error -> finding; a plain invalid_grant -> no finding;
  redaction test unchanged.
- Risk: misclassification if a proxy returns that description; require exact phrase.

### 4.2 P1 - high value

**G3. `--admin-user` fallback to browser login (authorization-code + PKCE) when ROPC fails.**
- Evidence: kcbrute encodes the full authorization flow; neuronaddict `KeyCloakApi.auth`
  captures the code-bearing redirect after form POST.
- Current: `internal/target/discover.go:384-399` only calls `DirectGrant`; on a realm
  without direct grant, version stays unknown and authenticated checks are skipped.
  Note: concurrent in-flight work adds unauthenticated version extraction from theme
  resource paths (`/resources/<version>/...`) in `internal/target/discover.go`, which can
  remove the *version-unlock* motivation on deployments that leak the resource version;
  the browser fallback is still needed for authenticated admin checks (e.g. the in-flight
  admin API audit) when direct grant is disabled.
- Recommendation: **native**, share the G1 login-flow helper; after a valid form login,
  follow the 302, capture `code`, exchange at the token endpoint with the PKCE verifier and
  the same `client_id`, then use the access token for `/admin/serverinfo` exactly as today.
  Prefer `security-admin-console`; fall back to the configured `--admin-client-id`.
  Keep `--admin-token` as the escape hatch.
- Acceptance: mock realm with direct grant disabled but form login working -> exact version
  detected, `core-cve-database` enabled; failed login -> clean degradation with note.
- Risk: submits operator-supplied credentials in a browser flow (authorized scan only);
  bound to one or two attempts, no lockout hammering.

**G4. Anonymous DCR creation proof as opt-in `unsafe` native module.**
- Evidence: neuronaddict `ClientRegistrationScanner` (create -> 201 -> delete with
  registration access token).
- Current: only the malformed-body parse error note; in-flight CVE-2020-27838 read-only
  disclosure check does not create anything.
- Recommendation: **native**, `unsafe: true`, one client per realm, canary redirect URI,
  guaranteed DELETE, tokens/secrets redacted, cleanup-failure note. Do not make it part of
  default scans.
- Acceptance: hermetic fixture create/deny/cleanup-failure; no default-scan execution;
  no secret/token in reports.
- Risk: creates state; only under `--unsafe`; leftover client if DELETE fails (documented,
  warned loudly).

### 4.3 P2 - worth doing when time allows

**G5. Active JWT `alg:none` acceptance test (token-gated, `--unsafe`).**
- Evidence: neuronaddict `none_sign_scanner.py` + `jwt_attack.py`.
- Current: in-flight YAML `keycloak-oidc-unsigned-alg-none` is metadata-only.
- Recommendation: **native**, tests forged access token at userinfo and forged refresh token
  at the token endpoint; only with the scanner's own obtained token; no tokens in output;
  severity high on success; complementary to the metadata YAML.

**G6. CVE-2018-14655 legacy form_post state XSS (YAML, strict version gate).**
- Evidence: neuronaddict `form_post_xss_scanner.py` (naive; fix the matcher).
- Recommendation: **YAML** (`keycloak-cve-2018-14655-form-post-state-xss.yaml`), affected
  `">=0.0.0 <4.6.0"`, executable-context matcher + benign control; add the missing CVE DB
  entry if the updater can source it (GHSA-458h-wv48-fq75).
- Risk: false positives if matcher is a bare substring - do not repeat upstream's mistake.

**G7. Brute ergonomics parity: multi-realm, combo file, resume.**
- Evidence: keyclaw `--realms`, `--user-password-file`, `--start-from`.
- Recommendation: **native config/CLI only**: make `--brute-realm` repeatable/comma-aware
  with one shared attempt budget; add `brute.user_password_file` (delimiter, default `:`)
  that yields exact pairs; add `brute.start_from` index skip over the deterministic
  pair order. Keep sequential execution.
- Acceptance: config parse tests; budget applies across realms; resume skips exactly N
  pairs without re-submitting.

### 4.4 P3 - optional / no action

- **G8. Realm JSON + JWKS recon enrichment** (YAML exposure note + discovery metadata):
  `GET /realms/{{realm}}` (realm, public_key, token-service, account-service,
  tokens-not-before) and JWKS key inventory. Informational only.
- **G9. `/realms` list probe** (Orangiuss): do not report; modern Keycloak does not serve
  an unauthenticated realm list. At most a `--debug` line.
- **No action:** mediator architecture, exit-code 4/8 convention, threaded brute force,
  per-target report directories (`scans/{url}`) - either already better in keyclohack or
  unsafe.
- **No action on wordlists:** none of the four repos ships one; keyclohack's embedded
  25-user/30-password + realm/client wordlists are already ahead.

### 4.5 Priority summary table

| ID | Gap | Type | Priority | Depends on | Effort |
|----|-----|------|----------|------------|--------|
| G1 | Browser form-login brute | Native | **P0** | - | M (2-3 files + tests) |
| G2 | Required-action creds in ROPC | Native | **P0** (in flight) | - | S (verify + tests) |
| G3 | Admin auth browser fallback | Native | **P1** | G1 helper | M |
| G4 | Anonymous DCR proof (unsafe) | Native | **P1** | - | M |
| G5 | Active alg:none acceptance | Native | **P2** | token plumbing | M |
| G6 | CVE-2018-14655 XSS | YAML (+DB) | **P2** | - | S |
| G7 | Brute multi-realm/combo/resume | Native | **P2** | - | S |
| G8 | Realm JSON/JWKS recon | YAML + native | **P3** | - | S |
| G9 | /realms probe | none | **P3** | - | XS |

---

## 5. Safety notes and licence constraints

**Safety classification of upstream behaviour**

| Repo | State-changing | Credentials submitted | Secrets printed | Non-destructive default |
|------|----------------|-----------------------|-----------------|-------------------------|
| Orangiuss | no | no | no | yes (read-only GETs) |
| neuronaddict | **yes** (DCR create/delete) | **yes** (ROPC + form login) | **yes** (client secret, tokens) | no |
| kcbrute | no | **yes** (form login brute, threaded) | winner password (intended) | opt-in by URL/consent |
| keyclaw | no | **yes** (ROPC brute, threaded) | password in debug logs | opt-in |
| keyclohack | no (unless `--unsafe`) | opt-in `--brute`/`--admin-*` | redacted | **yes** |

**Licences and reuse**

- Orangiuss: GPL-3.0, keyclaw: AGPL-3.0 -> **do not copy code** into MIT keyclohack.
  Reimplement the behaviour independently (request sequences and endpoint knowledge are
  facts, not copied expression).
- neuronaddict: Apache-2.0, kcbrute: MIT -> code may be reused/adapted with attribution and
  licence preservation (e.g. keep the MIT notice if a substantial portion is copied).
  Preferred path is still an independent Go implementation with attribution in comments.
- Any new module/file must carry keyclohack's MIT header/attribution conventions and the
  docs (COVERAGE/MODULES) must be updated when a check is added.

**Hard safety rules for the proposed work**

1. G1/G3 submit operator-supplied or wordlist credentials: opt-in only, sequential,
   rate-limited, budgeted, stop on lockout/429, redacted evidence.
2. G4 creates state: `--unsafe` only, one client, canary redirect, guaranteed cleanup,
   report cleanup outcome.
3. G5 forges a token: only the scanner's own token, never victim material; no token in
   evidence; `--unsafe`.
4. No new external egress: canary hosts must be `*.invalid` and resolved only by the
   target (no DNS interactions from the scanner).
5. Nothing in batch A justifies adding destructive actions, email sending, password changes,
   SAML assertion forgery or victim-interaction chains.

---

## 6. Raw artifacts and provenance

See `research/upstream/batch-a/METADATA.md` for the full table (commit hashes, branches,
GitHub metadata, copied files, licence compatibility). Key raw copies:

- `research/upstream/batch-a/kcbrute/kcbrute.py` - browser login brute reference
  (form parse :113-117, POST :138-146, success/required-action :147-160, threads :288).
- `research/upstream/batch-a/keyclaw/keyclaw.py` - ROPC brute reference (:77-87 request,
  :314-338 status handling, :325-327 required-action string, :151-214 CLI).
- `research/upstream/batch-a/neuronaddict-keycloak-scanner/scanners/*.py` - DCR create/delete
  (`clientregistration_scanner.py`), security-console secret (`security_console_scanner.py`),
  none-sign (`none_sign_scanner.py`, `jwt_attack.py`), login flow (`login_scanner.py`),
  form_post XSS (`form_post_xss_scanner.py`), open redirect (`open_redirect_scanner.py`).
- `research/upstream/batch-a/neuronaddict-keycloak-scanner/main.py` - full scan registry and
  CLI.
- `research/upstream/batch-a/orangiuss-keycloakscanner/cves_check.py` - CVE-2022-4137 payload
  sample; rest of the repo is stub code.

---

## 7. References

- Orangiuss/KeycloakScanner - https://github.com/Orangiuss/KeycloakScanner
- neuronaddict/keycloak-scanner - https://github.com/neuronaddict/keycloak-scanner
- t3l3machus/kcbrute - https://github.com/t3l3machus/kcbrute
- darknetehf/keyclaw - https://github.com/darknetehf/keyclaw
- CVE-2018-14655 (form_post state XSS) - https://github.com/advisories/GHSA-458h-wv48-fq75,
  https://access.redhat.com/security/cve/cve-2018-14655,
  https://security.snyk.io/vuln/SNYK-JAVA-ORGKEYCLOAK-5803000 (fixed 4.6.0.Final)
- Keycloak security advisories - https://github.com/keycloak/keycloak/security/advisories
- keyclohack docs - `docs/COVERAGE.md`, `docs/MODULES.md`
