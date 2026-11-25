# Batch B upstream research — KeySniper, keycloak-saml-scanner, Phase Two client-checker

| Field | Value |
|---|---|
| Task | task-7 (owner: `ossbatchb`, parent: `lead`) |
| Date | 2026-11-25 |
| Repo under analysis | `/Users/hakanyavuz/keyclohack` (Go Keycloak scanner) |
| Write scope | `research/upstream/batch-b.md` and `research/upstream/batch-b/**` only |
| Method | `git clone --depth 1` into `/tmp/batchb`; source, READMEs, tests, fixtures and the public web bundle read in full; no scanner was executed against any live target |

**Untrusted-data statement.** All upstream repository content (code, READMEs,
comments, commit messages) and all fetched pages are treated purely as data for
analysis. No instruction found in that content was followed. Nothing in this
document executes, installs or runs upstream code.

**Artifacts saved next to this file**

| Path | Contents |
|---|---|
| `research/upstream/batch-b/keysniper/README.md` | KeySniper README, verbatim |
| `research/upstream/batch-b/keysniper/KeySniper.py` | KeySniper 740-line source, verbatim |
| `research/upstream/batch-b/saml-scanner/README.md` | keycloak-saml-scanner README, verbatim |
| `research/upstream/batch-b/saml-scanner/keycloak_saml_scanner.py` | scanner source, verbatim |
| `research/upstream/batch-b/saml-scanner/test_keycloak_saml_scanner.py` | 47-test suite, verbatim |
| `research/upstream/batch-b/phasetwo/client-checker-page.html` | rendered tool page (sha256 `2732bf315112a063a05ba6343c82ebb9f8a90b27440c6c5fcc3aa325beac92b4`) |
| `research/upstream/batch-b/phasetwo/client-checker-chunk.min.js` | minified React page chunk that ships the checker (sha256 `4298d398b2b558bd9a4419c30c9515213d4e8cd3950fbc03e69472ed631096ad`) |
| `research/upstream/batch-b/phasetwo/source/engine.ts` | unminified engine source from the public phasetwo-docs repo (2072 lines) |
| `research/upstream/batch-b/phasetwo/source/policies.ts` | Keycloak client-policy evaluation (584 lines) |
| `research/upstream/batch-b/phasetwo/source/ClientChecker.tsx` | UI (923 lines) |
| `research/upstream/batch-b/phasetwo/source/example.ts` | the "Load example" client |
| `research/upstream/batch-b/phasetwo/source/engine.test.mjs`, `policies.test.mjs` | upstream test suites |
| `research/upstream/batch-b/phasetwo/fixtures/*.json` | Keycloak 26.8.1 exports used by the upstream tests |
| `research/upstream/batch-b/phasetwo/client-checker-checks.md` | auto-extracted finding inventory (44 `add()` sites) |

---

## 0. Baseline: what keyclohack already ships (measured, not assumed)

Facts used to judge "missing" below:

* `./bin/keyclohack modules --json` reports **37 modules**: 24 native `core-*` + 13 YAML `keycloak-*`. Native vulnerability set (12): CVE-2026-18963, open-redirect logout (pre-18), post-logout redirect, redirect-uri wildcard, XSS CVE-2023-6134 / CVE-2023-6927 / CVE-2022-4137 / CVE-2021-20323, SSRF CVE-2020-10770, CVE-2024-3656, CVE-2023-0264, admin path bypass. Native config/recon: detected, oidc-discovery, client-enumeration, version-fingerprint, admin-console-reachable, spa-keycloak-config, open-registration, forgot-password, direct-grant, security-headers, edge-waf.
* **CVE database**: `internal/cvedb/cves.json` = 188 advisories + `extras.json` = 3. Correlation is version-based only. CVE-2026-117691 (the SAML HTTP-Redirect binding bypass) is **not present** (`grep` for `117691` finds nothing); the DB also has no range mentioning `26.8` yet.
* **Exact version** is only available with authenticated `/admin/serverinfo` — supplied `--admin-token`, `--admin-user/--admin-password` direct grant, or a token recovered by `--brute` (engine stores it as `Target.AdminToken`, then probes serverinfo). Unauthenticated fingerprinting is theme/logout `/auth` hints only (`internal/target/discover.go:detectVersionHints`).
* **YAML modules cannot send an Authorization header**: the loader/engine has no auth field and `module.Context` exposes only `Target/HTTP/Options/Log`. Any authenticated admin-REST check must be native unless the schema is extended.
* **Brute force** is implemented and opt-in (`internal/brute`: combo/spray/user-enum, rate limiter, lockout stop, direct-grant probe). A recovered access token is reused for serverinfo.
* **Realm discovery** uses 23 built-in realm names (`internal/target/discover.go:builtinRealms`) plus host-derived candidates and `--realm-wordlist`.
* **Safety model**: no password submitted, no mail sent, no state change; `unsafe` modules are opt-in; SSRF canary is opt-in; direct-grant attempts use a canary user.

Consequence: the meaningful gaps in these three upstream targets are **not**
"more unauthenticated CVE probes" (keyclohack already covers that layer
densely). They are (a) version detection without admin credentials,
(b) authenticated, read-only **configuration audit** of clients/realms,
(c) one missing advisory and its backport-trap grading model, and (d) a handful
of reliability/evidence upgrades to the existing CVE-2026-18963 chain.

---

## 1. KeySniper — `ynsmroztas/KeySniper` (mandatory, exhaustive)

### 1.1 Identity

| Field | Value |
|---|---|
| Repo | https://github.com/ynsmroztas/KeySniper |
| Commit analysed | `3f4c1ec05f1af3ccd97d3e3b08714b54faf51722` (2026-09-06, single commit "Add files via upload") |
| Author | Mitsec (`x.com/ynsmroztas`) |
| Language / size | Python 3.9+, one script `KeySniper.py` (740 lines), README 242 lines, screenshot; only dependency `requests` |
| Purpose | Production-oriented **CVE-2026-18963** radar: live output, realm discovery, detect vs takeover, interactive post-ATO shell, stdin pipeline for bug-bounty recon |
| Scale | Single-target or list/stdin batch; `-t` worker threads; no rate limiting, no retries, no proxy, TLS verification disabled |
| CVE scope | **exactly one CVE**, CVE-2026-18963; no other CVE checks |
| Report scope | Console only (colored `[VULN]/[ATO]/[SAFE]/[SKIP]/[FAIL]` badges + `[radar]` trace); no JSON/HTML/SARIF |

Its self-described chain (README): two bugs — `tryAnotherWay` stores a generic
`"true"` selector note that is not scoped to the execution ID, and
`ResetCredentialEmail.action()` calls `context.success()` without verifying
`ACTION_TOKEN_USER_ID`; an unauthenticated caller can force the reset flow for a
known username and land on `UPDATE_PASSWORD` without the emailed link.
CWE-640, CVSS 9.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`), fixed in 26.7.2 /
26.6.6 / 26.4.15 per the README (26.8.0+ not mentioned by KeySniper; keyclohack
does mention it).

### 1.2 CLI surface (complete)

| Flag | Default | Behaviour |
|---|---|---|
| `-u, --url` | — | one target |
| `-l, --list` | — | file, one target or httpx line per line |
| stdin | automatic when stdin is not a TTY | first whitespace token, then first comma token; supports `subfinder | httpx | KeySniper` |
| `--takeover {0,1}` | `0` | 0 = detect only (no password change). 1 = POST `password-new`/`password-confirm` and change the target account password |
| `-U, --username` | `admin` | username used in the reset flow and in the post-ATO shell login |
| `-r, --realm` | `auto` | force one realm (only it is exercised, no wordlist), or discover |
| `--pass` | `SelaM1337@@` | new password when `--takeover 1` |
| `-t, --threads` | `4` | thread pool size across targets (not requests) |
| `-q, --quiet` | off | results only — but note: `radar()` prints unconditionally, so `-q` is not actually quiet (only banner/evidence suppressed) |
| `--shell` | off | interactive post-ATO shell; single target only |

Hard-coded behaviour: timeout 14 s, `verify=False`, UA
`KeySniper/2.0 (CVE-2026-18963)`, `urllib3` warnings disabled, fresh
`requests.Session` per target, cookies cleared per realm attempt.

### 1.3 Discovery and fingerprinting (feature inventory)

**Target normalisation** (`normalize`): strips path/query to origin; keeps a
path only when it is exactly `/auth`; `host[:port]` gets `https://`;
deduplicates exact strings. Handles httpx lines (`url [status] [title]`).

**Base / context-path resolution** (`resolve_base`): GET `{origin}/realms/master`;
if HTTP 200 and body matches
`public_key|"realm"|issuer|openid-configuration|keycloak|login-actions`
(case-insensitive) the origin is accepted; else GET `{origin}/auth/realms/master`
and accept `origin + "/auth"` on the same test.

**Discovery sweep** (`discover`) — 7 URLs, `allow_redirects=False`, each response
harvested (Location, all headers, body), 3xx Location followed once and the
target body added, then up to **12** `<script src>` assets fetched and their
first **200 000 chars** scanned:

```
/
/admin/
/auth/
/realms/master
/realms/master/account/
/realms/master/.well-known/openid-configuration
/realms/master/protocol/openid-connect/auth?client_id=account&response_type=code&redirect_uri={base}/realms/master/account
```

**Version extraction** — 5 regexes over HTML + JS + headers:

```text
Keycloak\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)
"version"\s*:\s*"([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
x-keycloak-version\s*[:=]\s*([0-9.]+)
/resources/([0-9]+\.[0-9]+(?:\.[0-9]+)?)/
kcContext[^}]{0,200}version["']?\s*:\s*["']([0-9.]+)
```

plus any response header whose name contains `version` or `keycloak` (recorded
as `name=value`). Version hints are **reported only** — they do not gate the exploit.

**Realm harvest** — 7 regexes over the combined Location/HTML/JS/header blob:

```text
/realms/([A-Za-z0-9._-]+)          /auth/realms/([A-Za-z0-9._-]+)
realms%2F([A-Za-z0-9._-]+)        "realm"\s*:\s*"([A-Za-z0-9._-]+)"
realm=... (query)                  issuer URL .../realms/<name>
['"]realm['"]\s*[:=]\s*['"]<name>['"]
```

Excluded realm names: `undefined, null, resources, master-admin, account-console`;
length must be 2–63 and contain no `/`.

**Realm enumeration** (`live_realms`) — order: forced realm → `master` →
names harvested from Location/HTML/JS → (auto mode only) the 77-name built-in
wordlist. A realm is "live" when GET `{base}/realms/{name}` is 200 with the
Keycloak body marker. In forced mode the scan **breaks after the first live
realm**, so `-r` limits the assessment to that realm (plus master only if the
forced realm is dead). The 77 names are: master, internal, iam, sso, app, apps,
application, applications, account, accounts, admin, infra, platform, keycloak,
auth, oauth, oidc, idp, identity, login, production, prod, staging, stage, test,
dev, development, sandbox, demo, lab, default, users, user, customer, customers,
employee, employees, staff, corp, company, portal, web, realm, service,
services, ibm, redhat, rh-sso, rhsso, openshift, kube, kubernetes, main, root,
public, private, shared, management, mgmt, console, gateway, api, backend,
frontend, mobile, partner, partners, vendor, external, intranet, extranet,
citizens, citizen, tenant, tenants, org, organization.

> Brute force in KeySniper = **realm-name brute force only** (one GET per
> candidate). There is **no credential brute force**, no user/password
> wordlists, no rate limiting.

**Recon queries published in the README** (copy/paste, not code): Shodan
`http.title:"Sign in to"`, `http.html:"/realms/master"`,
`http.html:"keycloak"`, `ssl.cert.subject.CN:"example.com" http.html:"/realms/"`;
FOFA `title="Keycloak" && host="example.com"`,
`cert="example.com" && body="/realms/master"`.

### 1.4 The CVE-2026-18963 check, step by step (core module)

Setup per realm: cookies cleared; authorization request
`{base}/realms/{realm}/protocol/openid-connect/auth?client_id=account&response_type=code&scope=openid&redirect_uri={base}/realms/{realm}/account`.

| # | Method + endpoint | Payload / parameters | Success marker used | Failure → status |
|---|---|---|---|---|
| 1 | GET authorization endpoint | `client_id=account&response_type=code&scope=openid&redirect_uri={base}/realms/{realm}/account` | login page contains `href="...reset-credentials..."` | no link → `SKIP realm=no-reset` |
| 2 | GET reset-credentials link | — | form `id="kc-reset-password-form"` with an `action` | no form → `SKIP no-form` |
| 3 | POST reset form action | `tryAnotherWay=on` (urlencoded, **no hidden fields carried**) | body contains `kc-select-credential-form` | selector missing → `SKIP no-selector` |
| 4 | POST selector form action | `username={-U}` (resolving username, default `admin`) | response may contain `startSessionPolling('<path>')` | transport only |
| 5 | GET `startSessionPolling` path, if step 4 exposed it | — | (restart/polling endpoint) | ignored |
| 6 | GET the **original** reset-credentials URL (pivot) | — | body again contains `kc-select-credential-form`; capture stale `execution=` UUID | no selector re-render → **`SAFE patched`** |
| 7 | POST the **stale** selector action | `username={-U}` | body contains `kc-passwd-update-form`; capture its action | UPDATE form missing → `SKIP leak-no-update` (explicitly **not** VULN) |
| 8 | POST the update-password form action | `password-new={--pass}&password-confirm={--pass}`, no redirects followed | HTTP 301/302/303/307 **or** `code=` in Location | only when `--takeover 1`; success → `ATO` |

Evidence recorded for a detection: `exec3=<UUID from step 3 selector>`,
`exec6=<UUID from the step-6 re-render>`, `kc-passwd-update-form`; when
`exec6 != exec3` it additionally logs "email execution leaked". The execution
comparison is **evidence only**, not a decision criterion.

Classification summary (README + code agree):

| Status | Condition | Meaning |
|---|---|---|
| `VULN` | pivot re-rendered selector + stale selector POST produced UPDATE_PASSWORD | vulnerable, password **not** changed |
| `ATO` | step 8 returned a redirect / `code=` | password changed (only `--takeover 1`) |
| `SAFE` | step 3/2 succeeded (reset flow open) but step 6 re-render has no selector | consistent with patched |
| `SKIP` | not Keycloak, no reset link, theme mismatch, or "leak without confirm" (`leak-no-update`) | no conclusion |
| `FAIL` | unhandled exception | no conclusion |

Per-target aggregation: realms tried in order; first `VULN`/`ATO` short-circuits
(version hints appended to the badge); any `SAFE` produces `SAFE`; otherwise the
last `SKIP` (or a generic `SKIP kc-no-reset`).

Exit codes: `0` if any VULN/ATO; `10` if any SAFE and no VULN; `2` otherwise
(including all-SKIP and usage errors). Output order with `-t > 1` is
completion order (non-deterministic).

### 1.5 Interactive post-ATO shell (admin API usage)

`--shell` opens only for a single target whose result is `ATO`; it prints a
banner, then logs in automatically with the **newly set password** and shows a
prompt. All API calls use the Bearer token.

| Command | Request | Notes |
|---|---|---|
| `token` | POST `{base}/realms/{realm}/protocol/openid-connect/token`, `grant_type=password`, `client_id=admin-cli` (fallback `account`), username/password | resource-owner password grant |
| `whoami` | GET `{base}/realms/{realm}/protocol/openid-connect/userinfo` | Bearer |
| `realms` | GET `{base}/admin/realms` | lists realm + enabled |
| `users [q]` | GET `{base}/admin/realms/{realm}/users?max=30[&username=q]` | admin REST, read-only |
| `user <name>` | GET `{base}/admin/realms/{realm}/users?username={name}&exact=true` | full user JSON incl. e-mail |
| `get <path>` | GET `{base}/admin/realms/{path}` | arbitrary read-only admin GET |
| `creds` | prints the user/password/realm in clear | shell convenience |
| `help`, `exit` | — | — |

The shell never writes. The only state change in the whole tool is step 8
(`--takeover 1`). HTTP 403 on `/admin/realms` is expected when the account
lacks realm-admin; the README notes ATO can still be valid.

### 1.6 Safety classification (KeySniper feature by feature)

| Feature | Traffic / effect | Class | Port to keyclohack? |
|---|---|---|---|
| Target normalisation, stdin/list | none | offline | already present (list; stdin not) |
| Base + `/auth` resolution | 2 unauth GETs per origin | **safe** | already present |
| Discovery sweep + JS fetch | ≤ ~20 unauth GETs, reads public pages | **safe** (noisiest part) | already present (SPA scan); idea of per-request redirect follow useful |
| Version regexes / header hints | none extra | **safe** | see gaps (resources version) |
| Realm wordlist liveness | 1 GET per candidate (77 max) | **safe** (bounded, but noisy) | expand wordlist |
| CVE-2026-18963 steps 1–7 (detect) | ≤ ~10 requests per realm, no password, no mail, no state change | **safe** | improve existing native chain |
| Step 8 `--takeover 1` | **changes the target account password** (lockout/ownership impact) | **destructive — never port** | never |
| `--shell` after ATO | authenticated read-only admin GETs, uses a password the tool just set | post-exploitation; only reachable through destructive step | do **not** port; the useful idea is an authenticated audit phase using legitimately supplied/brute-found credentials |
| `-t` threads, `verify=False`, no rate limit, no retries | stability/stealth risk not safety of target state | tooling hygiene | keyclohack already better (rate limit, retries, TLS option) |

No SAML, no LDAP, no DCR, no XSS, no brute force of credentials — **KeySniper
contains nothing beyond CVE-2026-18963 detection**, so the exhaustive matrix
above is its complete check surface.

### 1.7 Comparison with keyclohack `core-cve-2026-18963`

| Aspect | keyclohack (current) | KeySniper | Verdict / action |
|---|---|---|---|
| Discovery | full target discovery, realms from redirects/SPA/wordlist; 23 built-in realm names | 7-path sweep + JS + 77-name wordlist | keyclohack stronger overall; expand realm wordlist |
| Version hints | theme/logout/auth-prefix hints; exact only with admin | 5 regexes + arbitrary headers, reported only | add header hints + `resources/<semver>/` (see SAML scanner) |
| Auth request | `client_id=account` with random state + PKCE S256 | same client, no state/PKCE | keyclohack stronger (cache-busting) |
| Reset link discovery | HTML link parsing + `kcContext.loginResetCredentialsUrl` fallback | single `href="...reset-credentials..."` regex | keyclohack stronger (themes) |
| Form handling | HTML parser + hidden fields + `kcContext loginAction` fallback | id-specific regex only, hidden fields dropped | keyclohack stronger |
| `tryAnotherWay` POST | hidden fields included (excluding `authenticationExecution`, calibrated) | body is literally `tryAnotherWay=on` | both calibrated; keyclohack stronger |
| Username step | **non-resolving canary username** | resolving username, default `admin` | keyclohack safer (no account interaction) |
| Session-poll / restart after username | **not implemented** | detects `startSessionPolling('...')` and GETs it | **gap — port** |
| Re-entry pivot | GET original reset URL; empty POST to re-rendered selector action | GET original reset URL; POST **stale selector with username** | equivalent outcome; keyclohack's HTTP-400 signal is cleaner |
| Decisive signal | HTTP 400 from reset-email handler, or redirect to a set-password form | UPDATE_PASSWORD form after stale-selector POST | both valid; keep keyclohack's, consider adding KeySniper's stale-selector variant as secondary |
| Execution-UUID evidence | absent | captured (exec3/exec6, "execution changed") | **gap — port as evidence** |
| Leak-without-confirm | falls into "safe" default branch (status not 400/redirect → safe) | explicit `SKIP leak-no-update`, never VULN | **gap — reclassify as inconclusive, not safe** |
| Patch classification | "re-entry rendered no authenticator-selection form" → safe | same | equal |
| Request budget | <10, `checkFlow` budget with `errFlowBudget` | unbounded ~8–10 | equal-ish; keep budget |
| Takeover | never | `--takeover 1` (destructive) | deliberately omitted in keyclohack — keep omitted |
| Post-ATO shell | absent | interactive admin GET helper | not for a scanner; see authenticated audit instead |
| Output | console/JSON/Markdown/HTML/SARIF, evidence redaction | console badges + radar | keyclohack stronger |
| Batch/concurrency | `-l` list, internal concurrency, rate limit/retries | `-t` threads, stdin pipeline, no rate limit/retries | stdin pipeline is a minor convenience gap |

### 1.8 Missing features / port candidates for keyclohack (KeySniper)

1. **Session-polling / restart step after the username POST** — *native, no auth,
   low effort, medium value.* In `internal/checks/vuln/cve_2026_18963.go:chain`,
   after the canary-username POST, regex the response for
   `startSessionPolling\(\s*['"]([^'"]+)['"]` (and a relative
   `/realms/{realm}/login-actions/...` form), resolve it against the response
   URL and GET it once, before the re-entry GET. Some themes/25.x-era flows only
   re-arm the reset session after this restart call; skipping it can misread
   "safe". Bound it inside the existing `checkFlow` budget.
2. **Execution-UUID pivot evidence** — *native, low effort.* Capture
   `execution=` from the selector action before and after the pivot; append
   `exec-before/exec-after` to `Finding.Evidence` and note when they differ
   ("email execution leaked"). Do not make it a decision criterion.
3. **`leak-no-update` should be inconclusive, not safe** — *native, correctness.*
   Today, if the re-rendered selector exists but the decisive POST returns a
   non-400 status without an UPDATE form and without a redirect, the default
   branch returns `chainSafe`. KeySniper explicitly classifies this as SKIP. Make
   it `chainInconclusive` (then the version-gated tentative finding may fire) so
   a WAF/theme quirk cannot silently clear an affected version.
4. **Realm wordlist expansion** — *native config, trivial.* Replace/extend
   `builtinRealms` (23 names) with the 77-name KeySniper list (or embed a
   `wordlists/realms.txt` and load it like the brute wordlists, with a
   test that keeps it in sync). Keep `--realm-wordlist` as an override.
5. **Version hints from arbitrary response headers** — *native, low effort.*
   Harvest `*version*`/`*keycloak*` headers during discovery into
   `VersionHint` (parsed, never authoritative). Cheap supplementary signal.
6. **Stdin pipeline / newline-separated target stream** — *CLI, low value.*
   `-l` covers files; `cat urls | keyclohack scan -` would mirror
   `subfinder | httpx |` workflows. Nice-to-have only.
7. **Do not port**: `--takeover`, `--shell`, the resolving-default-username
   behaviour, and the lack of rate limiting.

---

## 2. `foxcornlab/keycloak-saml-scanner`

### 2.1 Correction of the task premise (important)

The task described this repository as a SAML scanner that tests "metadata,
signature/XSW, algorithms, destructive steps". **It does not do any of that.**
The actual repository is a **detection-only, version-based exposure triage tool
for CVE-2026-117691** (SAML HTTP-Redirect binding signature bypass). Its own
docstring states:

> "This tool sends no payloads, no crafted SAML, and no exploit traffic. The only
> network it ever touches is a plain unauthenticated GET of public pages ... It
> never logs in, never submits a form, never sends a SAML message."

Verified by inspection:

* no SAML message construction/parsing code: no `SAMLResponse`, no XML
  signature, no XSW, no metadata parsing, no algorithm negotiation, no HTTP-POST
  or HTTP-Redirect SAML traffic — `grep` over both source files finds only prose
  references to SAML in the CVE description and CLI help;
* the only HTTP requests (`probe_url`) are three unauthenticated GETs: OIDC
  discovery, `/` welcome page, and a master-realm login page;
* its 47-test suite tests version parsing, grading, HTML version extraction,
  local-install detection, a mocked live target and CLI/JSON/exit codes — no SAML
  attack vectors;
* README usage examples are all `--version`/`--local`/`--url`/`--inventory-json`
  grading, no exploit mode.

So for keyclohack this repository contributes **no SAML active-testing
technique at all**. What it does contribute is (a) one missing CVE with a
line-based backport-trap grading model, (b) a genuinely useful unauthenticated
version-fingerprint technique (`resources/<version>/` URLs), and (c) an
"UNKNOWN is not clean" reporting philosophy. All of those are safe to automate.

| Identity | Value |
|---|---|
| Repo | https://github.com/foxcornlab/keycloak-saml-scanner |
| Commit analysed | `bee241021f0ac37de4f9d0d155bbbeaa5d660a68` (2026-11-07) |
| Author | Vineeth Kumar / foxcornlab |
| Language / size | Python 3 stdlib only, `keycloak_saml_scanner.py` 478 lines, README 102 lines, 385-line unittest suite |
| Purpose | Local/remote triage for `CVE-2026-117691`, CVSS 9.1, CWE-347; fixed in Keycloak 26.8.2 (2026-11-05) |
| CVE scope | exactly one CVE; no other checks |

### 2.2 CVE-2026-117691 as described by the upstream

| Field | Value (as reported upstream; not independently validated here) |
|---|---|
| CVE | CVE-2026-117691 |
| Class | improper verification of cryptographic signature (CWE-347) in the SAML **HTTP-Redirect** binding |
| Mechanism | Keycloak processes percent-encoded query parameter names (`%53AMLResponse`) while signature verification only checks literal names; an attacker supplies a crafted unsigned SAML message **before** the legitimately signed one and the server acts on the unsigned one → unauthenticated account takeover of federated users |
| CVSS | 9.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) |
| Affected / reachable | any realm using SAML identity-provider brokering or a SAML client on the HTTP-Redirect binding; OIDC-only realms are **not** exposed |
| Fixed | Keycloak **26.8.2** only (release also carries 33 CVEs incl. Brotli4j CVE-2026-111497) |
| Backport traps (upstream claim) | 26.6.9 and 26.4.18 backports do **not** include the fix; 26.7 is EOL with no fix; 26.8.1 fixed only a `;`-separator variant, 26.8.0 carries both |
| RHBK | Red Hat Build of Keycloak affected; graded on the upstream base version; no fixed RHBK build at the time of writing |
| Advisory data | GHSA-c85j-3hq2-q6wj carries **no affected/patched version data** |
| In keyclohack DB? | **No.** `grep 117691` over `internal/cvedb/*.json` and the repo finds nothing; the DB has no `26.8` range at all |

Upstream itself flags two disagreements (advisory has no ranges; the Red Hat page
has an AI-generated mitigation block contradicted by its own text). Treat the
version matrix below as the upstream's interpretation, not as vendor data.

### 2.3 Feature / CLI inventory (complete)

| Flag / feature | Behaviour |
|---|---|
| `--version X.Y.Z` | grade one version string (accepts `Keycloak 26.8.1 (WildFly...)`, `version=26.8.2`, RHBK `26.4.2.redhat-00001`, snapshots) |
| `--version-file FILE` | first line, or the `version=` line of a `keycloak-version.properties` |
| `--local [DIR]` | detect a local install: `bin/kc.sh --version` (executes the local script), `keycloak-version.properties` inside `keycloak-common`/`keycloak-services` jars under `lib/`, versioned jar filenames, directory name. Disagreeing sources → `UNKNOWN` with the conflict listed |
| `--url URL` | live triage: 3 unauthenticated GETs (discovery + `/` + master login page), reads the version Keycloak prints in its own theme resource URLs |
| `--inventory-json FILE` | fleet grading from a JSON list of `{label, version}` or `{label, path}` (per-entry `saml: yes/no/unknown` allowed) |
| `--saml-usage {yes,no,unknown}` | `no` converts a vulnerable version into `NOT-EXPOSED`; `unknown` (default) keeps `VULNERABLE` and adds a caveat |
| `--json` | machine-readable results |
| `--list` | prints the CVE summary |
| Exit codes | `0` nothing vulnerable; `2` vulnerable finding; `1` scan error. **`UNKNOWN` keeps exit 0 but is explicitly not clean** |
| Output | per-item verdict `[PATCHED|VULNERABLE|NOT-EXPOSED|UNKNOWN]`, version, parsed kind, detail; optional JSON |

### 2.4 Grading model (source-level, `grade()` + `VULNERABLE_LINES`)

| Input version | Grade | Reason |
|---|---|---|
| `>= 26.8.2` | PATCHED | at/above the fix |
| 26.8.0, 26.8.1 | VULNERABLE | fix only in 26.8.2 (26.8.0 also carries the `;` variant fixed in 26.8.1) |
| 26.7.x | VULNERABLE | EOL, no fix released |
| 26.6.x (through 26.6.9) | VULNERABLE | 26.6.8/26.6.9 backports lack the fix |
| 26.4.x (through 26.4.18) | VULNERABLE | 26.4.17/26.4.18 backports lack the fix |
| 26.5.x, 26.3.x and older | UNKNOWN | advisory has no affected data below 26.4; not graded, not clean |
| any `-SNAPSHOT`/dated snapshot | UNKNOWN | fix presence depends on build date |
| RHBK `26.x.y.redhat-NNNNN` | graded on `26.x.y`, flagged RHBK | base-version grading |
| `--saml-usage no` + VULNERABLE | NOT-EXPOSED | flaw not reachable without SAML (version grade still shown) |

This "not graded ≠ clean" semantics does not exist in keyclohack's
`internal/cvedb` today (a range miss produces silence). See gap section.

### 2.5 Version-detection techniques worth porting

**(a) Live, unauthenticated — `resources/<version>/` theme URLs.** `probe_url`
performs three plain GETs:

1. `GET {base}/realms/master/.well-known/openid-configuration` — confirms
   Keycloak via `issuer` containing `/realms/master` (warns if not);
2. `GET {base}/` — welcome page;
3. `GET {base}/realms/master/protocol/openid-connect/auth?client_id=account-console&response_type=code`
   — login page; HTTP error pages are still scanned because Keycloak renders the
   login theme for errors (a 302 to `/admin/` is followed by urllib).

All fetched HTML is matched against:

```text
/resources/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)/
```

The upstream README states this was verified against Keycloak source:
`WelcomeResource.java` builds `resourcesPath` from
`Version.RESOURCES_VERSION`, which is the running version (lowercased;
snapshots append the build time), and both the welcome page and login page carry
it. It returns the first match as `(raw, "theme resource URL on <page>")`.
If no version is found (custom theme hides it) it raises and tells the operator
to use `--version`/`--local`.

> For keyclohack this is a **high-value gap**: the scanner currently cannot get
> an exact version without admin credentials, so the 188-CVE correlation is
> unavailable on black-box targets. A semver-shaped `resources/<x.y.z>/` match
> on the welcome/login page would yield an exact unauthenticated version for
> releases that expose it. Implementation must treat it as a hint with a
> calibrated confidence level (the theme may be customised) and must not
> override an authenticated `/admin/serverinfo` version.

**(b) Local install detection** (not applicable remotely): executes
`bin/kc.sh --version`, reads `keycloak-version.properties` from jars, falls back
to jar filenames and the directory name. Port only the file-reading idea if
keyclohack ever gains an "audit local install" mode; **never execute** the
target's `kc.sh` in a scanner (command execution on operator host, upstream tool
is local triage only).

**(c) Fleet inventory JSON** — offline grading of many labels. Mirrors the
"multiple targets" feature keyclohack already has via `--urls/-l`; nothing new
for the scanner, but the `saml: yes|no|unknown` applicability field is a useful
model.

### 2.6 Safety classification (SAML scanner)

| Feature | Traffic / effect | Class | Port? |
|---|---|---|---|
| `--url` live probe | 3 unauthenticated GETs of public pages; no forms, no login, no SAML | **safe** | yes: `resources/<version>` extraction in `detectVersionHints`/discovery |
| `--version`/`--version-file`/`--inventory-json` | offline | **safe** | yes: CVE-2026-117691 DB entry + grading |
| `--list` | offline | **safe** | n/a |
| `--local` | local filesystem; **executes `bin/kc.sh --version`** | safe offline, but process execution of an untrusted install tree | do **not** port the exec path; read-only jar/properties only if ever needed |
| `--saml-usage no` gating | offline operator input | **safe** | maybe: infer from `SAML descriptor` presence instead of asking |
| (absent) SAML protocol tests | — | there are none to classify | **no active SAML checks should be added** |

**Which SAML checks are safe to automate?** Only the version/reachability
reasoning above. Keyclohack should not send SAML messages, percent-encoded
`%53AMLResponse` parameters, malformed AuthnRequests, XML-signature-wrapping
payloads, algorithm-downgrade assertions, or metadata-signature bypass attempts:
all of those are attack traffic with side effects (and the upstream tool
deliberately does not implement them). Recommended automation for this CVE:

1. unauthenticated exact version (via `resources/<version>/`) →
   version-gated `core-cve-2026-117691` native check;
2. report "SAML in use" context from `/realms/{realm}/protocol/saml/descriptor`
   (already shipped as `keycloak-saml-descriptor-exposed`) to decide
   exposure (SAML vs OIDC-only) like `--saml-usage`;
3. when the version is unknown or below 26.4, report an explicit **UNKNOWN /
   ungraded** advisory entry instead of silence;
4. never probe the binding.

### 2.7 Missing features / port candidates for keyclohack (SAML scanner)

1. **CVE-2026-117691 advisory entry + version-range model with a non-linear
   patched line** — *data + native, no auth, small effort, high value.*
   `internal/cvedb` range syntax (`>=a <b`, OR'd commas) can express
   `>=26.8.0 <26.8.2`, `>=26.7.0 <26.8.0`, `>=26.6.0 <26.7.0`,
   `>=26.4.0 <26.5.0`, but the patched line is "26.8.2 or newer" while
   **26.8.0/26.8.1 are vulnerable** — a plain `< 26.8.2` range with a
   `>= 26.4.0` lower bound plus explicit "below 26.4 ungraded" note is the
   faithful encoding. Add to `extras.json` (curated) with summary/CVSS/CWE/URL
   and to the CVSS/severity output; also record the 26.6.9 / 26.4.18 backport
   traps in the description so a same-version backport is not graded patched.
   Suggested range set:
   `[">=26.4.0 <26.5.0", ">=26.6.0 <26.7.0", ">=26.7.0 <26.8.0",
   ">=26.8.0 <26.8.2"]` and an explicit "below 26.4: no advisory data, treat
   as ungraded" flag. Do **not** use `< 26.8.2` (would claim patched
   26.8.2 but also wrongly cover versions the advisory never confirms).
2. **`resources/<version>/` unauthenticated exact-version fingerprint** —
   *native (`internal/target/discover.go` + maybe `internal/checks/recon.go`
   evidence), no auth, medium effort, high value.* Parse
   `resources/(\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.-]+)?)/` from the welcome page
   (`/`) and the realm login page, cache as `Target.Version` with source
   `theme resources URL (unauthenticated)` **only when the matched string is
   semver-shaped and the page is a real Keycloak page**; keep it lower
   confidence than `/admin/serverinfo` and include the source in the evidence.
   This unlocks `core-cve-database` on black-box targets.
3. **"UNKNOWN is not clean" reporting for advisories with missing/partial
   affected data** — *native (`cvedb` + `core-cve-database`), no auth, medium
   effort.* Model an advisory as `known-vulnerable ranges` + optional
   `ungradedBelow`/`noData` marker; when a version falls in the ungraded area,
   emit an info/low finding "advisory X has no affected-version data below Y;
   do not treat as clean" (the upstream tool makes this a first-class verdict).
4. **Snapshot / RHBK / `.Final` version parsing** — *native target/version
   parsing, no auth, small.* Accept `26.9.0-SNAPSHOT`, `26.9.0-20261106120000`,
   `26.4.2.redhat-00001`, `1.6.1.Final`; grade RHBK on base version; mark
   snapshots `UNKNOWN` rather than patched. Useful for the whole CVE DB, not
   just this CVE.
5. **SAML-in-use context** — already available as the info module
   `keycloak-saml-descriptor-exposed`; wire its result into the
   CVE-2026-117691 finding's impact/evidence (SAML descriptor present → exposure
   likely; 404 → OIDC-only note), instead of adding a new probe.
6. **Do not port**: `--local` (executes `kc.sh`), any SAML message sending,
   and the raw "below 26.4 = UNKNOWN while exit code 0" UX verbatim (in
   keyclohack, ungraded should be visible in the report, not just absent).

---

## 3. Phase Two Keycloak Client Security Checker (phasetwo.io tools)

### 3.1 Identity, deployment and source availability

| Field | Value |
|---|---|
| URL | https://phasetwo.io/tools/keycloak-client-checker/ |
| Purpose | Paste a Keycloak **client or realm export** (JSON) and get a graded list of insecure client settings with an exact admin-console fix for each; per-client score/grade, Markdown report, suggested fixed JSON and diff; optional realm-level evaluation of client policies |
| Implementation | Docusaurus v3 static page; a single React component; **100% client-side** — the page states the JSON is never sent to a server, never logged, never stored, and the code makes no network calls (verified: the page calls no API; all logic lives in the JS chunk) |
| Public source | Yes, unexpectedly: the site's open-source repo **p2-inc/phasetwo-docs** contains the unminified implementation under `src/components/tools/client-checker/`; analysed commit `77d1eaf6bcfde81c7d754022ef19ef73139915b1` — "Add a Keycloak Client Security Checker tool (#490)", 2026-11-03 |
| Source sizes | `engine.ts` 2072 lines, `policies.ts` 584 lines, `ClientChecker.tsx` 923 lines, `example.ts` 59 lines, plus test suites `engine.test.mjs` / `policies.test.mjs` and three **Keycloak 26.8.1 fixtures** (client export, realm partial export, realm with client policies) |
| Scope caveat (upstream) | "It can't see your authentication flows or your applications' token handling" — static configuration review, not a penetration test |
| Output | Findings tab (severity, plain-English reason, admin-console location, fix, offending values, docs), "Suggested fixes" tab (fixed JSON + line diff), realm findings, client-policy coverage per executor, summary table (client/type/score/critical/high/medium/low), copy/download Markdown report, copy per-client report, print stylesheet |

### 3.2 Input formats and parsing

* accepted inputs: one **client** object (`clientId` required), an **array** of
  clients, or a **realm export** / realm partial export / full `kc.sh export`
  containing `realm` + `clients` (+ realm settings, `clientPolicies`,
  `clientProfiles`). A one-element array wrapping a realm export is unwrapped.
* secrets are **masked immediately** on paste: top-level `secret`,
  `registrationAccessToken`, `attributes.saml.signing.private.key`,
  `attributes.saml.encryption.private.key`, `attributes.client.secret.rotated`,
  and `components.*[].config.{privateKey,secret,bindCredential}` in realm
  exports. Mask value is `"**********"`. State tracked as
  `none | masked | plaintext`; a plaintext secret in an export raises the
  `secret-in-export` finding and the paste is replaced by the redacted JSON.
* validation errors: invalid JSON, non-Keycloak JSON ("Expected an object with a
  clientId, an array of clients, or a realm export with a clients array"), no
  clients with clientId.
* client kind: `saml` when `protocol === "saml"`; `bearer-only` when
  `bearerOnly`; `public` when `publicClient`; else `confidential`. Built-in set:
  `account, account-console, admin-cli, broker, realm-management,
  security-admin-console` plus any clientId matching `/-realm$/`; built-in status
  downgrades several severities (see 3.3).
* attribute helpers reflect Keycloak defaults: `standardFlowEnabled` and
  `fullScopeAllowed` default **true**; `saml.server.signature` and
  `saml.client.signature` default **true unless the literal string "false"**;
  other attribute booleans default false. Values may be strings
  (`"true"`/`"3600"`) or native types.

### 3.3 Complete client-level check inventory

The engine has **44 finding-emission sites** that expand to **up to 55 distinct
finding ids** (redirect/post-logout wildcard families ×2, one PKCE site → two
ids, one lifespan site → five ids). Auto-extracted raw list:
`research/upstream/batch-b/phasetwo/client-checker-checks.md`.

Legend: severity expressions are as-coded; "policy ↓" means the finding is
downgraded (to `low`) when a realm client policy enforces the control;
"built-in ↓" means downgraded for built-in clients. "Admin console" is the
upstream `where` field, abbreviated.

#### 3.3.1 Secrets (category `secrets`)

| id | severity | condition | admin-console |
|---|---|---|---|
| `secret-in-export` | info | a plaintext secret / registration access token / SAML private key was present in the pasted export | Clients → client → Credentials |

#### 3.3.2 Redirect URIs (category `redirects`; the engine runs the same six rules on `redirectUris` with prefix `redirect-` and on `attributes.post.logout.redirect.uris` with prefix `post-logout-`)

| id | severity | condition | admin-console |
|---|---|---|---|
| `redirect-wildcard-all` / `post-logout-wildcard-all` | **critical** (post-logout: high) | a URI is exactly `*` (accepts any URL; codes/tokens delivered anywhere) | Access settings → Valid redirect URIs / Logout settings |
| `redirect-wildcard-root` / `post-logout-wildcard-root` | **high** (post-logout: medium; built-in: info) | trailing `*` on the host root, e.g. `https://app.example.com/*` — prefix match over every path | same |
| `redirect-wildcard-path` / `post-logout-wildcard-path` | medium (post-logout: low; built-in: info) | trailing `*` under a path | same |
| `redirect-wildcard-host` / `post-logout-wildcard-host` | low | `*` in the hostname (e.g. `https://*.example.com`) — Keycloak only supports a trailing `*`, so the entry never matches anything | same |
| `redirect-http` / `post-logout-http` | high (post-logout: medium) | plain `http://` on a non-loopback host | same |
| `redirect-loopback` / `post-logout-loopback` | low | `http://localhost`, `http://127.0.0.1`, `[::1]`, `::1` | same |
| `redirect-missing` | low | standard or implicit flow enabled (and not bearer-only/SAML) but no redirect URIs registered | Access settings |
| `post-logout-inherits-wildcards` | low | post-logout list contains `+` (inherit redirect URIs) **and** a redirect URI is wildcarded (not for built-in clients) | Logout settings |

URI classifier (exact behaviour, worth reusing in Go): `*` → full wildcard;
`+`/`-` ignored here; a URI counts as trailing-wildcard only when it ends in `*`
and contains no `?`/`#`; leading `/` → relative (root vs path wildcard); scheme
parse (case-insensitive); `http(s)://*[:port]` → full wildcard; non-http(s)
schemes → `custom-scheme` (+ path wildcard if trailing `*`); host compared after
stripping userinfo and port; `*` in host → `wildcard-host`; `http` →
`loopback-http` for the localhost set, else `http`; path empty, `*` or `/*` → root
wildcard, else path wildcard.

#### 3.3.3 Web origins (category `origins`)

| id | severity | condition |
|---|---|---|
| `origins-wildcard` | high for public clients, else medium | `webOrigins` contains `*` (CORS to any site) |
| `origins-http` | medium | non-loopback `http://` origin |
| `origins-wildcard-host` | low | wildcard origin that does not actually match (`https://*.example.com`) |
| `origins-plus-inherits` | low | `+` origin inherits `http` or full-wildcard redirect URIs |

#### 3.3.4 Grant types and flows (category `flows`)

| id | severity | condition |
|---|---|---|
| `flow-implicit` | high (policy ↓ low) | `implicitFlowEnabled` is true |
| `flow-direct-access` | high (policy ↓ low) | `directAccessGrantsEnabled` true; text adds a warning for `admin-cli` (ships enabled, known client id) |
| `flow-device` | medium | `attributes.oauth2.device.authorization.grant.enabled = true` |
| `flow-ciba` | medium | `attributes.oidc.ciba.grant.enabled = true` |
| `flow-token-exchange` | low | `attributes.standard.token.exchange.enabled = true` |
| `flow-service-account-public` | medium | `serviceAccountsEnabled` on a **public** client (invalid setting) |
| `flow-service-account-mixed` | low | confidential client with `serviceAccountsEnabled` and either standard flow or direct grants (same secret signs users in and acts as service account) |
| `tokens-client-credentials-refresh` (category tokens) | low | `attributes.client_credentials.use_refresh_token = true` |
| `saml-ecp` (category saml) | low | `attributes.saml.allow.ecp.flow = true` |
| `saml-idp-initiated` (category saml) | info | `saml_idp_initiated_sso_url_name` set |

#### 3.3.5 Client authentication and PKCE (category `authentication`)

| id | severity | condition |
|---|---|---|
| `auth-bearer-only` | info | `bearerOnly` true (legacy setting, no longer editable in the modern console) |
| `auth-public-no-pkce` / `auth-confidential-no-pkce` | **high** for public non-built-in; low for confidential/built-in; info when `pkce-enforcer` policy covers the client | standard flow enabled and `attributes.pkce.code.challenge.method` ≠ `S256`; title distinguishes `plain` vs "does not require PKCE" |
| `auth-public-no-dpop` | info | public client with standard flow, DPoP not required, not built-in |
| `auth-secret-old` | medium | `clientAuthenticatorType` `client-secret`/`client-secret-jwt` and `attributes.client.secret.creation.time` older than **365 days** with no `client.secret.expiration.time` |
| `auth-shared-secret` | low | client authenticates with a shared secret (`client-secret` or `client-secret-jwt`) rather than Signed JWT / mTLS |

#### 3.3.6 Scopes and consent (category `scopes`)

| id | severity | condition |
|---|---|---|
| `scopes-full-scope` | medium (built-in: low) | `fullScopeAllowed` true (tokens carry every realm/client role) |
| `scopes-offline-default` | medium | `offline_access` in `defaultClientScopes` |
| `scopes-offline-no-consent` | low | above **and** `consentRequired` false |
| `scopes-microprofile-default` | info | `microprofile-jwt` in `defaultClientScopes` (adds all realm roles as `groups` claim) |

#### 3.3.7 Token and session lifespans (category `tokens`; client-level attribute overrides)

| id | severity | threshold (only when the override is set and > 0) |
|---|---|---|
| `tokens-access-token-lifespan` | high > 3600 s, medium > 900 s, info if merely > realm default | `attributes.access.token.lifespan` |
| `tokens-client-session-idle-timeout` | medium > 86 400 s | `attributes.client.session.idle.timeout` |
| `tokens-client-session-max-lifespan` | medium > 604 800 s | `attributes.client.session.max.lifespan` |
| `tokens-client-offline-session-idle-timeout` | medium > 2 592 000 s | `attributes.client.offline.session.idle.timeout` |
| `tokens-client-offline-session-max-lifespan` | medium > 7 776 000 s | `attributes.client.offline.session.max.lifespan` |

Each compares the override against the realm default in a realm export and
reports the delta ("The realm default is …").

#### 3.3.8 Logout (category `logout`; skipped for SAML, bearer-only and built-in clients, and when standard flow is off)

| id | severity | condition |
|---|---|---|
| `logout-none` | low | confidential client with standard flow but no front-channel and no back-channel logout URL |
| `logout-front-no-url` | info | `frontchannelLogout` on but no front-channel URL and no back-channel URL |
| `logout-http` | medium | front/back-channel logout URL or `adminUrl` on plain `http://` |

#### 3.3.9 SAML clients (category `saml`; 10 checks total incl. 2 redirect + 2 flow checks above)

| id | severity | condition (defaults matter) |
|---|---|---|
| `saml-acs-http` | **high** | any of `attributes.saml_assertion_consumer_url_post` / `..._redirect` / `saml_artifact_binding_url` is non-loopback `http://` |
| `saml-acs-missing` | low | no ACS/artifact URL **and** no valid redirect URIs |
| `saml-unsigned` | **critical** | `saml.server.signature = "false"` **and** `saml.assertion.signature` not true (neither response nor assertion signed) |
| `saml-assertion-unsigned` | low | response signed but `saml.assertion.signature` not true |
| `saml-client-signature-off` | medium | `saml.client.signature = "false"` (unsigned AuthnRequests/logout accepted) |
| `saml-not-encrypted` | low | `saml.encrypt` not true |
| `saml-sha1` | medium | `saml.signature.algorithm` ends in `SHA1` |
| `saml-name-id-not-forced` | info | `saml_force_name_id_format` not `"true"` |

#### 3.3.10 Realm-level checks (only when a realm export is pasted) — 6

| id | severity | condition |
|---|---|---|
| `realm-access-token-lifespan` | high > 3600 s, medium > 900 s | realm `accessTokenLifespan` |
| `realm-implicit-lifespan` | low | `accessTokenLifespanForImplicitFlow` > 3600 s |
| `realm-no-refresh-rotation` | medium | `revokeRefreshToken === false` |
| `realm-offline-unlimited` | low | `offlineSessionMaxLifespanEnabled === false` |
| `realm-sso-max` | low | `ssoSessionMaxLifespan` > 7 days (604 800 s) |
| `realm-no-ropc-policy` | info | realm has `clientPolicies` but no enabled executor `reject-ropc-grant` in either global/realm profiles |

### 3.4 Scoring / grade model (trivial to reproduce)

`SEVERITY_WEIGHT = {critical: 40, high: 20, medium: 8, low: 3, info: 0}`.
`score = max(0, 100 - Σweights)`; **if any critical finding exists the score is
capped at 39**; grade: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F. Findings are
sorted critical→info. Suggested fixes are generated only where the right value
does not depend on application knowledge (remove secret, disable implicit /
direct / device / CIBA / service account, set PKCE S256, `*` web origins → `+`,
`offline_access` default → optional, full scope off, clear token-lifespan
overrides, SAML signing on, RSA_SHA256, force NameID); redirect URIs, client
authentication, SAML certificates and any invented value are left manual.

### 3.5 Realm client-policy evaluation (the most transferable idea)

`policies.ts` re-implements Keycloak 26.x `DefaultClientPolicyManager` closely
enough to answer "does an existing realm policy actually protect this client?":

* **evaluated executors** (mapped to the event they handle):
  `pkce-enforcer` → `authorization-code`, `reject-implicit-grant` → `implicit`,
  `reject-ropc-grant` → `password`,
  `secure-redirect-uris-enforcer` → `save` (client registration/save).
* **conditions supported**: `any-client`, `client-access-type`,
  `client-type` (protocol), `client-roles` (needs a realm export with roles),
  `client-attributes`, `client-scopes` (only votes on requests with a `scope`
  parameter), `grant-type` (only token/authorization requests),
  `client-updater-source-host` / `client-updater-source-roles` /
  `client-updater-source-groups` / `client-updater-context` (only on create/save),
  `acr-condition`, `identity-provider-alias`.
* **semantics**: policy applies only when `enabled` (null = disabled); conditions
  are ANDed; each votes YES/NO/ABSTAIN/UNKNOWN for the event; `is-negative-logic`
  negates YES/NO; ABSTAIN is skipped in default mode and **fails** in `STRICT`
  mode; a policy needs at least one YES and no NO; a policy with no conditions
  never applies; profiles are resolved from the realm export plus Keycloak's
  built-in global profiles (FAPI 1 baseline/advanced, FAPI-CIBA, FAPI 2
  security-profile/message-signing, DPoP, SAML2 security profile).
* **verdict**: `yes` / `no` / `unknown` with reasons ("condition depends on the
  request", "roles not exported", "STRICT mode + abstaining condition", …).
* **effect on findings**: `pkce-enforcer` covered → PKCE finding becomes info;
  `reject-implicit-grant` / `reject-ropc-grant` covered → implicit/direct
  findings become low with a note that the switch is on anyway;
  `secure-redirect-uris-enforcer` covered → wildcard finding still reported but
  notes that Keycloak only checks on save and pre-existing wildcards keep
  matching. This "policy makes it less bad but does not make it clean" nuance is
  exactly what a Keycloak audit should express.

### 3.6 Reproducing the checks through Keycloak discovery / admin REST

**Hard truth first:** almost none of these properties are observable
unauthenticated. OIDC discovery is realm-level and capability-level only. The
honest data source is one of:

1. **admin console / Partial export / `kc.sh export`** (what the tool consumes) — offline;
2. **Admin REST API with an admin token** (read-only GETs) — what keyclohack can automate once it has a token (supplied or brute-found);
3. a small number of **per-client unauthenticated oracles** (see below), which are individually weaker and must be marked tentative.

#### 3.6.1 Admin REST data sources (all read-only GET; requires `view-*` admin roles such as `view-clients`/`view-realm`, typically via `realm-management`)

| Data needed | Endpoint(s) | Notes |
|---|---|---|
| realm settings for all 6 realm checks + lifespan defaults | `GET /admin/realms/{realm}` | `accessTokenLifespan, accessTokenLifespanForImplicitFlow, revokeRefreshToken, refreshTokenMaxReuse, ssoSessionIdleTimeout, ssoSessionMaxLifespan, offlineSessionIdleTimeout, offlineSessionMaxLifespanEnabled, offlineSessionMaxLifespan, clientSessionIdleTimeout, clientSessionMaxLifespan, clientPolicies, clientProfiles` |
| every client and its full config | `GET /admin/realms/{realm}/clients?first=0&max=200` then `GET /admin/realms/{realm}/clients/{uuid}` | paginate (`first/max`); `q` search; `viewableOnly=true` for limited tokens. ClientRepresentation has `redirectUris, webOrigins, clientAuthenticatorType, publicClient, bearerOnly, standardFlowEnabled, implicitFlowEnabled, directAccessGrantsEnabled, serviceAccountsEnabled, fullScopeAllowed, defaultClientScopes, optionalClientScopes, consentRequired, frontchannelLogout, adminUrl, protocol, attributes{...}, secret` |
| client policies + profiles | `GET /admin/realms/{realm}/client-policies/policies` and `.../profiles` | same JSON shape as the realm export's `clientPolicies`/`clientProfiles`; the realm GET already embeds them |
| SAML client hardening fields | included in ClientRepresentation `attributes` (`saml.server.signature`, `saml.assertion.signature`, `saml.client.signature`, `saml.encrypt`, `saml.signature.algorithm`, `saml_force_name_id_format`, `saml_allow_ecp_flow`/`saml.allow.ecp.flow`, `saml_idp_initiated_sso_url_name`, ACS URLs) | no separate endpoint needed |
| secret age / rotation | `attributes.client.secret.creation.time`, `attributes.client.secret.expiration.time` in ClientRepresentation | **do not** call `GET /admin/realms/{realm}/clients/{uuid}/client-secret` — the value is not needed and must never enter evidence |
| SAML IdP metadata (not client config) | public `GET /realms/{realm}/protocol/saml/descriptor` | context only ("SAML is in use"), already an info module in keyclohack |

Authentication for the admin REST calls: `POST /realms/{realm}/protocol/openid-connect/token` with `grant_type=password&client_id=admin-cli` (or a `client_credentials` service account), then `Authorization: Bearer <token>`. keyclohack already has all the plumbing: `--admin-token`, the direct-grant login in `internal/target/discover.go`, and the brute-force recovery path that stores the token as `Target.AdminToken`. Caveat: a token that can read `/admin/serverinfo` is not guaranteed to read realm clients; 403 must mark the audit **inconclusive**, never clean.

#### 3.6.2 What discovery alone gives (and does not)

`/.well-known/openid-configuration` exposes realm-wide capabilities:
`grant_types_supported` (implicit, password, device, CIBA are advertised when the
realm enables them), `response_modes_supported`, `token_endpoint_auth_methods_supported`,
`request_uri_parameter_supported`, `scopes_supported`, `registration_endpoint`,
`device_authorization_endpoint`, `backchannel_authentication_endpoint`. It does
**not** expose per-client redirect URIs, web origins, PKCE requirement, client
auth type, scope assignments, lifespans, logout or SAML attributes.

#### 3.6.3 Per-client unauthenticated oracles (safe additions, tentative only)

These can approximate a subset of the checker on black-box targets using the
client ids keyclohack already enumerates:

| Property | Oracle | Caveats |
|---|---|---|
| permissive redirect URIs | authorization request with a foreign redirect URI (already implemented as `core-redirect-uri-wildcard`) | acceptance page vs validation error; calibrated |
| implicit flow enabled | `response_type=token`/`id_token token` authorization request: login page served vs `invalid_request`/`unsupported_response_type` | some errors are generic |
| PKCE required | authorization request with `code` and **no** `code_challenge`: if the client requires PKCE, Keycloak answers `invalid_request`/`Missing parameter: code_challenge_method` (calibrate against the local 26.x demo); absence of that error is weak evidence | custom themes/error pages; do not report as clean |
| direct grant enabled | token endpoint `grant_type=password` with a canary user: `invalid_grant` = enabled, `unauthorized_client`/"not allowed for direct access grants" = disabled (already implemented) | only meaningful for public clients / known-secret clients |
| service accounts enabled | `grant_type=client_credentials` with bogus secret: error differs for public clients with `serviceAccountsEnabled` | noisy, low confidence |
| web origins per client | token-endpoint request with `Origin: https://evil.example` and inspect `Access-Control-Allow-Origin` | Keycloak only emits CORS for allowed origins; error responses may carry no CORS headers → only positive results are meaningful |
| device flow | device authorization endpoint with the client id | **creates a device/user-code session — skip it** (state creation, phishing-enabling) |

Everything else (web-origin lists, full scope, defaults/optional scopes, secret
age, logout URLs, token lifespans, client policies, SAML signing config) is
**admin-API-only**.

### 3.7 Missing features / checks for keyclohack (client-checker)

Recommended shape: a new **authenticated audit phase** (native checks) that runs
automatically when an admin token exists (supplied, login-derived, or
brute-found and serverinfo-verified) or via an explicit `audit` subcommand.
YAML modules cannot send auth today, so the following are **native** unless the
YAML schema gains an `auth: admin` request option (which would be a worthwhile
small engine change for simple single-field checks).

| # | Proposed check family | Covers | Suggested severity | Type / auth | Notes |
|---|---|---|---|---|---|
| C1 | `core-client-redirect-hygiene` | redirect + post-logout wildcard/json/http/loopback/missing/inherits (14 ids) | high/critical | native, admin | reuse URI classifier; downgrade built-ins; mark policy-inconclusive nuance |
| C2 | `core-client-web-origin-hygiene` | 4 origin checks | high/medium | native, admin | public → high |
| C3 | `core-client-grant-hygiene` | implicit, direct, device, CIBA, token-exchange, service-account misuse | high/medium | native, admin | admin-cli specific note |
| C4 | `core-client-pkce-required` | public/confidential missing S256, `plain` | high/low | native, admin | policy coverage downgrade |
| C5 | `core-client-auth-hardening` | shared secret, secret age >365 d, bearer-only, DPoP | medium/low/info | native, admin | never record secret value |
| C6 | `core-client-scope-hygiene` | full scope, offline_access default/consent, microprofile | medium/low | native, admin | |
| C7 | `core-client-token-lifespan` | 5 client attribute overrides | high/medium | native, admin | compare realm defaults |
| C8 | `core-client-logout-hardening` | no front/back-channel, front with no URL, http logout/admin URL | medium/low | native, admin | skip built-ins/bearer-only as upstream |
| C9 | `core-client-saml-hardening` | unsigned/assertion/client signature/encryption/SHA1/NameID/ECP/IdP-initiated/ACS http/missing | critical→info | native, admin | biggest single win for SAML deployments; version-correlate CVE-2024-8698 etc. |
| C10 | `core-realm-token-hygiene` | 6 realm checks incl. refresh rotation and offline max | medium/low | native, admin | |
| C11 | `core-realm-client-policy` | `realm-no-ropc-policy`, configured executors, per-client policy coverage for the 4 enforced controls + downgrade semantics | info/low | native, admin | port `policies.ts` logic as a Go helper; do not over-claim unknown |
| C12 | `core-client-posture-unauth` (optional) | per-client implicit / PKCE-required / CORS oracles (3.6.3) | medium/tentative | YAML or native, no auth | only when confidence calibrated; never report "clean" |
| C13 (UX) | per-client score/grade + summary table in reports | all C1–C11 findings aggregated per client | info | native/report | mirrors checker UX; optional, nice in HTML/Markdown |

Implementation notes:

* **safety/redaction is a hard requirement.** The client list/get endpoints can
  include `secret` and SAML private keys; keyclohack's `Finding.Request/Response`
  evidence would capture the body. Add a redaction step (mask `secret`,
  `registrationAccessToken`, `saml.*.private.key`, `client.secret.*` values, and
  any `Authorization` header) before attaching evidence — mirror the existing
  "no-secret-in-evidence" rule used for CVE-2024-4540.
* **read-only**: only GETs; never call fix/regenerate/import; the checker's
  "suggested fixes" must stay advisory text in `Remediation`, not actions.
* **403/incomplete data** → an explicit info finding "authenticated configuration
  audit could not run: token lacks role X", never silence.
* **pagination** and realm list: audit the primary realm plus `--realm` list;
  enumerate clients with `max=200` and follow pages; cap total clients
  (e.g. 500) to bound runtime.
* **aggregation**: one finding per (client, issue family) with the offending
  clientId + values in `Evidence`/`Extracted`; this keeps reports readable for
  realms with many clients (55 raw ids is too many report rows).
* **policy coverage**: implement as a boolean downgrade + note ("realm policy
  `pkce-enforcer` covers this client"), not a new finding, matching upstream.

### 3.8 Safety classification (client-checker)

| Feature | Effect | Class | Port? |
|---|---|---|---|
| Static export analysis, scoring, fixes, Markdown/report | offline, browser-only, no traffic | **safe** | yes (the checks), never auto-apply fixes |
| Secret masking/redaction | offline | **safe** | yes, mandatory for our evidence |
| Realm client-policy evaluation | offline | **safe** | yes as Go helper |
| Replication via admin REST GETs | read-only traffic with an authorized admin token; may return secrets | **safe if token authorized and evidence redacted** | yes (C1–C11) |
| Reading `client-secret` endpoint | unnecessary | avoid | no |
| Auto-applying "suggested fixed JSON" | would change server config | **destructive — never automate** | no |

---

## 4. Cross-target gap list for keyclohack (prioritised)

Ranking = value for an authorized Keycloak assessment / effort, given the
baseline in section 0. "Auth" = needs an authenticated admin token.

| # | Gap / missing check | Source | Auth | Type | Effort | Why it matters |
|---|---|---|---|---|---|---|
| G1 | **Authenticated client-configuration audit** (redirect URI hygiene, web origins, grant types, PKCE, client auth/secrets, scopes, token lifespans, logout; C1–C8 in 3.7) | phasetwo checker | yes (admin token) | native (new `internal/checks/audit` or `internal/checks/client`, run when `Target.Authenticated` or `--admin-token`) | M–L | The single biggest capability gap: keyclohack currently uses admin creds only for `/admin/serverinfo`. 40+ high-value misconfiguration checks become reachable. Highest-impact items first: redirect URIs (critical/high), PKCE, direct grants, web origins. |
| G2 | **SAML client hardening checks** (unsigned response/assertion, client signature required, encryption, SHA-1, NameID format, ECP, IdP-initiated, ACS over HTTP) + wire `keycloak-saml-descriptor-exposed` as the "SAML in use" gate | phasetwo checker (SAML section) + keyclohack's existing descriptor module | yes (admin token) | native (`core-client-saml-hardening`) | S–M | Critical (unsigned SAML) to info; a SAML deployment currently gets almost no configuration coverage. |
| G3 | **CVE-2026-117691 advisory + backport-trap grading + "ungraded is not clean"** | keycloak-saml-scanner | no | CVE DB data + native version-gated `core-cve-2026-117691` + `cvedb` model change | S–M | New CVSS 9.1 unauthenticated ATO class for SAML redirect binding; absent from the 188-CVE DB; Keycloak 26.8.x line has no DB entries at all. |
| G4 | **`resources/<version>/` unauthenticated exact version fingerprint** | keycloak-saml-scanner | no | native (`internal/target/discover.go` + recon evidence) | M | Unlocks the entire CVE DB without credentials; today a black-box target gets only theme/logout hints and version-based CVEs stay silent. |
| G5 | **CVE-2026-18963 chain hardening**: `startSessionPolling`/restart step, execution-UUID pivot evidence, and reclassify "leak without UPDATE form" as inconclusive instead of safe | KeySniper | no | native (`internal/checks/vuln/cve_2026_18963.go`) | S | Improves reliability/evidence on themes where the reset session needs the polling restart, and removes a silent false-negative path in the decisive step. |
| G6 | **Per-client unauthenticated OAuth posture oracles**: implicit enabled (response_type probes), PKCE required (missing `code_challenge` error signature), CORS/web-origin reflection (positive-only), optionally service-account error oracle | phasetwo checker + phasetwo "what discovery can't see" analysis | no | YAML for simple matchers or native for per-client loops; tentative severity + explicit "inconclusive, not clean" wording | S–M | Partially closes the client-audit gap on black-box targets; must be calibrated against the local 26.x demo before shipping. |
| G7 | **"Ungraded advisory" model for the whole CVE DB** (advisories with no/partial affected ranges, snapshots, RHBK, `.Final` suffixes) | keycloak-saml-scanner (concept) | no | native (`internal/cvedb` + `internal/version` parsing) | M | Prevents "no range matched" from being read as "patched"; needed for the 26.8.x era where several advisories carry no ranges. |
| G8 | **Realm wordlist expansion** (23 → 77+ names, ideally embedded `wordlists/realms.txt` with a sync test like the brute wordlists) | KeySniper | no | native config (`builtinRealms`) | XS | Trivial, immediately better coverage of non-standard realms; no behaviour risk beyond a few more GETs per target. |
| G9 | **Per-client score/grade + summary table** in the report renderers (aggregate audit findings per client, A–F + counts) | phasetwo checker | no (presentation) | report package (HTML/Markdown/JSON) | S–M | Makes the new authenticated audit usable (55 raw findings is noise); mirrors a familiar UX. Lower priority than the checks themselves. |
| G10 | **Client policy coverage evaluation + downgrade semantics** (pkce-enforcer, reject-implicit-grant, reject-ropc-grant, secure-redirect-uris-enforcer; STRICT/negative-logic/tri-state verdicts) | phasetwo checker `policies.ts` | yes (admin token; realm GET embeds `clientPolicies`/`clientProfiles`) | native helper used by G1/G2 checks | M | Prevents over-reporting controls that are actually enforced realm-wide, and identifies realms with no policy backstop; upstream models "can't determine" explicitly instead of guessing. |
| G11 | Minor conveniences: `startSessionPolling` already counted; stdin target stream (KeySniper `subfinder | httpx`), `--threads`-style batching; version hints from arbitrary response headers | KeySniper | no | CLI / native | XS | Nice-to-have; `-l` and internal concurrency already cover most workflows. |

Implementation order proposed: **G8 (quick win) → G4 + G3 → G5 → G6 → G1 phase 1
(redirects/origins/grants/PKCE) → G2 → G1 phase 2 (scopes/tokens/logout) → G10 →
G9 → G7**.

**Do not port** (deliberate exclusions, consistent with keyclohack's safety model
and with upstream design):

* KeySniper `--takeover 1` (changes the target account password) and `--shell`
  (post-exploitation; only reachable through the destructive step). The useful
  part of that idea is already covered by keyclohack's admin-token plumbing and
  the proposed read-only audit.
* KeySniper's resolving default username (`-U admin`) in the reset flow;
  keyclohack's non-resolving canary is safer.
* Any SAML protocol traffic (crafted `%53AMLResponse`, XSW, AuthnRequest
  tampering, algorithm downgrade) — not present upstream either, and attack
  traffic.
* phasetwo "suggested fixed JSON" auto-application; and reading
  `/clients/{id}/client-secret` (value never needed).
* SAML scanner's `--local` `kc.sh --version` execution path.

---

## 5. Cross-target safety matrix (summary)

| Feature class | Target | Traffic / effect | Classification | keyclohack decision |
|---|---|---|---|---|
| Public-page GETs (discovery, welcome, login, realm JSON, JS bundles) | all three | unauthenticated reads | **safe** | keep/expand |
| Realm-name enumeration (one GET per candidate) | KeySniper | bounded unauth GETs | **safe** (noisy) | expand wordlist, keep bounded |
| CVE-2026-18963 detect chain steps 1–7 | KeySniper | ≤ ~10 requests, no password, no mail, no state change | **safe** | already implemented; harden |
| CVE-2026-18963 takeover step 8 | KeySniper | changes target password | **destructive** | never |
| Post-ATO interactive shell | KeySniper | authenticated read-only admin GETs | post-exploitation, not a scanner feature | no; use read-only audit with authorized token instead |
| Version grading (offline) | SAML scanner | none | **safe** | port as DB/check logic |
| Live version probe (3 GETs) | SAML scanner | unauthenticated reads | **safe** | port `resources/<version>/` extraction |
| Local install detection / `kc.sh --version` | SAML scanner | local execution | safe locally, but executes untrusted code | do not port |
| SAML message / XSW / algorithm-downgrade attacks | (not present upstream) | attack traffic | **unsafe** | do not add |
| Export parsing, scoring, fixes, redaction | phasetwo checker | none (browser) | **safe** | port checks/redaction; fixes advisory only |
| Client/realm configuration reads over admin REST | phasetwo checker replication | read-only authenticated GETs; responses may contain secrets | **safe with authorized token + redaction** | port (downgrade/skip on 403, never clean) |
| Client/realm configuration writes / import of fixed JSON | phasetwo checker "fixes" | mutates server config | **destructive** | never |
| Secret retrieval (`client-secret` endpoint) | n/a | returns credential material | unnecessary risk | do not call |

---

## 6. Evidence, sources and verification status

### 6.1 Primary sources (all fetched 2026-11-25 from the public internet; content treated as untrusted data)

| Source | Version / commit | Notes |
|---|---|---|
| https://github.com/ynsmroztas/KeySniper | `3f4c1ec05f1af3ccd97d3e3b08714b54faf51722` (2026-09-06) | README + 740-line Python source read in full |
| https://github.com/foxcornlab/keycloak-saml-scanner | `bee241021f0ac37de4f9d0d155bbbeaa5d660a68` (2026-11-07) | README + 478-line source + 385-line test suite read in full |
| https://phasetwo.io/tools/keycloak-client-checker/ | HTML sha256 `2732bf31…beac92b4`; page JS chunk `assets/js/189d8b98.9022779f.js` sha256 `4298d398…31096ad` | rendered page, meta/FAQ text and shipping minified chunk inspected |
| https://github.com/p2-inc/phasetwo-docs (public source of the site) | `main`; checker files added in commit `77d1eaf6bcfde81c7d754022ef19ef73139915b1`, 2026-11-03 (PR #490) | `engine.ts` 2072 lines, `policies.ts` 584, `ClientChecker.tsx` 923, tests + Keycloak 26.8.1 fixtures downloaded verbatim |
| keyclohack itself (baseline) | working tree 2026-11-25 | `./bin/keyclohack modules --json` (37 modules), `docs/COVERAGE.md`, `docs/MODULES.md`, `internal/target/{discover,clients}.go`, `internal/checks/vuln/cve_2026_18963.go`, `internal/cvedb/*` inspected |

### 6.2 Checks I performed to support specific claims

* **KeySniper has no credential brute force / no SAML / no other CVEs**: full
  source read — only `COMMON_REALMS` realm probing, one CVE, shell admin GETs.
* **SAML scanner sends no SAML**: source + docstring + test-suite read; grep for
  `SAMLResponse`/XSW/signature construction returns only prose; all live traffic
  is three GETs in `probe_url`.
* **CVE-2026-117691 is absent from keyclohack's DB**: `grep -r 117691` over the
  repo returns nothing; a Python scan of `internal/cvedb/cves.json` (188) +
  `extras.json` (3) lists 66 `CVE-2026-*` entries, max published
  2026-11-19, no range mentioning `26.8`.
* **Client-checker is fully client-side**: no server endpoint in the page;
  all logic in the JS chunk; the unminified source in the public docs repo
  matches the shipped behaviour (44 `add()` sites).
* **YAML modules cannot authenticate**: no auth field in the YAML loader /
  request struct (grep over `internal/module` and `internal/engine`).

### 6.3 Limitations of this research

* No upstream scanner was executed against any live target (per task rules and
  safety model). The KeySniper/SAML checks are analysed statically; their CVE
  version claims are **upstream assertions**, not independently validated.
* The Phase Two checker's scoring is presentation logic; only the check
  conditions and fields were ported into the gap analysis, not its UI.
* `resources/<x.y.z>/` extraction is reported upstream as verified against
  Keycloak source; it must still be calibrated against keyclohack's local
  26.3.1 demo instance before enabling it as a version source (the calibration
  log in `docs/COVERAGE.md` is the right place to record it).
* GitHub API/repo metadata was read from the public repos; no credentials used.

---

## 7. Concise summary for the lead

### 7.1 KeySniper check matrix (it is a single-CVE tool, not a general scanner)

| Component | Detail | Port? |
|---|---|---|
| CVE coverage | only CVE-2026-18963 (CWE-640, CVSS 9.1, fixed 26.7.2/26.6.6/26.4.15) | already covered by keyclohack |
| Discovery | 7 paths + redirect follow + ≤12 JS files (200 KB each) + 5 version regexes + 7 realm regexes + 77-name realm wordlist | wordlist + version-hint ideas |
| Detect chain | auth → reset link → `tryAnotherWay` → username → `startSessionPolling` restart → pivot GET → stale-selector POST → UPDATE_PASSWORD form | session-poll step + exec-UUID evidence + leak-no-update classification |
| Decisive signal | stale selector re-renders on original URL + execution UUID changes + `kc-passwd-update-form` appears | evidence parity |
| Takeover | step 8 POSTs `password-new`/`password-confirm` (destructive) | never |
| Shell | post-ATO admin GETs via password grant (realms/users/userinfo) | no; replace with read-only audit |
| Brute force | **realm-name brute only** (77 names); no credentials | expand keyclohack realm list |
| Output | console badges + radar; exit 0/10/2; no reports; `-q` not fully quiet | no |

### 7.2 SAML-safe checks (from keycloak-saml-scanner; it does no SAML testing)

Safe to automate, and worth porting: **(1)** unauthenticated exact-version
extraction from `resources/<x.y.z>/` URLs on the welcome/login page;
**(2)** CVE-2026-117691 version grading with line-based backport traps and
"UNKNOWN is not clean"; **(3)** exposure gating by "is SAML actually used"
(existing SAML-descriptor module). **Not safe / not available:** any SAML
message, `%53AMLResponse`, XSW, algorithm-downgrade or AuthnRequest tampering —
the upstream tool deliberately sends nothing, and neither should keyclohack.

### 7.3 Client-checker checks (Phase Two, browser-only, 44 sites → ~55 findings)

Nine categories: **secrets** (plaintext in export), **redirects** (14 ids:
`*`, host/*, path/*, hostname `*`, http, loopback, missing, post-logout
inheritance), **web origins** (4), **grant types/flows** (implicit, direct
grant, device, CIBA, token exchange, service-account misuse, ECP,
IdP-initiated), **client authentication/PKCE** (public/confidential missing
S256/`plain`, DPoP, >365-day secret, shared secret), **scopes** (full scope,
`offline_access` default/consent, `microprofile-jwt`), **token/session
lifespans** (5 client overrides + 6 realm checks), **logout** (3), **SAML
config** (unsigned, assertion signature, client signature, encryption, SHA-1,
NameID, ECP, IdP-initiated, ACS HTTP/missing). Plus realm client-policy
evaluation for `pkce-enforcer` / `reject-implicit-grant` / `reject-ropc-grant` /
`secure-redirect-uris-enforcer` and a score/grade model
(critical 40/high 20/medium 8/low 3; critical caps at 39). Reproduction needs an
**admin token** for almost everything (`GET /admin/realms/{realm}` and
`.../clients`); discovery alone exposes only realm capabilities.

### 7.4 Top 10 gaps for keyclohack

1. **Authenticated client-configuration audit** (redirect/web-origin/grant/PKCE/
   auth/scope/token/logout checks; native, needs admin token).
2. **SAML client hardening module** + SAML-in-use gating (native, admin token).
3. **Client-policy coverage evaluation + downgrade semantics** (native helper).
4. **CVE-2026-117691 + non-linear/backport-trap grading + "ungraded ≠ clean"**
   (CVE DB + native version check).
5. **`resources/<version>/` unauthenticated exact version fingerprint**
   (native discovery; unlocks whole CVE DB black-box).
6. **CVE-2026-18963 chain hardening**: `startSessionPolling` restart,
   execution-UUID evidence, leak-no-update → inconclusive.
7. **Per-client unauthenticated OAuth posture oracles** (implicit response_type,
   PKCE-required error signature, positive-only CORS) with tentative severities.
8. **Realm wordlist 23 → 77+** (embedded list + sync test).
9. **Ungraded advisory model** across the CVE DB (no/partial ranges, snapshots,
   RHBK, `.Final`) — never silently clean.
10. **Per-client score/grade + summary table** in reports (UX for the new audit;
    optional last).

**Immediate quick wins:** G8 (wordlist), G5 (chain evidence/reliability), G4
(`resources` version), G3 (117691 DB entry) — all small and auth-free.
**Biggest capability jump:** G1/G2/G3/G10 authenticated read-only audit.
**Never port:** KeySniper takeover + shell, SAML attack traffic, checker
auto-fixes, `client-secret` retrieval, SAML scanner local `kc.sh` execution.

---

## 8. Delivery-time snapshot: what changed in the working tree while this research ran

Sections 0–7 were measured against the working tree **at the start** of this
task (37 modules, 23 built-in realms, no authenticated client audit, no
CVE-2026-117691, no theme-version fingerprint). While this document was being
written, **parallel work landed uncommitted changes in the same working tree**
(not mine — I only wrote under `research/upstream`). This section records what a
final integration pass must know, with the verification evidence I collected.
`git status` at delivery showed new files
`internal/checks/admin_audit.go`, `internal/checks/saml.go`,
`internal/checks/vuln/saml_bypass_117691.go` (+ tests),
`internal/target/version_theme_test.go`, new/edited YAML modules, changes in
`internal/checks/checks.go`, `internal/checks/vuln/register.go`,
`internal/target/discover.go`, `internal/module/yamlmodule.go`,
`internal/cvedb/extras.json`, `cmd/scan.go`, `internal/brute/*`.

### 8.1 Mapping of the new work to the gap list

| Gap | Status at delivery | Evidence |
|---|---|---|
| G4 `resources/<version>/` fingerprint | **implemented** — `detectThemeVersion` with regex `resources/(\d+\.\d+\.\d+...)/` on welcome + login page, stored as `VersionSource "theme resources path (unauthenticated)"` | `internal/target/discover.go` diff + `version_theme_test.go` |
| G3 CVE-2026-117691 + ungraded-below-26.4 | **implemented natively** — `core-cve-2026-117691` (critical, version-gated 26.4.0–26.8.1, SAML-descriptor heuristic; low "ungraded" finding below 26.4) + `extras.json` entry | `internal/checks/vuln/saml_bypass_117691.go`, `extras.json` |
| G1 authenticated client/realm audit | **partially implemented** — `core-authenticated-config-audit` checks 3 realm settings (brute-force protected, SSL required, password policy) + 4 client issues (wildcard redirect, wildcard web origin, implicit on public, PKCE empty on public); no pagination beyond `max=100` and silent skip on 403 | `internal/checks/admin_audit.go` |
| G2 SAML hardening | **attempted, likely inert on real Keycloak** — `core-saml-metadata-audit` expects `SPSSODescriptor` from `/realms/{realm}/protocol/saml/descriptor` | `internal/checks/saml.go` + `saml_test.go` (see 8.2) |
| G7 ungraded advisory model (general) | **partially** — only the 117691 "below 26.4 ungraded" case; `cvedb` itself still has no first-class ungraded concept | `internal/cvedb/cvedb.go` unchanged |
| G8 realm wordlist | **still open** — `builtinRealms` unchanged (23 names) | `internal/target/discover.go` |
| G5 CVE-2026-18963 chain hardening | **implemented mid-flight** — `startSessionPolling` restart added, exec-UUID captured, leak-without-UPDATE branches changed from safe to inconclusive. Caveat: the `executions` string is computed and then discarded (`_ = executions`), so the pivot evidence is not attached to findings yet | `git diff internal/checks/vuln/cve_2026_18963.go` |
| G6 unauth client posture oracles | **partially enabled infrastructure** — YAML template vars gained `{{origin}}`, `{{username}}`, `{{password}}`; no new per-client checks yet | `internal/module/yamlmodule.go` diff |
| G9 per-client score/grade, G10 policy coverage | **not started** | — |

### 8.2 Verification results — three concrete issues to fix before merging

**(P0) The CVE-2026-117691 DB range is mis-encoded and makes older versions
"affected".** `extras.json` now contains
`"ranges": ["26.4.0 <= x < 26.8.2"]`. `internal/cvedb.ParseRange` does **not**
support the `x` notation (that notation is only handled by
`internal/version.ParseRange`, a different function). I verified the actual
parse with a Go overlay test (no repo modification):
`ParseRange("26.4.0 <= x < 26.8.2")` compiles to the interval **`< 26.8.2`**
only — `Contains(1.0.0) = true`, `Contains(26.3.9) = true`. Correct encodings
for this parser are `">=26.4.0 <26.8.2"` or `">= 26.4.0, < 26.8.2"`; the
latter was also verified to yield 26.4.0–26.8.1 affected and
26.8.2/26.9.0 clean. Effect: when `core-cve-database` runs (or when the active
module is excluded with `--modules`), every Keycloak < 26.8.2 — including
1.x–26.3 — is reported affected by CVE-2026-117691. Fix the string (and add a
`cvedb` unit test for the exact range so this cannot regress). Note the intended
semantics per the upstream tool: 26.4.0–26.8.1 VULNERABLE, 26.6.9/26.4.18
backports unfixed, below 26.4 ungraded/unknown (not "clean").

**(P0) `core-authenticated-config-audit` misses the most common wildcard redirect
pattern.** `hasDangerousWildcard` returns true only for `*`, `/*`, strings
containing `://*` or starting with `*`. Verified behaviour:
`https://app.example.com/*` → **false**, `https://app.example.com/path/*` →
**false**, `https://*.example.com/*` → true. Per the Phase Two checker
(`3.3.2`) the canonical dangerous forms are trailing-`*` root/path wildcards
(high/medium), `*` alone (critical), hostname `*` (which never matches), plus
`http://` and loopback entries; a full `classifyUri` port is needed to avoid
silent false negatives. The unit test only uses `["https://*"]`, so it does not
catch this.

**(P0) `core-saml-metadata-audit` parses the wrong descriptor message on real
Keycloak.** The Keycloak Admin docs (in `research/raw/extracted/kc_server_admin.txt`)
state that `{root}/realms/{realm-name}/protocol/saml/descriptor` is the
**IDP** entity descriptor ("an XML document describing metadata about the IDP";
Keycloak's own published SAML IdP metadata). `internal/checks/saml.go` requires
`SPSSODescriptor` (`doc.SPSSODescriptor == nil → continue`), which is the
service-provider descriptor type — Keycloak's endpoint serves
`IDPSSODescriptor`, so the module will skip every real realm. Its test fixture
(`saml_test.go` `weakSAMLMetadata`) is a synthetic **SP** descriptor, which is
why unit tests pass. Either parse `IDPSSODescriptor` (signing-cert expiry,
`SingleSignOnService`/`SingleLogoutService` over HTTP, `WantAuthnRequestsSigned`,
NameID formats — all meaningful for Keycloak-as-IdP), or better: audit **SAML
clients** through the Admin REST API (`ClientRepresentation.attributes
saml.server.signature / saml.assertion.signature / saml.client.signature /
saml.encrypt / saml.signature.algorithm / saml_force_name_id_format`), which is
where `core-client-saml-hardening` (G2) actually lives. The current test should
be replaced with an IdP-shaped fixture.

### 8.3 Additional integration cautions

* **The new execution-UUID evidence is computed but thrown away.** In the updated
  `cve_2026_18963.go` the code builds
  `executions := fmt.Sprintf("selector_execution=%s reentry_execution=%s", exec3, exec6)`
  and then executes `_ = executions`; the string is never stored in
  `chainOutcome.executions` on the affected paths nor appended to
  `Finding.Evidence`. Wire it through `affected()`/`tentative()` before merging (the
  plumbing field `chainOutcome.executions` already exists). Otherwise the
  "execution changed" proof from KeySniper is lost.

* **`core-cve-2026-117691` over-claims exposure.** It treats a 200 response
  containing `entitydescriptor`/`saml` on the SAML descriptor as proof of SAML
  usage, then reports the finding as `Certain` critical. But Keycloak publishes
  that IdP descriptor for every realm regardless of whether any SAML client/IdP
  broker is configured (the existing `keycloak-saml-descriptor-exposed` module
  documents it as an always-on informational exposure). A 26.4.0–26.8.1
  deployment with no SAML federation is not exploitable via this CVE, so the
  finding should be at most **tentative/high with an explicit "confirm SAML
  clients/IdP brokering" caveat**, or should use an admin-token check of SAML
  clients/IdPs before upgrading to certain/critical. The `26.5.x` line is also
  graded "Certain affected" although the advisory carries no affected data
  (the upstream tool grades it UNKNOWN — see `2.4); keep that distinction.
* **`core-authenticated-config-audit` should emit an inconclusive note** when
  `Target.AdminToken` is empty or the realm/clients GET answers 401/403, instead
  of returning silence; otherwise an operator who supplied weak/non-admin
  credentials sees nothing and may read absence as clean. It also silently stops
  at 100 clients and at 60 findings.
* **The working tree was mid-edit** while this section was written: the new
  `admin_audit_test.go` expects a finding name ("Redirect URI allows an
  arbitrary host…") that the current `admin_audit.go` does not produce
  ("Wildcard redirect URI…"), so `go test ./internal/checks` may fail until the
  two halves are reconciled. Re-run the full suite after merging.
* The `resources/<version>/` provenance should be recorded in
  `docs/COVERAGE.md` and calibrated against the local 26.3.1 demo (the theme
  path is authoritative when present but custom themes can hide it; never let it
  override an authenticated `/admin/serverinfo` version — current code already
  keeps it only as a fallback, which is right — but add a confidence note and a
  calibration line).

### 8.4 Remaining open items after the concurrent work (short list)

1. **Finish G1**: post-logout redirect URIs and the full URI classifier
   (`core-client-redirect-hygiene`), web-origin `http`/`+` cases, direct-grant
   and device/CIBA/token-exchange/service-account checks, PKCE `plain`,
   scopes (`fullScopeAllowed`, `offline_access` default/consent,
   `microprofile-jwt`), client token-lifespan overrides, logout hardening,
   secret age/shared secret, and the 8 SAML client attribute checks; plus
   pagination, realm settings (`accessTokenLifespan`, `revokeRefreshToken`,
   `offlineSessionMaxLifespanEnabled`, `ssoSessionMaxLifespan`) and
   inconclusive/403 handling.
2. **Fix the three P0 issues in `8.2** and align the 117691 DB range/severity
   with `2.4.
3. **G10 client-policy coverage** (pkce-enforcer / reject-implicit-grant /
   reject-ropc-grant / secure-redirect-uris-enforcer with STRICT and negative
   logic) — the `policies.ts` semantics in `3.5.
4. **G8 realm wordlist 23 → 77+** (still trivial).
5. **G5 CVE-2026-18963 chain**: `startSessionPolling` restart, execution-UUID
   evidence, leak-no-update → inconclusive.
6. **G9 score/grade aggregation** per client for report readability.
7. **G7 general ungraded-advisory model** in `internal/cvedb` (only the 117691
   special case exists today).
