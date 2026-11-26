# keyclohack

**Modular Keycloak security scanner written in Go — wpscan / nuclei style.**

keyclohack discovers a Keycloak deployment, fingerprints its version, tests it for known
CVEs and dangerous default configurations, optionally brute-forces weak credentials, and
produces console, JSON, Markdown, HTML and SARIF reports.

Checks are **modules**: native Go modules for multi-step exploit-like verification, and
nuclei-style **YAML modules** that can be added without rebuilding the binary. When a new
Keycloak CVE appears you can drop a YAML file into a module directory (or refresh the
embedded CVE database) instead of changing the scanner.

> Usage is restricted to systems you are authorized to test. See [Legal](#legal).

---

## Highlights

- **Modular by design** — 119 built-in checks (102 native, 17 YAML), YAML modules loaded at startup, additional
  module directories at runtime, plus an embedded CVE advisory database you can refresh
  with one script.
- **Real CVE verification where it is safe** — e.g. CVE-2026-18963 (unauthenticated
  account takeover in Keycloak 26.x) is verified with the public PoC's non-destructive
  `--check` chain: no email is sent, no password is set, no account is touched.
- **Version-based CVE audit** — fingerprints the exact version (via authenticated
  `/admin/serverinfo`, admin credentials or brute-forced credentials) and correlates it
  against **362 Keycloak/dependency advisories** (GHSA/OSV + public CVE research), including CVE-2026-117691 and CVE-2026-11800, with zero exploit traffic.
- **CVE coverage matrix** — 382 publicly known Keycloak CVEs with min/max affected versions, category, severity, DB/module coverage, access requirements, public-PoC status and a Can exploit column/filter (ready/check/poc/version/none), enriched from CISA Vulnrichment SSVC/KEV data; filterable HTML, Markdown, CSV and JSON under reports/.
- **Per-CVE playbook corpus** — one playbooks/<CVE>/ folder per matrix CVE with a stable YAML playbook, Docker vulnerable/patched versions, access requirements, setup, safe detection command and expected result; 309/382 have a reproducible Keycloak lab and 73 component-only rows are explicitly non-reproducible. Static coverage report plus a safe local Docker harness are included.
- **kcwarden configuration audit** — all 53 kcwarden auditors and 8 monitors reimplemented in Go: client/realm/IDP/scope hardening, custom monitors, auditor allowlists, download/audit/review CLI, live `kcw-*` modules with a shared realm-export fetch. See [docs/KCWARDEN.md](docs/KCWARDEN.md).
- **OAuth/OIDC attack surface** — discovery capability matrix (grants, response types/modes, PKCE methods, client auth methods, DCR/PAR/device/CIBA), authorization-endpoint client enumeration, active `redirect_uri` bypass matrix, token-endpoint CORS, and absolute-form request-line proxy SSRF with local-canary confirmation. See [docs/OAUTH-OIDC-SSRF.md](docs/OAUTH-OIDC-SSRF.md).
- **Article-driven hardening checks** — host-header poisoning of password-reset forms, CVE-2024-11736 admin-URL placeholder audit, Java4Shell (CVE-2026-114938) runtime detection, source-map exposure, HTTP/session-cookie security, verbose error/stack-trace exposure, reverse-proxy forwarded-header injection, stricter security-header values and default-credential brute support. 26 articles tracked in [docs/ARTICLES-COVERAGE.md](docs/ARTICLES-COVERAGE.md).
- **SecLists path surface** — embedded 25-line Keycloak identity/access-management dictionary (`core-seclists-keycloak-paths`), realm-aware admin/OIDC/SAML path probing and unauthenticated JSON admin exposure detection. See [docs/SECLISTS.md](docs/SECLISTS.md).
- **Built-in credential brute force** — small, rate-limited, opt-in; direct-grant modes plus
  the standard **browser login form** flow (`--brute-mode browser`), including pending-required-action
  credentials that Keycloak verifies but does not exchange for tokens. Recovers weak admin
  credentials and unlocks authenticated checks.
- **Authenticated configuration audit** — when an admin token is available (supplied or
  brute-forced), reads the Admin REST API and audits realm/client hardening: redirect URI
  and web-origin hygiene, implicit/ROPC/device/CIBA/token-exchange grants, PKCE, scopes,
  logout and SAML signature settings, with realm client-policy coverage used to downgrade
  already-enforced checks. JWT/key checks include realm default signing algorithm, active
  key size/expiry, token/session lifetimes, refresh-token rotation and unpinned
  JWT-authorization-grant IdP assertions (CVE-2026-11800). A separate read-only
  **admin advisory audit** covers DCR policy/claim-forging mapper allowlists,
  SAML broker signature/link-only settings, CIBA/PAR/conditional-OTP exposure,
  Organizations and FGAPv2 context without creating clients or forging assertions.
- **JWT, OIDC and JWKS auditing** — discovery metadata (issuer, PKCE, implicit flow,
  unsafe signing advertisements, plaintext endpoints, request_uri/issuer-response
  hardening), public JWKS key hygiene (oct/private material, weak RSA, expired certs,
  missing/duplicate kid) and a read-only **JWT signature self-test** with the scanner's
  own token (alg=none and public-key-HS256 algorithm confusion). Debugged bug-bounty-style
  leaks such as admin-console-config client secrets are covered by a critical YAML module.
- **Keycloak-aware discovery** — context path (`/auth` or root), reverse-proxy prefixes
  (e.g. `/keycloak/auth`), realms, OIDC clients (including SPA client ids extracted from
  the front-end bundle), endpoints, UI theme/version fingerprints, login settings and
  edge/WAF presence.
- **Recon mode** — `keyclohack discover` prints a fast, readable matrix of realms, clients,
  endpoints, registration/reset/account-console status, front-end Keycloak adapter config,
  login page title/theme/social providers and version hints, with JSON output for automation.
- **Front-end integration discovery** — the scanner parses SPA bundles for Keycloak adapter
  configuration (`{url, realm, clientId}`, `VITE_KEYCLOAK_*`, `auth-server-url`, issuer
  strings) and feeds the discovered application realm/client back into enumeration. A tenant
  realm that exists only in a hardcoded SPA config is therefore found automatically.
- **Pentest-grade reports** — colored console output, machine-readable JSON, Markdown,
  self-contained HTML, SARIF 2.1.0, plus Burp Suite XML and OWASP ZAP JSON export;
  reviewed findings can be suppressed with a YAML allowlist.
- **Offline component/SBOM scanner** — the components command maps Maven/Gradle
  dependency trees, lockfiles, JAR manifests, CycloneDX SBOMs and Keycloak Operator
  manifests to bundled dependency/component CVEs without sending network traffic.
- **Engagement guardrails** — `--scope-file` allow/deny scope with redirect enforcement; `--baseline`/`--fail-on-new` produce NEW/FIXED/EXISTING/CHANGED diffs; `--allowlist` suppresses reviewed findings; `--show-secrets` is opt-in because Authorization/Cookie/password/token values are redacted from reports by default.
- **Low-privilege authorization differential** — `--user-token` runs read-only admin-endpoint checks with a normal user token; admin config audit and read-only advisory config checks cover DCR, SAML brokers, CIBA/OTP, Organizations and FGAP.
- **OAuth/SAML application depth** — OIDC authorization-code/PKCE, device, CIBA, PAR, token-exchange and DPoP primitives plus a read-only OAuth flow-hardening module; SAML broker/client hardening checks cover metadata, signatures, certificates, ACS/audience, HTTP endpoints and link-only/IdP-initiated context without forging assertions.
- **Upstream freshness** — a weekly GHSA/OSV drift workflow and offline CVE-data sanity audit fail CI when the embedded matrix falls behind upstream advisories.
- **Safe by default** — no destructive checks, unsafe modules are opt-in (`--unsafe`),
  SSRF canaries are opt-in (`--oob-url`), brute force is off unless requested.

## Quick start

Build from source (Go 1.24+):

~~~bash
git clone https://github.com/hakanyavuz/keyclohack.git
cd keyclohack
make build            # -> bin/keyclohack
./bin/keyclohack --help
~~~

Scan a Keycloak instance:

~~~bash
# Quick recon: realms, clients, endpoints, version hints (no vulnerability modules)
keyclohack discover -u https://sso.example.com --json

# Discovery + misconfiguration + CVE checks (no credentials needed)
keyclohack scan -u https://sso.example.com

# Engagement scope + baseline/retest diff
keyclohack scan -u https://sso.example.com --scope-file engagement-scope.yaml
keyclohack scan -u https://sso.example.com --baseline reports/previous.json --fail-on-new

# Full run: brute force first, then all checks and reports in every format
keyclohack scan -u https://sso.example.com \
  --brute \
  --show-evidence \
  --format console,json,markdown,html,sarif \
  --output reports/

# Authenticated scan (exact version + authenticated checks)
keyclohack scan -u https://sso.example.com --admin-user admin --admin-password 'S3cret!'

# CI-friendly: fail the build when high/critical findings exist
keyclohack scan -u https://sso.example.com --format json,sarif --fail-on high

# kcwarden-compatible offline workflow
keyclohack download -u https://sso.example.com -r master \
  --user admin --password 'S3cret!' --include-users -o realm.json
keyclohack audit realm.json --kcwarden-config kcwarden.yaml \
  --format console --min-severity medium --fail-on-findings
keyclohack review realm.json
~~~

### Try it locally

A throwaway vulnerable Keycloak is included for demos:

~~~bash
docker compose -f docker-compose.demo.yml up -d
./scripts/demo.sh     # waits, creates an intentionally vulnerable realm, scans it
~~~

The demo creates realm `demo` with open registration and weak test users, then scans
`http://127.0.0.1:8090` with brute force enabled and writes reports to `reports/demo/`.
Only ever run it against the local container.

## Installation

~~~bash
go install github.com/hakanyavuz/keyclohack@latest   # once published
# or
make build && sudo install -m 0755 bin/keyclohack /usr/local/bin/keyclohack
~~~

Version metadata can be injected at build time:

~~~bash
make build VERSION=v1.0.0
~~~

## Usage

### `keyclohack discover` (alias: `recon`, `enum`)

A fast, read-only reconnaissance view of the deployment: discovered realms, OIDC clients
(public/confidential and whether they allow the password grant), issuer/endpoint URLs,
version fingerprints and UI themes, registration / forgot-password / account-console /
admin-console status, and edge/WAF presence. No vulnerability modules run.

~~~bash
keyclohack discover -u https://sso.example.com
keyclohack discover -u https://app.example.com --json
keyclohack discover --discovery-url https://app.example.com/keycloak/auth/realms/main
keyclohack discover -u https://sso.example.com --output recon.json
~~~

Example output (abridged):

~~~text
  Base URL       https://app.example.com/keycloak/auth
  Context path   /keycloak/auth
  Primary realm  maistro
  Version        not disclosed unauthenticated
  Version hints  admin console uses the keycloak.v2 theme (consistent with >=19)
  Edge WAF       ACTIVE - exploit-like probes blocked (403)
  Front-end config realm=dataplatrealm clientId=dataplatclient url=https://.../keycloak/auth
  Login page     "Data Plateau" (dap)
  External IdP   none detected
  UI themes      login=keycloak account=keycloak.v2 admin=keycloak.v2

  REALM    REGISTRATION  FORGOT PW  ACCOUNT CONSOLE  ADMIN CONSOLE  CLIENTS
  maistro  disabled      enabled    enabled          reachable      7

  REALM    CLIENT ID     DIRECT GRANT  TYPE          NOTE
  maistro  admin-cli     YES           public        ...
  maistro  maistro_ui    YES           public        ...
~~~

Client ids are harvested from built-ins, wordlists, the login redirect, and the SPA
bundle itself (`VITE_KEYCLOAK_CLIENT` / `KEYCLOAK_REALM` / `KEYCLOAK_ENDPOINT` style
configuration), then verified through the token endpoint's authorization-code oracle.
Use `--client-id` / `--client-wordlist` to add candidates manually.

### keyclohack cve

Run one CVE against a target without producing a full report. The command selects
the dedicated active/config check if one exists; otherwise it falls back to
version-based core-cve-database correlation.

~~~bash
keyclohack cve CVE-2023-0105 -u http://127.0.0.1:8090
keyclohack cve CVE-2026-18963 -u https://sso.example.com --json
keyclohack cve CVE-2026-114938 -u https://sso.example.com --admin-user admin --admin-password admin
~~~

Output includes CVE name/title, target version, affected range, active-check status
and findings. PoC/source URLs are intentionally not printed. Exit codes: 0 =
affected/finding, 2 = target not affected, 3 = version unknown/unresolved. No
destructive exploit is performed; CVE-2026-18963 is verified with its safe check
only.

### keyclohack scan

| Flag | Description |
|---|---|
| `-u, --url` | Target Keycloak URL (host or full URL; `/auth` context path auto-detected) |
| `--discovery-url` | Explicit Keycloak OIDC issuer or `.well-known/openid-configuration` URL (use when scanning an app front-end) |
| `--config` | Load a YAML configuration file (flags override its values) |
| `--urls` / `-l, --list` | Additional targets or a file with one URL per line |
| `--realm` | Realm(s) to test; default: discovered realms, primary is `master` or the issuer realm |
| `--realm-wordlist`, `--client-wordlist`, `--client-id` | Extra names/ids for realm and client enumeration |
| `-m, --modules` / `--exclude-modules` | Run a subset by module id/glob |
| `--tags` / `--exclude-tags` | Filter modules by tag (`cve`, `misconfig`, `auth`, `recon`, `bruteforce`, ...) |
| `--severity` | Only run modules / report findings with these severities |
| `--modules-dir` | Load custom YAML modules from a directory (repeatable) |
| `--no-embedded-modules` | Load only custom modules, skipping the embedded YAML set |
| `--unsafe` | Allow modules that may change state (none needed for normal scanning) |
| `-c, --concurrency` | Parallel module workers (default 8) |
| `--timeout`, `--retries`, `--rate-limit`, `--cache-ttl`, `--max-redirects`, `--no-follow-redirects` | HTTP behaviour |
| `--user-agent` | Custom User-Agent |
| `-k, --insecure`, `--proxy`, `-H, --header` | TLS/proxy/header options |
| `--admin-user`, `--admin-password`, `--admin-token`, `--admin-client-id` | Authenticated scanning |
| `--kcwarden-config` | kcwarden-compatible YAML config (auditor allowlists + monitors) for the live audit |
| `--kcwarden-ignore-disabled-clients` | Skip disabled clients in the live kcwarden audit |
| `--oob-url` | Your out-of-band interaction URL for blind SSRF confirmation |
| `--brute` + brute flags | Enable credential brute force (see below) |
| `-o, --output` | Report directory (default `reports`) |
| `--format` | `console,json,csv,markdown,html,sarif` |
| `--show-evidence` | Include HTTP request/response evidence in console output |
| `--show-info` | Include Info findings in the terminal console (hidden by default; report files always include them) |
| `--self` | Opt-in: use an enabled self-registration form to create one temporary user, obtain its token and audit user-level access (state-changing; generated credentials are redacted by default; use --show-secrets to reveal them) |
| `--fail-on` | Exit code 2 if findings at/above this severity exist |
| `--progress` | Live progress output: `auto` (TTY only), `always`, `never` |
| `--color`, `--no-banner`, `--quiet`, `-v/--verbose`, `--debug` | Output control |

### Live progress

Long phases render a live progress bar on stderr (TTY): current phase, percent,
done/total counts, ETA and context such as the last realm/client, the current
module, or the brute-force attempt counter:

~~~text
[Realm enumeration] [==========          ]  50% 12/24 ETA 2s | found: 2 | last: demo
[Credential brute force] [====                ]  20% 12/60 ETA 9s | client=admin-cli user=admin attempt=12/60 remaining=48
[Module scan] [====================] 100% 46/46 ETA 0s | last=core-cve-database | findings=12
~~~

When stderr is not a TTY (CI, redirection, `--quiet`) the bar degrades to
milestone lines (started, 25/50/75%, complete). Use `--progress never` to
disable it entirely. Phases: Keycloak discovery, Realm enumeration, Client
enumeration (per realm), version fingerprint, credential brute force, module
scan.

### `keyclohack modules`

List every loaded module with severity, category, tags and source:
native or the YAML file it came from.

~~~bash
keyclohack modules
keyclohack modules --category cve
keyclohack modules --tags misconfig --json
~~~

### `keyclohack version`

Print tool, Go runtime and build metadata.

## What gets checked

### Discovery and fingerprinting

- Keycloak detection, context path (`/auth` legacy vs root) and primary realm.
- **Reverse-proxy path prefixes are detected automatically** (e.g. Keycloak mounted at
  `/keycloak/auth`): discovery follows the landing-page redirect, parses Keycloak login
  URLs from HTTP redirects, JavaScript and HTML, and finally probes common prefixes.
- Realm names are also guessed from the hostname (`maistro-platform.example.com` →
  `maistro`), so an application realm hidden behind an SPA can still be discovered.
- Realm enumeration (built-in list + custom wordlist) and OIDC discovery endpoints.
- OIDC client id enumeration via the token endpoint response oracle.
- Version fingerprinting: authenticated `/admin/serverinfo` (exact), unauthenticated
  serverinfo exposure, console themes and logout behaviour hints. Exact version needs a
  realm-admin API token that can read `/admin/serverinfo`; a normal user token cannot.
  `--admin-user/--admin-password` now tries every discovered realm and the
  `admin-cli` / `security-admin-console` / `account` clients, and the scan prints a
  warning with the reason when authentication succeeded but the version is still unknown
  (for example a non-admin account or a proxy blocking serverinfo).

### Misconfigurations

- Self-service registration enabled.
- Password reset flow enabled (attack surface for reset-flow bugs).
- Direct access grant (ROPC) enabled on public clients.
- Admin console reachable, account console exposure.
- Missing browser hardening headers (CSP/frame-ancestors, HSTS, nosniff, referrer policy),
  including weak `frame-ancestors *` wildcards (clickjacking exposure).
- Keycloak realm/client identity disclosed in the front-end JavaScript bundle (informational,
  but feeds realm/client enumeration and shows the unauthenticated tenant surface).
- Informational exposures: OIDC discovery, device flow, DCR endpoint, UMA2 config,
  SAML descriptor, oauth/oob endpoint, permissive token CORS (review-only).
- Admin-console path bypass tricks (`//admin;/`, `..;/`, encoded variants).

### CVEs

Two complementary layers:

1. **Active, non-destructive checks** for CVEs that can be verified safely from the
   outside: CVE-2026-18963 (26.x account takeover chain, `--check` only),
   CVE-2020-10770 (blind SSRF via `request_uri`, OOB optional), CVE-2021-20323 and
   CVE-2022-4137 (reflected XSS in DCR/oob error), CVE-2023-6134 / CVE-2023-6927
   (`response_mode=form_post[.jwt]` XSS), CVE-2023-6291/2024-1132/2024-2419 style
   redirect_uri bypasses via wildcard clients, CVE-2024-3656, CVE-2023-0264 and
   CVE-2025-10939 (admin path bypass), CVE-2024-8883 (localhost redirect_uri open
   redirect), CVE-2020-27838 (client registration information exposure),
   CVE-2018-14655 (legacy form_post state XSS) and CVE-2026-117691 (SAML
   HTTP-Redirect signature bypass; SAML usage confirmed via the authenticated
   admin API before a critical claim).
2. **Version-based CVE correlation** (`core-cve-database`): once the exact version is
   known, the scanner reports every applicable CVE from its embedded database.
   Each finding now carries **required access** (unauth/user/admin), **exploitability**
   (`ready`/`check`/`poc`/`version`/`none`), the dedicated active check and public-PoC
   status, plus a CVE-specific Impact statement. These values are generated from the
   coverage matrix into `internal/cvedb/meta.json`; version-only findings explicitly say
   that no exploit was attempted. Branch ranges enforce their advisory lower bound
   (for example CVE-2025-14778 starts at 26.0.0 and no longer matches 19.0.3).
   Ranges are not heuristically narrowed: CVE-2023-6717 still matches 19.0.3 because
   the GHSA/OSV advisory lists all releases before 22.0.10 as affected.
   (**362 Keycloak/dependency advisories**, refreshed from GHSA + OSV + public CVE research) with affected ranges, CVSS,
   remediation and advisory links. Findings are clearly labelled
   `version-based correlation only, no exploit was attempted`. When an active check
   proves the same CVE, the weaker version-based finding is dropped automatically.

The database can be refreshed without touching code:

~~~bash
python3 scripts/update-cve-db.py    # GHSA metadata + OSV version ranges -> internal/cvedb/cves.json
~~~

Cheat-sheet and upstream-research CVEs with dedicated checks: CVE-2026-18963,
CVE-2020-10770, CVE-2020-27838, CVE-2021-20323, CVE-2022-4137, CVE-2023-6134,
CVE-2023-6927, CVE-2023-0264, CVE-2024-3656, CVE-2024-8883, CVE-2018-14655,
CVE-2026-117691 and CVE-2026-11800. The Java4Shell runtime check
(CVE-2026-114938) and CVE-2024-11736 admin-URL config check are also included.
See [docs/COVERAGE.md](docs/COVERAGE.md) for the full matrix.

### JWT, OIDC and signing-key auditing

- `core-oidc-discovery-audit` — issuer mismatch/HTTP issuer, missing or non-S256 PKCE,
  implicit response types, HMAC-only ID token algorithms, `none` for request-object /
  token-auth / userinfo signing, plaintext OIDC/JWKS endpoints, request_uri registration
  and RFC 9207 issuer-in-response hardening.
- `core-jwks-audit` — public JWKS must not contain `oct` keys or private components
  (`d/p/q/...`); RSA < 2048 bits, expired/expiring x5c certificates and missing/duplicate
  `kid` are reported.
- `core-jwt-signature-selftest` — with a token the scanner already holds (supplied admin
  credentials, brute-forced account, or a `--self` user), sends an `alg=none` token and an
  HS256 token signed with the realm public key to a read-only endpoint (userinfo or
  `/admin/realms`). It reports critical only if the server accepts a forged token; tokens
  are never stored.
- Authenticated audit adds realm key/token settings: default signature algorithm, active
  realm key size/expiry, access/SSO/offline lifetimes, refresh-token rotation/reuse and
  CVE-2026-11800's unpinned JWT authorization-grant IdP configuration.
- `keycloak-admin-console-config-secret-leak` — critical YAML check for Keycloak issue
  #45728, where the unauthenticated admin console config exposes a client secret.

Research notes and sources: [research/upstream/jwt-keys.md](research/upstream/jwt-keys.md).
The Phase Two OIDC Discovery Inspector/JWKS Verifier and public bug-bounty writeups were
used as the field checklist.

### Credential brute force

Off by default. A small, rate-limited credential checker:

~~~bash
# direct-grant (ROPC) modes
keyclohack scan -u https://sso.example.com --brute
keyclohack scan -u https://sso.example.com --brute \
  --brute-users admin,keycloak --brute-passwords 'admin,Password1' \
  --brute-rate 3 --brute-max-attempts 20

# standard browser login form flow (works when direct grants are disabled)
keyclohack scan -u https://sso.example.com --brute --brute-mode browser \
  --brute-users admin --brute-passwords 'admin,Password1'
~~~

- Default scope is **all discovered realms**; use `--brute-realm` to restrict to
  one. Each realm gets its own attempt budget and progress phase.
- User candidates: explicit `--brute-users` / `--brute-user-wordlist` are used
  verbatim (all of them). Without an explicit list, the embedded 25-user
  wordlist is used; if an admin token is available, enabled non-service-account
  users from that realm's Admin API are appended too (up to 2,000), so a real
  user directory is covered. Without an admin token the directory cannot be
  listed and only the wordlist is authoritative.
- Client candidates stay conservative by default (`admin-cli`, `account`,
  `security-admin-console`); add others such as `dqa-ui` with
  `--brute-client-ids`.
- Modes: `combo` (users x passwords), `spray` (one password across users),
  `user-enum` (compare error signatures, tentative results only) and
  `browser` (authorization endpoint -> `kc-form-login` POST -> 302; credentials
  are submitted exactly like a user at the login page, opt-in and rate-limited).
- A verified password with pending required actions (`invalid_grant` / "Account is
  not fully set up") is reported as valid credentials rather than discarded.
- Embedded wordlists: 25 usernames / 31 passwords; override with `--brute-users`,
  `--brute-passwords` or wordlist files. Repo copies live in `wordlists/`.
- The common lab pairs are attempted first when using the built-in lists:
  `admin:admin`, `admin:123456`, `admin:password`, `user:password`,
  `user:123456`, `demo:demo`, `demo:123456`, `test:123456`, `test:test`.
- **Discovered realm names are appended dynamically to both candidate lists**
  and tried as priority pairs. For realms `master` and `cve` this adds
  `user:cve`, `admin:cve`, `cve:123456`, `cve:password` and `cve:cve`
  in addition to the normal wordlist combinations. Explicit lists keep their
  supplied order; realm names are appended at the end.
- **Every valid credential is kept**, including credentials from different
  realms. For each success the engine extracts JWT realm/resource roles,
  labels it `admin` or `user`, and calls `/admin/serverinfo` with that
  credential. Findings show `role`, `roles`, `admin_api` and
  `serverinfo_version` (or the serverinfo error). A brute-forced admin token
  is preferred for the subsequent authenticated modules; without one, the
  first user token is retained for user-level checks. A normal-user token
  cannot read serverinfo: the report then explains `admin_api=false` /
  HTTP 403 in the finding and in `version_hint`; use `--brute-continue` if
  you want to keep searching for additional accounts, and provide an admin
  token if you need the exact Keycloak version.
- Within a realm, stops on success (unless `--brute-continue`), honours
  `429 Retry-After`, detects account lockout messages and aborts when
  configured. `--brute-max-attempts` applies **per realm** and defaults to
  **unlimited**; the embedded wordlist is finite (25 users × 31 passwords), so
  all combinations are attempted unless a positive cap is supplied.
- A recovered admin token is reused to read `/admin/serverinfo`, which unlocks the exact
  version and the version-based CVE audit.

Brute forcing can lock accounts or trigger alerts. Use it only in authorized tests, keep
rates low, and prefer explicit user/password lists when lockout protection is enabled.

### Host-header reset poisoning

`core-host-header-reset-poisoning` (High) checks the reset-credentials form
action for attacker-controlled `X-Forwarded-Host`, `Forwarded`,
`X-Forwarded-Server`, `X-Original-Host`, `X-Host`,
`X-Forwarded-For` and `Forwarded-Host` values. It detects the
fixed-host-header bypass pattern where the reset email link (and its issuer/
audience claims) is generated for the attacker host. It never submits the reset
form and never sends email.

### CVE-2024-11736: admin URL placeholders

`core-cve-2024-11736-config` (Medium, admin token) reads clients and flags
`${...}` environment-variable/system-property placeholders in
`adminUrl`, `backchannelLogoutUrl` and `frontchannelLogoutUrl`. The check is
read-only and does not trigger the outbound callback.

### Java4Shell (CVE-2026-114938)

`core-cve-2026-114938` (Critical, admin token) reads `javaVersion` from
`/admin/serverinfo` and flags affected OpenJDK 17/21/25/27 builds. Exploitability
also requires an x86-64 host exposing AVX-512 VBMI with Base64 intrinsics enabled;
that CPU/JVM condition cannot be verified remotely, so the finding is marked
Tentative. Upgrade to 17.0.21.1+/21.0.13.1+/25.0.5.1+ or an updated Keycloak image.

### Self-registration exercise (`--self`)

If a realm has self-registration enabled, `--self` creates one uniquely named
temporary user, completes the normal registration flow, exchanges the
authorization code for that user's token, and audits the user-level surface:

- token scopes/claims and realm/resource roles;
- userinfo and account endpoint status;
- whether the user token can reach `/admin/realms`;
- `alg=none` / HS256 public-key-confusion self-tests using the user token.

Findings are Low/Info for the registration/token enumeration and High if a
self-registered user can access the admin API. This is **state-changing**: the
temporary account remains in the realm. Because `--self` is explicitly opt-in,
the generated test credentials and outcome are written to the console and report
so the account can be reproduced:

~~~text
trying self registration: username="kcwself..." email="kcwself...@keyclohack.invalid" password="Kcw!..."; result=token_issued ...
~~~

Treat the report as sensitive; use `--self` only with authorization and a
disposable/test realm.

~~~bash
keyclohack scan -u https://sso.example.com --realm lab --self
~~~

## Mandatory result fields

Every finding in the result must satisfy two fields:

- **Impact** — a non-empty impact statement. The engine fills a category-specific
  fallback when a module omits it so the result never contains an empty impact;
  modules should still provide a specific impact. The console now always prints
  Impact, and CSV includes an `impact` column.
- **CVE identifier** — any CVE-scoped finding must carry a valid
  `CVE-YYYY-NNNN` number. The engine normalizes/deduplicates identifiers, can
  recover a CVE mentioned in the finding ID/name, and validation rejects a
  CVE-category finding without one. Non-CVE configuration/recon findings do not
  require a CVE.

## Cross-realm finding deduplication

The same finding observed in multiple realms is reported once. The finding keeps
every affected realm and templates the realm path as `<REALM>`:

~~~text
LOW 13. PKCE plain code-challenge method is advertised
     Module:      core-oidc-discovery-audit
     Confidence:  certain
     Realm:       dokuzeylul,master
     Endpoint:    https://sso.example.com/realms/<REALM>/.well-known/openid-configuration
     Evidence:    code_challenge_methods_supported=plain,S256
~~~

Findings are merged when module, name, severity, confidence, remediation,
references and the realm-templated endpoint match. For realm-level core checks
the per-realm evidence may differ (for example a different set of clients with
direct access grants enabled); those values are merged into one finding:

~~~text
Realm:    maistro,master
Endpoint: https://.../realms/<REALM>/protocol/openid-connect/token
Evidence: direct access grant enabled for: admin-cli, maistro_ui
~~~

Bundled credential findings, self-registration accounts and per-client
kcwarden findings are excluded from evidence-insensitive merging, so different
users/clients are not collapsed incorrectly.

## Reports

Every non-console format is written to the output directory (`reports/` by default) with
a timestamped name such as `keyclohack-sso.example.com-20261125-120000.html`.

| Format | Use |
|---|---|
| Console | Interactive pentest output, severity-grouped, colored |
| JSON | Automation, dashboards, custom post-processing (stable schema) |
| Markdown | Copy-paste friendly client/pentest report |
| HTML | Self-contained, printable report with embedded CSS (no external assets) |
| SARIF | GitHub code scanning / CI integrations |
| CSV | Spreadsheet/pivot-friendly findings (audit and scan) |

SARIF maps critical/high to `error`, medium to `warning`, low/info to `note`, and
includes CVE, CVSS, realm, confidence and module properties.

Export an existing JSON report to Burp Suite or OWASP ZAP:

~~~bash
keyclohack export --input report.json --format burp --output issues.xml
keyclohack export --input report.json --format zap  --output zap.json
~~~

Credentials are redacted by default; add `--show-secrets` only for a sensitive export.

Offline component/SBOM scan (no network traffic):

~~~bash
keyclohack components ./target/dependency-tree.txt dependency.cyclonedx.json
keyclohack components --operator-manifest keycloak.yaml --format json
~~~

Console output hides **Info** findings by default to keep interactive results
readable. Every file format (JSON, Markdown, HTML, SARIF, CSV) still includes
them; use `--show-info` to display Info in the terminal, or `--severity info`
(which implicitly shows them).

## Troubleshooting

### The report prints dashes and the scan finishes in seconds

`Base URL`, `Keycloak` and `Realm` shown as `-` mean **discovery failed**, so no module
ran. The scanner prints the concrete reason on stderr before the report, e.g.:

~~~text
scan error: keycloak discovery failed: https://app.example.com/realms/master/
.well-known/openid-configuration: HTTP 404; ... the target does not look like a
Keycloak server ...
~~~

Common causes and fixes:

1. **You scanned the application, not Keycloak.** Current versions follow the login
   redirect and detect reverse-proxy prefixes such as `/keycloak/auth` automatically.
   If the front-end hides the IdP completely, open the login page, look for the redirect
   to `/realms/<realm>/protocol/openid-connect/auth` (browser DevTools → Network) and
   pass the issuer/discovery document or the realm explicitly:
   ~~~bash
   keyclohack scan -u https://app.example.com --realm myrealm
   keyclohack scan -u https://app.example.com \
     --discovery-url https://app.example.com/keycloak/auth/realms/myrealm \
     --format console,json
   ~~~
2. **Corporate TLS interception / proxy.** Certificate errors are reported in the
   `scan error` line. Use `--insecure` (test systems only) or `--proxy http://proxy:3128`
   (the HTTP client also honours `HTTPS_PROXY`).
3. **Reverse proxy exposes only one realm.** Pass `--realm <realm>` or
   `--discovery-url ...`; discovery tries `/auth` and root context paths automatically.
4. **WAF / bot protection.** Look for 403/HTML challenge responses with `--debug`
   (every request and status is logged). The target cannot be scanned from that network.
5. **DNS/VPN.** `scan error` will show a connection error; verify the host is reachable.

Use `--debug` to see every discovery URL the scanner tried.

## Configuration file

Long-running options can live in YAML; flags override file values:

~~~bash
keyclohack scan --config config.yaml
~~~

See [config.example.yaml](config.example.yaml) and [examples/engagement-scope.yaml](examples/engagement-scope.yaml) for every option: targets, realms,
module selection, networking, authenticated scanning, OOB URL, CVE database tuning,
brute-force settings and reporting.

Example:

~~~yaml
url: https://sso.example.com
concurrency: 8
rate_limit: 15
admin_user: pentest-readonly
admin_password: "..."
brute:
  enabled: true
  mode: combo
  max_attempts: 0           # unlimited; set a positive cap to stop earlier
cve_database:
  min_severity: medium
formats: [console, html, json]  # csv is also supported
kcwarden_config: ""         # optional kcwarden YAML for the live audit
kcwarden_ignore_disabled_clients: false
output: reports
fail_on: high
~~~

## CVE coverage matrix

All researched Keycloak CVEs are tracked in one table with:

- **Min / Max / Affected range** — affected version bounds (multi-branch advisories
  keep the raw expression). If a branch is a bare upper bound such as < 22.0.10,
  Min is shown as unbounded instead of incorrectly taking the lower bound from a
  different branch (for example the 23.0.0 branch of CVE-2023-6544).
- **Category** — takeover, auth-bypass, info-disclosure, dos, xss, ssrf, open-redirect,
  rce, path-traversal, saml, jwt, dependency, other
- **Access** — minimum prerequisite to trigger: unauthenticated, authenticated user,
  administrator/privileged, or unknown/component-specific; filterable in HTML, with
  per-CVE prerequisites in the row detail drawer
- **Severity / CVSS**
- **DB** — covered by the embedded `core-cve-database` version-correlation module
- **Discovery / core** — which recon checks identify the deployment surface
- **Module** — dedicated non-destructive check name when available, otherwise
  `core-cve-database (version)`
- **PoC** — public exploit/PoC reference or safe active verification, plus LAB-verified status
- **Can exploit** — ready (dedicated check + public/lab/SSVC evidence), check (dedicated non-destructive check only), poc (public PoC/SSVC only, not integrated), version (version DB only) or none; filterable in HTML
- **CISA** — SSVC exploitation/automatable/technical-impact, KEV and ADP CVSS/CWE from cisagov/vulnrichment
- **Source** — OpenCVE/Feedly, Vulmon/GitHub, Exploit-DB/NVD, Cloud-IAM, CISA Vulnrichment, embedded DB

Files:

- [reports/cve-matrix.html](reports/cve-matrix.html) — filterable/searchable table with Can exploit and PoC filters; click a row for the CVE detail drawer (description, access/prerequisites, PoC/lab status, CISA Vulnrichment SSVC/KEV, sources). PoC URLs are not shown as result links; the CVE name/status is shown instead.
- [reports/cve-matrix.md](reports/cve-matrix.md) — Markdown table
- [reports/cve-matrix.csv](reports/cve-matrix.csv) — spreadsheet/automation
- [reports/cve-matrix.json](reports/cve-matrix.json) — machine-readable
- [research/cve/README.md](research/cve/README.md) — sources, method and caveats

Regenerate with python3 scripts/fetch-vulnrichment.py,
python3 scripts/generate-cve-matrix.py and
python3 scripts/render-cve-matrix-html.py. The table is advisory coverage:
dedicated active checks exist only where verification is safe; every DB row is
still correlated by the version-based CVE module. The CVE-2026-1529 and CVE-2026-18963 lab verifications are in [research/cve/cve-2026-1529-lab.md](research/cve/cve-2026-1529-lab.md) and [research/cve/cve-2026-18963-lab.md](research/cve/cve-2026-18963-lab.md). Additional 2026 tactics include host-header reset-form poisoning, CVE-2024-11736 admin-URL placeholder auditing and Java4Shell runtime detection. No exploit traffic is sent to external targets.

## Per-CVE test report

Every matrix CVE has one row in the detailed test report:

- [reports/cve-test-report.html](reports/cve-test-report.html) — filterable table
- [reports/cve-test-report.md](reports/cve-test-report.md) — Markdown
- [reports/cve-test-report.csv](reports/cve-test-report.csv) — spreadsheet
- [reports/cve-test-report.json](reports/cve-test-report.json) — machine-readable

Statuses distinguish real live results from static coverage:

- `LIVE_19.0.3_PASS` — the CVE was actually emitted by a scanner against the local Keycloak 19.0.3 lab.
- `LIVE_PLAYBOOK_PASS` — vulnerable/patched Docker pair was actually run.
- `LIVE_PLAYBOOK_PARTIAL` — one side was run; the other side is explicitly not claimed.
- `STATIC_ONLY` — playbook/range contract passed, but the Docker lab was not started live.
- `NOT_REPRODUCIBLE` — the row has an explicit non-reproducible marker; no live claim.
- `BLOCKED` — runtime/component fixture unavailable.

The 19.0.3 scan found **212 expected / 212 observed** CVEs with **0 false positives and 0 false negatives** against the declared matrix/data. The deterministic full-lab harness attempted **all 309 reproducible CVEs**: **278 PASS**, **0 FAIL**, **31 BLOCKED** (14 legacy Keycloak schema-1 image pulls disabled by Docker, 15 version-unknown scans on older/newer edge images, 2 retryable quay.io timeouts), **0 NOT_RUN**. The remaining 73 non-reproducible rows are excluded and explained. See [research/cve/live-full/README.md](research/cve/live-full/README.md); no blocked lab is claimed as live. The per-CVE report now records 278 real live playbook passes, 32 blocked rows (including non-reproducible runtime blocker), and separately labelled 19.0.3 observations.

## Upstream freshness and CVE data QA

- `python3 scripts/audit-cve-data.py --check` — offline duplicate/range/matrix sanity audit (CI).
- `python3 scripts/check-advisory-freshness.py --check` — GHSA + OSV drift, cached/retry-aware; weekly [cve-freshness workflow](.github/workflows/cve-freshness.yml).
- [docs/ADVISORY-FRESHNESS.md](docs/ADVISORY-FRESHNESS.md) — cache, exit codes, known curated range exceptions (CVE-2021-20323, CVE-2025-14778, CVE-2026-16443).
- [docs/OAUTH-FLOW.md](docs/OAUTH-FLOW.md), [docs/SAML-HARDENING.md](docs/SAML-HARDENING.md), [docs/COMPONENTS.md](docs/COMPONENTS.md), [docs/EXPORT.md](docs/EXPORT.md) — newer application/component/export capabilities.

## Playbook test coverage

Every CVE in the matrix has a folder:

~~~text
playbooks/CVE-2026-18963/
  playbook.yaml          # schema_version, access, docker, requirements, setup, detection, expectations
  docker-compose.yml     # vulnerable + patched local Keycloak, or an explicit non-reproducible marker
~~~

- **382 playbooks / 382 compose files**; 309 reproducible labs, 73 non-reproducible rows marked reproducible: false with no invented version.
- Access requirements are explicit: unauth/user/admin/unknown; admin detection credentials are documented separately from exploit access.
- Each playbook names the safe detection module(s), the exact keyclohack cve command, and vulnerable/patched expectations.
- Validate offline with python3 scripts/validate-playbooks.py (32k checks, no Docker/network).
- Inspect coverage with python3 scripts/playbook-coverage.py; report at [reports/playbook-coverage.html](reports/playbook-coverage.html).
- Run selected local labs with python3 scripts/run-playbooks.py --run CVE-... --yes; it refuses non-local targets and always tears down. The harness is opt-in and never sends exploit payloads.
- Non-reproducible details: [docs/NON-REPRODUCIBLE-PLAYBOOKS.md](docs/NON-REPRODUCIBLE-PLAYBOOKS.md) — all 74 rows listed by cause: 15 component-scoped + 19 dependency, 21 no vulnerable image tag, 12 no patched image tag, 7 no advisory range.
- Source reconciliation: [research/cve/source-audit.md](research/cve/source-audit.md) — all 84 published GitHub advisories are covered; the 80 extra source CVEs are rejected IDs, plugins/adapters, dependencies or third-party products mentioning Keycloak, not Keycloak-server gaps.
- Lab validation: [research/cve/playbook-labs.md](research/cve/playbook-labs.md) — selected representative CVEs, currently 5 verified / 0 failed / 1 blocked; static coverage report: [reports/playbook-coverage.html](reports/playbook-coverage.html).

## Upstream research and parity

v1.8.0 was informed by a review of four Keycloak scanners, KeySniper, the
foxcornlab SAML advisory scanner, the Phase Two client checker and the
ProjectDiscovery Keycloak nuclei templates. Full feature matrices, licence
constraints and gap analyses are kept in
[research/upstream/batch-a.md](research/upstream/batch-a.md) and
[research/upstream/batch-b.md](research/upstream/batch-b.md); fetched nuclei
templates are under [research/upstream/nuclei/](research/upstream/nuclei/). JWT/key and
bug-bounty research notes are in
[research/upstream/jwt-keys.md](research/upstream/jwt-keys.md).

Deliberately **not** ported: KeySniper's password-changing takeover step and
post-ATO shell, anonymous DCR create/delete proofs, SAML attack traffic
(crafted SAMLResponse/XSW), client-secret retrieval and local `kc.sh` execution.
The read-only parts of those ideas are covered by the authenticated audit,
SAML metadata and CVE-2026-117691 grading, and the existing non-destructive checks.

## kcwarden configuration audit

The complete feature set of [iteratec/kcwarden](https://github.com/iteratec/kcwarden)
is integrated as a Go reimplementation in `internal/kcwarden`:

- **53 auditors** — 30 client, 13 realm, 9 identity-provider, 1 scope, with the
  original severities and kcwarden-equivalent filters/allowlists.
- **8 monitors** — sensitive roles/scopes/groups, protocol mappers,
  composite-role chains, service accounts and group/no-group guardrails.
- **Offline workflow** — `download` (Admin API partial-export),
  `audit` (file or stdin; console/JSON/CSV/Markdown/HTML/SARIF, severity filter,
  `--fail-on-findings` exit 42), `review` (role/group/service-account matrix),
  `generate-config-template`.
- **Live integration** — with an admin token (supplied or brute-forced), 53
  `kcw-*` modules run automatically; the realm export is fetched once and
  shared. Use `--kcwarden-config` for allowlists/monitors, `--tags kcwarden`
  to select only kcwarden checks, or `--exclude-tags kcwarden` to omit them.
- **Config format** — kcwarden-compatible YAML: `ignore_disabled_clients`,
  `auditors[].auditor` + `allowed` regexes, and `monitors[].monitor` +
  `config` (severity, note, reference and monitor-specific fields).
- **Parity** — auditor/monitor output was compared against upstream kcwarden on
  its own fixtures (client findings 112/112 with stock config, 247/247 with
  ignore-disabled; 33 monitor configurations exact on count/entity/severity/
  messages). Upstream's template-placeholder and regex quirks are handled.

Usage:

```bash
keyclohack download -u https://sso.example.com -r master \
  --user admin --password '...' --include-users -o realm.json
keyclohack audit realm.json --kcwarden-config kcwarden.yaml --min-severity medium
keyclohack review realm.json
keyclohack generate-config-template -o kcwarden.yaml
```

Full mapping, differences and caveats: [docs/KCWARDEN.md](docs/KCWARDEN.md).

## OAuth/OIDC and proxy SSRF checks

- **Recon capability matrix** — per realm: OIDC + OAuth authorization-server
  metadata, WebFinger probe, scopes, claims, grants, response types/modes,
  token/auth methods, PKCE methods, DCR/PAR/device/CIBA endpoints, and
  discovery hardening flags. `discover --json` exposes the same fields.
- **Discovery hardening** — dynamic client registration, legacy grants,
  device/CIBA/PAR exposure and token-endpoint CORS are reported by
  `core-oidc-discovery-audit`.
- **Client enumeration** — token-endpoint oracle plus authorization-endpoint
  error differential, so clients with disabled grants / redirect mismatches are
  not missed.
- **Active redirect URI bypass** — `core-oauth-redirect-uri-bypass` (admin
  token) tests host suffix, userinfo, query, traversal, downgrade, wildcard and
  fragment variants against a rejected control URI. Only `.invalid` reserved
  hosts are used; no login/code exchange.
- **Absolute-form proxy SSRF** — `core-absolute-url-request-line-ssrf` sends
  raw `GET http://... HTTP/1.1` probes. It reports proxy-style errors as
  tentative and can **confirm** forwarding with a temporary localhost canary
  when the target is local; `--oob-url` turns it into a non-confirming Info
  probe for remote targets.

```bash
# See OAuth/OIDC capabilities
keyclohack discover -u https://sso.example.com --json

# Active checks need an admin token; SSRF can also use an OOB listener
keyclohack scan -u https://sso.example.com --admin-user admin --admin-password '...'
keyclohack scan -u https://sso.example.com --oob-url https://your-listener.example
```

See [docs/OAUTH-OIDC-SSRF.md](docs/OAUTH-OIDC-SSRF.md) for the full article
mapping, safe boundaries and deliberately excluded client-side/credentialed
attacks.

## Article-driven hardening checks

New checks based on public Keycloak writeups and incident reports:

- **Source-map exposure** — `core-source-map-exposure` resolves JS assets on
  login/admin/account pages, requests `.js.map`, and validates source-map JSON.
- **Transport and cookies** — `core-transport-cookie-security` flags plaintext
  HTTP, missing Secure/HttpOnly, and SameSite=None without Secure (cookie values
  are redacted).
- **Verbose errors** — `core-verbose-error-pages` looks for strong Java
  stack-trace/internal-path markers in malformed auth/DCR/token responses.
- **Reverse-proxy header trust** — `core-reverse-proxy-header-injection`
  checks X-Forwarded-Host/Forwarded reflection in discovery/login with a
  no-header baseline.
- **Security headers** — extended to X-XSS-Protection: 0, strict
  Referrer-Policy, HSTS max-age, and CSP object-src/default-src.
- **Default credentials** — `--brute` with the built-in wordlists covers
  admin/admin123-class findings; custom employee emails/passwords use
  `--brute-users`/`--brute-passwords`.

A per-article matrix with status, test evidence and deliberate exclusions
(client-side XSS/CSRF/token leakage, real-token replay, cross-client JWT
replay, token-exchange policy evaluation, code-level static analysis):
[docs/ARTICLES-COVERAGE.md](docs/ARTICLES-COVERAGE.md).

## Adding checks (modularity)

### Add a YAML check without rebuilding

Create `my-modules/keycloak-cve-2099-1234.yaml`:

~~~yaml
id: keycloak-cve-2099-1234
info:
  name: Keycloak example reflected parameter (CVE-2099-1234)
  severity: medium
  category: cve
  tags: [keycloak, cve, xss]
  cves: [CVE-2099-1234]
  cvss: 5.4
  affected: [">= 26.0.0, < 26.4.1"]
  description: |
    An unauthenticated request reflects a parameter without encoding.
  remediation: |
    Upgrade to a fixed release.
  references:
    - https://github.com/keycloak/keycloak/security/advisories
http:
  - method: GET
    path: "/realms/{{realm}}/protocol/openid-connect/auth"
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body
        regex: ["kc-2099-canary[^<]*"]
    extractors:
      - type: regex
        name: canary
        part: body
        group: 0
        regex: ["kc-2099-canary[^<]*"]
~~~

~~~bash
keyclohack scan -u https://sso.example.com --modules-dir my-modules --tags cve
~~~

Supported matchers: `status`, `word`, `regex`, `header`, `json`; extractors:
`regex`, `json`, `header`; variables: `{{realm}}`, `{{client_id}}`,
`{{url}}`, `{{base_url}}`, `{{auth_prefix}}`, plus values extracted from earlier
requests. Version constraints in `info.affected` make modules version-aware.
See [docs/MODULES.md](docs/MODULES.md) for the complete schema and authoring guide, and
[`examples/modules/`](examples/modules/) for a working example.

### Add a native check

Multi-step chains (form parsing, session cookies, token exchange) are native Go modules
implementing `module.Module` and registered in `internal/checks/vuln/register.go`.
See [docs/MODULES.md](docs/MODULES.md#native-go-modules).

### Refresh the CVE database

New advisories appear in GHSA/OSV before vendors publish tooling. Refresh the embedded
table with `scripts/update-cve-db.py`; no Go changes are needed.

## Architecture

~~~text
keyclohack scan
      │
      ▼
┌────────────────────┐   ┌────────────────────────────────────────────┐
│ Target discovery   │   │ Module engine (worker pool, timeouts,      │
│ context path,      │──▶│ panic isolation, per-module results)       │
│ realms, clients,   │   │                                            │
│ version, endpoints │   │  native recon/config checks                │
└────────────────────┘   │  native CVE verification modules           │
      │                  │  embedded + custom YAML modules            │
      │                  │  optional brute force phase (pre-modules)  │
      │                  └────────────────────────────────────────────┘
      ▼                                  │
┌────────────────────┐                   ▼
│ HTTP layer         │        ┌────────────────────────────┐
│ retries, rate      │        │ Report: dedupe, severity,  │
│ limiting, cookies, │        │ CVE suppression, stats     │
│ evidence capture   │        │ console/JSON/MD/HTML/SARIF │
└────────────────────┘        └────────────────────────────┘
~~~

Repository layout:

~~~text
cmd/                 cobra CLI (scan, modules, version)
internal/model/      findings, severity, reports
internal/httpclient/ shared HTTP layer (retries, cookies, evidence)
internal/target/     target normalization, discovery, enumeration, auth
internal/module/     module interface, registry, YAML loader and matchers
internal/checks/     native recon/config/CVE modules
internal/checks/vuln native vulnerability chains
internal/cvedb/      embedded CVE advisory database + range matching
internal/recon/      recon data gathering + console/JSON renderer
internal/brute/      credential brute force
internal/engine/     orchestration, dedupe, severity filtering
internal/report/     console/JSON/Markdown/HTML/SARIF renderers
modules/keycloak/    embedded YAML modules
wordlists/           brute-force and discovery wordlists (user-editable copies)
examples/modules/    example custom module
scripts/             demo and CVE database updater
~~~

## Development

~~~bash
make test          # unit + integration tests (hermetic httptest Keycloak mock)
make race          # race detector
make vet           # go vet
make fmtcheck      # formatting check
make build         # binary with version metadata
./scripts/demo.sh  # end-to-end demo against local Docker Keycloak
~~~

Requirements: Go 1.24+, Docker only for the demo. Tests use a fake Keycloak server and
need no network access.

## Limitations and roadmap

- Version-based CVE correlation requires an exact version. Without credentials/brute
  force the scanner reports fingerprint hints instead of guessing CVEs.
- Active checks are deliberately limited to non-destructive, unauthenticated (or
  canary-OOB) probes. Authenticated-only CVEs (e.g. broker/SAML/admin-API issues) are
  covered by version correlation, not exploitation.
- An edge WAF can block exploit-like probes (HTTP 403). When this is detected the scan
  reports `core-edge-waf-blocked` and notes that negative active CVE results from that
  network vantage are inconclusive, not proof of patching. Re-test from an allow-listed
  source or validate manually.
- Advisory range data can differ between GHSA, OSV and vendor errata; findings cite the
  advisory and are labelled as version-based correlation.
- Roadmap: ZAP/Burp export, interactive TUI, GitHub Advisory auto-refresh at runtime,
  proxy-aware differential checks, richer authenticated post-exploitation reporting.

## Legal

keyclohack is a security testing tool intended for **authorized penetration tests,
red-team engagements, bug bounty programs and lab environments only**. Running it
against systems without explicit written permission may be illegal and can disrupt
services. Brute force can lock accounts; active CVE probes can trip WAF/IDS. You are
responsible for your use of this software. The authors accept no liability for misuse
or damage.

## Credits and references

Built after studying public Keycloak security research and the user-provided reading list,
including the Keycloak Pentest CheatSheet by 1arroiz, Cure53's Keycloak pentest report,
the hoop.dev / CSA Cyber / EJN Labs Keycloak pentest write-ups, the CVE-2026-18963
PoC by Oreveim, Keycloak's security advisories, the nuclei-templates Keycloak
templates, and **iteratec/kcwarden** (Apache-2.0) for the configuration-auditor
feature set. See [docs/COVERAGE.md](docs/COVERAGE.md),
[docs/KCWARDEN.md](docs/KCWARDEN.md) and [docs/MODULES.md](docs/MODULES.md).
Third-party notices are recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

MIT — see [LICENSE](LICENSE).
