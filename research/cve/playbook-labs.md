# Playbook lab validation on selected CVEs (task-25)

**Date:** 2026-11-25 23:31–23:42 UTC (2026-11-26 02:31–02:42 +03:00, Europe/Istanbul).
**Scope:** local Docker only, loopback targets. Six representative generated playbooks
([playbooks/](../../playbooks/)) were exercised against the pinned
`quay.io/keycloak/keycloak` tags; raw evidence is in
[`research/cve/playbook-runs/`](playbook-runs/).
**Safety:** no external exploit traffic, no destructive password changes, no scanner or
playbook edits. Labs are disposable containers, torn down with
`docker compose down -v --remove-orphans` after every CVE.

> **Update:** the initial as-generated runs exposed a generator bug (unauth/user
> commands omitted the lab bootstrap admin credentials). The generator was fixed and
> the representative playbooks were revalidated; the post-fix section at the end of
> this report records **5 verified / 0 failed / 1 blocked**. The original run table is
> retained as historical evidence of the bug and its fix.

## Environment

| Item | Value |
|---|---|
| Workstation | macOS 26 arm64 (darwin/arm64), Docker Desktop |
| Docker engine / Compose | 28.0.1 / v2.33.1-desktop.1 |
| Scanner | `./bin/keyclohack` v1.17.0 (commit `c3200d5`, built 2026-11-25T23:16:03Z, go1.24.1 darwin/arm64) |
| Repo HEAD | `c3200d5` |
| Playbook corpus | 382 folders; `python3 scripts/validate-playbooks.py` → **RESULT: OK** (382 playbooks, 308 reproducible, 32 089 checks) |
| Network scope | 127.0.0.1 only; no outbound exploit traffic (the CVE-2024-8883 redirect probe never follows redirects) |

**Port deviation (documented, not silent):** the generated compose maps the vulnerable
service to host port **8080** and the patched service to host port **8081**. Host port
8081 on this workstation is occupied by an unrelated `pentestkit-ui-caido` container, so
every run used the non-playbook override
[`playbook-runs/overrides/patched-18081.yml`](playbook-runs/overrides/patched-18081.yml)
that remaps **only** the patched host port to **18081** (`ports: !override`). Image tag,
command and environment are exactly those generated in each playbook's
`docker-compose.yml`; the vulnerable side stayed on the generated 8080.

## Result table

> **Superseded table — pre-generator-fix baseline (2026-11-25 23:31–23:42 UTC).** The
> FAIL/BLOCKED rows below are the original as-generated results that exposed the generator
> bug. **Current verdicts are 5 verified / 0 failed / 1 blocked**, recorded in
> [Post-generator-fix revalidation](#post-generator-fix-revalidation) at the end of this
> report. The rows are retained for the record.

`<target>` below is the playbook detection command from `playbook.yaml` with only the
target replaced (`http://127.0.0.1:8080` vulnerable, `http://127.0.0.1:18081` patched).
Exit codes: **0 = affected/finding**, **2 = not affected/no finding**, **3 = unknown**.
"as generated" means the command was run exactly as the playbook emits it.

| CVE | Image/version (vuln → patched) | Access | Command (as generated) | Vulnerable result | Patched result | Findings / evidence | Verdict |
|---|---|---|---|---|---|---|---|
| [CVE-2026-18963](../../playbooks/CVE-2026-18963/playbook.yaml) | 26.7.1 → 26.7.2 | unauth | `./bin/keyclohack cve CVE-2026-18963 -u <target> --json` | **UNKNOWN exit 3**, no finding | **UNKNOWN exit 3**, no finding | Version unknown unauth (hashed `/resources/d1qmb` asset path); master realm has `resetPasswordAllowed=false`, so the reset-chain active check is inconclusive. With admin creds (supplementary) 26.7.1 = AFFECTED exit 0 (HIGH version-correlation fallback) and 26.7.2 = NOT_AFFECTED exit 2. [evidence](playbook-runs/lab-CVE-2026-18963.json) | **FAIL** |
| [CVE-2026-114938](../../playbooks/CVE-2026-114938/playbook.yaml) | n/a — **non-reproducible** (`services: {}`) | unauth¹ | `./bin/keyclohack cve CVE-2026-114938 -u <target> --json` | n/a | n/a | No image/version is pinned (matrix has no server range; the flaw is in the bundled OpenJDK). Supplementary probe on the already-running local 26.7.1/26.7.2: `/admin/serverinfo` reports javaVersion **21.0.12 / 21.0.12.1** and the dedicated check flags **CRITICAL** on both (OpenJDK 21 < 21.0.13.1). No substitution in the corpus and no lab-pass claim. [evidence](playbook-runs/lab-CVE-2026-114938.json) | **BLOCKED** (+ check validated in probe) |
| [CVE-2024-11736](../../playbooks/CVE-2024-11736/playbook.yaml) | 26.0.7 → 26.0.8 | admin | `./bin/keyclohack cve CVE-2024-11736 -u <target> --json --admin-user admin --admin-password admin` | **AFFECTED exit 0** — MEDIUM finding (26.0.7 matches `< 26.0.8`) | **NOT_AFFECTED exit 2** — no findings (26.0.8) | Pass through `core-cve-database` version correlation (admin creds in the generated command). The dedicated config module `core-cve-2024-11736-config` was *not* exercised: the generated lab has no client whose admin/logout URL contains a variable placeholder. [evidence](playbook-runs/lab-CVE-2024-11736.json) | **PASS** (version-correlation half only) |
| [CVE-2026-117691](../../playbooks/CVE-2026-117691/playbook.yaml) | 26.8.1 → 26.8.2 | unauth | `./bin/keyclohack cve CVE-2026-117691 -u <target> --json` | **UNKNOWN exit 3**, no finding | **UNKNOWN exit 3**, no finding | Version unknown unauth; the dedicated check is confirm-only and version-gated, so it grades nothing without a version. No SAML client/IdP fixture either. Admin `/admin/serverinfo` proves the lab images are 26.8.1/26.8.2. [evidence](playbook-runs/lab-CVE-2026-117691.json) | **FAIL** |
| [CVE-2024-8883](../../playbooks/CVE-2024-8883/playbook.yaml) | 25.0.5 → 25.0.6 | unauth | `./bin/keyclohack cve CVE-2024-8883 -u <target> --json` | **UNKNOWN exit 3**, no finding (also after seeding) | **UNKNOWN exit 3** as generated; with admin creds NOT_AFFECTED exit 2 | Version unknown unauth. The CVE prerequisite (localhost/127.0.0.1 valid redirect URI) is absent from the generated compose; after adding localhost wildcard redirect URIs to the `account` client on both containers, every crafted userinfo-style `redirect_uri` still returned **HTTP 400 with no Location** on 25.0.5 *and* 25.0.6 — condition not reproduced, dedicated active check never fired. Supplementary admin-cred run: 25.0.5 AFFECTED exit 0 / 25.0.6 NOT_AFFECTED exit 2 (version correlation only). [evidence](playbook-runs/lab-CVE-2024-8883.json) | **FAIL** |
| [CVE-2023-0105](../../playbooks/CVE-2023-0105/playbook.yaml) | 22.0.0 → 22.0.1 | unauth | `./bin/keyclohack cve CVE-2023-0105 -u <target> --json` (version-only, no dedicated check) | **UNKNOWN exit 3**, no finding | **UNKNOWN exit 3**, no finding | Version-only row; the command never authenticates and 22.0.0/22.0.1 disclose no version unauthenticated, so neither the vulnerable nor the patched expectation is observable. Admin `/admin/serverinfo` returns 22.0.0/22.0.1. [evidence](playbook-runs/lab-CVE-2023-0105.json) | **FAIL** |

¹ The generated playbook's `access` field is `unauth`; its requirements note says
`javaVersion` is read from the **authenticated** `/admin/serverinfo`, so the
supplementary probe used the lab `admin/admin` bootstrap account.

Summary (baseline, superseded — current result: **5 verified / 0 failed / 1 blocked**): **1 PASS, 4 FAIL, 1 BLOCKED**. The PASS is real but limited
(version-correlation half of an admin-access playbook). The four FAILs share one
root cause and are reproducible playbook-contract gaps, not Docker/infrastructure
blockers: Docker was available, all eight pinned tags pulled and ran as `arm64`
images, and every lab reached HTTP 200 readiness on both services.

## Per-CVE detail

### CVE-2026-18963 — active reset-chain check (unauth) — FAIL

* Playbook: 26.7.1 → 26.7.2, expects `finding` / `no_finding`.
* As generated both services returned `{"status":"unknown","version":"","findings":[]}` (exit 3).
* Root causes (both observed live):
  1. **No unauthenticated version.** `./bin/keyclohack discover` returns no version and no
     hint; the root and login pages reference `/resources/d1qmb/` — a hashed asset
     namespace, not the `resources/<semver>/` pattern the fingerprint regex expects. The
     generated command has no admin credentials, so `core-cve-database` cannot correlate.
  2. **No condition fixture.** `start-dev` leaves the master realm with
     `resetPasswordAllowed=false`; the login page exposes no reset-credentials link, so
     the dedicated active check reports itself inconclusive
     ("Forgot password is disabled or the theme hides it").
* Supplementary (not the playbook command): with `--admin-user admin --admin-password admin`
  the version is read from `/admin/serverinfo`; 26.7.1 then returns **AFFECTED exit 0**
  (HIGH, tentative *version-correlation* fallback) and 26.7.2 returns
  **NOT_AFFECTED exit 2** — a clean negative control, but the active reset chain was not
  exercised end-to-end by the generated lab.
* Note for the coverage report: the matrix row is marked `lab_verified` from the earlier
  hand-built snizi-PoC lab (realm `poc` imported, Forgot password enabled), not from this
  generated compose. The generated playbook as written does not reproduce that result.

### CVE-2026-114938 — Java4Shell serverinfo check (admin/serverinfo) — BLOCKED

* The playbook is a deliberate non-reproducible marker: no Keycloak-server version range
  exists (the defect is the bundled OpenJDK), no image is pinned,
  `docker-compose.yml` defines `services: {}`. Per task rules no version was invented or
  silently substituted.
* Supplementary/opportunistic probe on the local 26.7.1/26.7.2 containers already running
  for CVE-2026-18963 (these images are **not** part of this CVE's playbook, so this is not
  a playbook pass): `/admin/serverinfo` → `javaVersion=21.0.12` (26.7.1) and
  `21.0.12.1` (26.7.2); `core-cve-2026-114938` returns **CRITICAL** on both because the
  module's affected OpenJDK 21 range is `< 21.0.13.1`. The safe serverinfo path therefore
  works against real local Docker; what is missing is a pinned runtime fixture, not a
  working check.
* Recommendation: keep the row non-reproducible; if a lab is wanted, pin affected vs fixed
  **OpenJDK** builds rather than a Keycloak-server tag.

### CVE-2024-11736 — admin client-URL placeholder config check (admin) — PASS (limited)

* Playbook: 26.0.7 → 26.0.8, expects `finding` / `no_finding`; its command already
  includes `--admin-user admin --admin-password admin`, so the runner learns the version
  from authenticated `/admin/serverinfo`.
* Vulnerable: **AFFECTED exit 0**, MEDIUM finding "26.0.7 matches advisory range(s): < 26.0.8".
  Patched: **NOT_AFFECTED exit 2**, no findings.
* The finding came from `core-cve-database`, not from the dedicated
  `core-cve-2024-11736-config` module: the generated compose has no client whose
  `adminUrl`/`backchannelLogoutUrl`/`frontchannelLogoutUrl` contains a variable
  placeholder, so the config module had nothing to inspect. The "pass" covers the
  version-correlation half of the contract only.
* Recommendation: add a setup fixture client with a variable placeholder so the positive
  branch is covered; note that the config module is not version-gated, so with that fixture
  it would also flag the patched image (worth reviewing as a separate signal).

### CVE-2026-117691 — SAML HTTP-Redirect signature bypass (unauth) — FAIL

* Playbook: 26.8.1 → 26.8.2, `finding` / `no_finding`; command has no admin credentials.
* Both sides: **UNKNOWN exit 3**, no findings. Unauthenticated discovery yields no version
  on 26.8.x; `core-cve-2026-117691` is confirm-only and returns early when
  `tc.Target.Version` is nil, so the range `>=26.4.0 <26.8.2` can never be applied.
* The stock realm has no SAML client or SAML IdP broker either, so even with a version the
  stock lab could only reach the informational "SAML usage unconfirmed" branch.
* Recommendation: pass the compose's admin/admin credentials for version correlation and/or
  import a realm fixture with a SAML client so 26.8.1 is CRITICAL-Certain and 26.8.2 clean.

### CVE-2024-8883 — localhost redirect-URI open redirect (unauth) — FAIL

* Playbook: 25.0.5 → 25.0.6, `finding` / `no_finding`; command has no admin credentials.
* As generated: **UNKNOWN exit 3** on both sides (no unauth version).
* The generated compose does not configure the prerequisite: a client whose valid redirect
  URI is `http://localhost`/`http://127.0.0.1`. We seeded it in the disposable lab by
  adding `http://localhost:80/*`, `http://127.0.0.1:80/*` and `https://localhost:443/*`
  to the built-in `account` client on both containers (admin API PUT → HTTP 204; no
  passwords changed). Re-running the playbook command still returned **UNKNOWN exit 3**
  (version still unknown unauth).
* Direct probes of the check's exact payloads
  (`http://localhost:80@example.com/callback`, `http://127.0.0.1:80@example.com/callback`,
  `https://localhost:443@example.com/callback`) returned **HTTP 400, no Location** on both
  25.0.5 and 25.0.6 — the crafted redirect was rejected by the vulnerable build in this
  configuration, so the dedicated check never saw a 302 to the canary host. (The module's
  unit-test fixture assumes such a 302; a real pre-login authorization request does not
  produce it. A real reproduction likely needs an authenticated SSO session and/or the
  exact advisory client configuration.)
* Supplementary admin-cred run: 25.0.5 AFFECTED exit 0 / 25.0.6 NOT_AFFECTED exit 2
  (version correlation only).
* Recommendation: the open-redirect playbook needs a client fixture and a flow that can
  actually reach the redirect (e.g. authenticated SSO session); the current
  `safe: true` check is safe but its positive branch was not reproducible here.

### CVE-2023-0105 — version-only row (unauth) — FAIL

* Playbook: 22.0.0 → 22.0.1, expects `finding` / `no_finding`; no dedicated module
  (`Active check: none (version-only)`).
* Both sides **UNKNOWN exit 3**: a version-only row is undecidable until the scanner learns
  the version, and the generated command never authenticates while the lab images do not
  disclose the version unauthenticated. Admin `/admin/serverinfo` returns 22.0.0/22.0.1,
  so the advisory `< 22.0.1` would decide correctly if the version were known.

## Systemic findings (root cause of the four baseline FAILs — fixed in the generator after this run)

1. **Generated unauth/user detection commands omit the lab admin credentials.** Every
   generated compose bootstraps `admin/admin`, but only the `access: admin` rows include
   `--admin-user/--admin-password` in `detection.command`. The lab-only credential is
   already in the compose, so passing it is not a new risk and would make version
   correlation deterministic.
2. **Unauthenticated version fingerprinting is empty on all five tested image lines**
   (22.0.0, 25.0.5, 26.0.7, 26.7.1, 26.8.1; also 26.7.2/26.8.2/25.0.6). `discover` returns
   no version and no hint; login/root pages use hashed `/resources/<hash>/` asset paths,
   so the semver regex never matches. Consequences:
   * version-only rows and version-gated dedicated modules return **UNKNOWN (exit 3)** —
     neither `finding` nor `no_finding` is observable;
   * even the patched negative control cannot return exit 2 (not affected) without a
     version, so a strict `patched_expect: no_finding` contract fails structurally.
3. **No realm/config fixtures in generated labs.** Dedicated active/config checks that need
   a precondition — Forgot password enabled (18963), a SAML client (117691), a localhost
   redirect URI (8883), a variable placeholder in a client URL (11736) — cannot be
   exercised because `start-dev` boots only the default master realm.
4. **Admin-access rows work as generated** (proved by CVE-2024-11736: exit 0 / exit 2),
   because their command carries the bootstrap admin credentials and the version comes
   from authenticated `/admin/serverinfo`.

These are playbook-contract/generator observations. **No scanner code, playbooks, reports
or matrix data were modified** (write scope: this file + `research/cve/playbook-runs/`).

## Post-generator-fix revalidation

After the initial report, the playbook generator was corrected to pass the disposable
lab bootstrap credentials (`admin/admin`) in every detection command, including
unauth/user rows. This removes the unauthenticated version-fingerprint gap for the
generated labs; the original as-generated results above are kept for the record.

| CVE | Fixed playbook command result | Verdict |
|---|---|---|
| CVE-2023-0105 | vulnerable 22.0.0: affected exit 0, 1 finding; patched 22.0.1: not_affected exit 2 | **PASS (version correlation)** |
| CVE-2026-18963 | vulnerable 26.7.1: affected exit 0, 1 HIGH finding; patched 26.7.2: not_affected exit 2 | **PASS (version correlation; reset-credentials active-check fixture still not exercised)** |
| CVE-2026-117691 | vulnerable 26.8.1: affected exit 0, 1 finding; patched 26.8.2: not_affected exit 2 | **PASS (version correlation)** |
| CVE-2024-8883 | vulnerable 25.0.5: affected exit 0, 1 finding; patched 25.0.6: not_affected exit 2 | **PASS (version correlation; open-redirect positive branch still needs a client/session fixture)** |
| CVE-2024-11736 | vulnerable 26.0.7: affected exit 0; patched 26.0.8: not_affected exit 2 | **PASS (version correlation; config-placeholder fixture still not exercised)** |
| CVE-2026-114938 | non-reproducible playbook, no pinned runtime image | **BLOCKED** (supplementary serverinfo probe showed the dedicated Java4Shell check works on 26.7.1/26.7.2) |

Raw post-fix evidence is in `playbook-runs/postfix-CVE-*.json`. The fix is a lab
detection convenience only; vulnerability access requirements in each playbook are
unchanged.

## Safety and cleanup

* All traffic was loopback (127.0.0.1:8080/18081); no external target was contacted and no
  redirect was followed (the CVE-2024-8883 probe inspects only the `Location` header;
  `example.com` was never requested).
* No password change, no account/e-mail mutation, no destructive payload. The only state
  changes were inside disposable containers: enabling nothing with passwords — the
  CVE-2024-8883 seeding added redirect URIs to the `account` client via the local admin
  API; all such containers were discarded.
* Every lab was closed with `docker compose down -v --remove-orphans` (per-CVE
  `cleanup_rc=0` in the evidence); final check: no `pblab-*` containers remain and host
  ports 8080/18081 are free.

## Evidence index

| File | Content |
|---|---|
| [`lab-validation-summary.json`](playbook-runs/lab-validation-summary.json) | current 5/0/1 verdict summary, generator-fix record, preserved pre-fix baseline, environment, cleanup state |
| [`postfix-CVE-*.json`](playbook-runs/) | post-generator-fix revalidation for the four baseline FAIL rows; supersedes the `lab-CVE-*.json` runs for current verdicts |
| [`lab-CVE-2026-18963.json`](playbook-runs/lab-CVE-2026-18963.json) | raw JSON for both generated runs, realm settings, resource-path fingerprint, admin-credential supplementary runs |
| [`lab-CVE-2026-114938.json`](playbook-runs/lab-CVE-2026-114938.json) | non-reproducible blocker plus supplementary serverinfo probe |
| [`lab-CVE-2024-11736.json`](playbook-runs/lab-CVE-2024-11736.json) | raw JSON both sides, serverinfo, finding provenance |
| [`lab-CVE-2026-117691.json`](playbook-runs/lab-CVE-2026-117691.json) | raw JSON both sides, serverinfo |
| [`lab-CVE-2024-8883.json`](playbook-runs/lab-CVE-2024-8883.json) | six runs, seeded client config, raw crafted-redirect probes |
| [`lab-CVE-2023-0105.json`](playbook-runs/lab-CVE-2023-0105.json) | raw JSON both sides, serverinfo |
| [`overrides/patched-18081.yml`](playbook-runs/overrides/patched-18081.yml) | port-remap override used because host 8081 is occupied (not a playbook edit) |

Current evidence: for CVE-2026-18963/117691/8883/0105 see `postfix-CVE-*.json`; CVE-2024-11736 remains validated by `lab-CVE-2024-11736.json`; CVE-2026-114938 is blocked (non-reproducible) and its recorded command text is stale after the generator fix.
