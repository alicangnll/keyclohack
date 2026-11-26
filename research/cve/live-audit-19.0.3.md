# Live audit: keyclohack against keycloak 19.0.3

**Task:** task-26 — expert live validation of keyclohack against a disposable local Keycloak 19.0.3.
**Auditor:** rangeauditor (delegated agent for root lead).
**Date:** 2026-11-26, 09:03–09:15 UTC (12:03–12:15 Europe/Istanbul, +03:00).
**Repo state:** HEAD `f456369` — *matrix: show unbounded Min for bare-upper-bound branches* — worktree clean at audit time.
**Machine-readable companion:** [live-audit-19.0.3.json](live-audit-19.0.3.json) (all counts, CVE deltas, per-finding evidence, playbook table).

## 1. Verdict

| Check | Result |
|---|---|
| Keycloak 19.0.3 lab up on `127.0.0.1:18090`, admin/admin bootstrap | **PASS** |
| Independent admin token + `/admin/serverinfo` = 19.0.3 | **PASS** |
| Scan A: `--brute` discovers admin/admin, recovers token, later modules use it | **PASS** |
| Brute finding carries `role=admin` / `admin_api=true` / `serverinfo_version=19.0.3` | **PASS** |
| Scan B: explicit admin credentials, clean CVE baseline | **PASS** |
| Expected CVEs for 19.0.3 from matrix ranges vs scanner findings | **PASS — 212 / 212 exact, 0 missing, 0 extra** |
| CVE-2023-6544 / CVE-2023-6717 expected **and** reported for 19.0.3 | **PASS** |
| CVE-2025-14778 **not** reported for 19.0.3 (range starts 26.0.0) | **PASS** (see residual risk R1) |
| `required_access` / `exploitability` / `impact` populated on version findings | **PASS for 209/209 version findings** (3 dedicated findings lose access/exploit metadata — A4) |
| 10+ reproducible playbooks validated | **PASS: 11 full pair validations live + 1 vulnerable-side-only + corpus static validation** (296/308 not started live — explicitly not claimed) |
| Safety / cleanup | **PASS — loopback only, no exploit payloads, lab container and all compose projects removed** |

No false positives and no false negatives against the declared matrix/embedded-DB expectation. Five low/medium
metadata inconsistencies and one advisory-data interpretation risk are documented in §9 and §10.

## 2. Environment

| Item | Value |
|---|---|
| Host | macOS 26 (Darwin arm64), Docker engine **28.0.1**, Docker Compose **v2.33.1-desktop.1** |
| Scanner | `./bin/keyclohack` **v1.30.0**, commit `f456369`, built 2026-11-26T09:07:03Z, go1.24.1 darwin/arm64 |
| Matrix | [reports/cve-matrix.json](../../reports/cve-matrix.json) — 382 rows, regenerated at `f456369` |
| Lab image | `quay.io/keycloak/keycloak:19.0.3` (local image id `748e1d59a25b`) |
| Lab container | `kc-audit-1903`, id `6ef1aa76671a…`, host **18090** → container 8080 |
| Bootstrap | `KEYCLOAK_ADMIN=admin` / `KEYCLOAK_ADMIN_PASSWORD=admin`, command `start-dev` |
| Network scope | loopback only (`127.0.0.1`); no external target was scanned, no destructive exploit was sent |
| Raw evidence | `/tmp/keyclohack-audit/{baseline2,brute2,playbook-live}/` (ephemeral; key excerpts are reproduced below and in the JSON) |

Setup:

~~~bash
docker run -d --name kc-audit-1903 -p 18090:8080 \
  -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:19.0.3 start-dev
make build          # -> bin/keyclohack v1.30.0 (commit f456369)
~~~

## 3. Independent baseline evidence (before any scan)

Keycloak 19.0.3 **does not disclose its version unauthenticated**, which is why the brute path matters:

| Probe | Result |
|---|---|
| `GET /admin/serverinfo` without token | **HTTP 401** `{"error":"HTTP 401 Unauthorized"}` |
| `./bin/keyclohack discover -u …` | `version=""`, `Authenticated=false` (only hint: *"admin console uses the keycloak.v2 theme (consistent with >=19)"*) |
| Admin token via ROPC (`client_id=admin-cli`, admin/admin) | **HTTP 200**, access_token issued |
| Authenticated `GET /admin/serverinfo` | **HTTP 200** — `version=19.0.3`, `javaVersion=11.0.17`, `javaVendor=Red Hat, Inc.` |

## 4. Scan A — brute discovers admin/admin, later modules reuse the token

Command:

~~~bash
./bin/keyclohack scan -u http://127.0.0.1:18090 \
  --brute --brute-users admin --brute-passwords admin \
  --format json,sarif,markdown -o /tmp/keyclohack-audit/brute2 --progress never --no-banner
~~~

Relevant log sequence:

~~~text
discovery complete ... version="" authenticated=false
starting brute force mode=combo realms=[master]
exact Keycloak version recovered with brute-forced admin credentials realm=master username=admin version=19.0.3
brute force finished realms=1 attempts=5 successes=1
running modules count=115 concurrency=8
scan finished findings=263 critical=1 high=58 duration=14029
~~~

* Brute module: **5 attempts, 1 success**, realm `master`, 862 ms.
* After the success the target becomes `version=19.0.3`, `version_source="admin/serverinfo (authenticated)"`, `Authenticated=true`, and all 115 non-brute modules run with the recovered token — identical non-CVE result set to scan B (verified by finding fingerprint diff: only `core-brute` differs).
* Report files: `keyclohack-127.0.0.1-20261126-120722.json`, `.md`, `.sarif` (SARIF 2.1.0, 263 results).

**Recovered-credential finding** (`core-brute`, critical, confidence *certain*):

| Field | Value |
|---|---|
| endpoint | `http://127.0.0.1:18090/realms/master/protocol/openid-connect/token` |
| evidence | `realm="master" client_id="admin-cli" username="admin" password="admin"; role="admin" roles=[] admin_api=true serverinfo_version=19.0.3` |
| extracted.role | **admin** |
| extracted.admin_api | **true** |
| extracted.serverinfo_version | **19.0.3** |
| extracted.roles | `""` (empty) |

The empty `roles` list is accurate for this token: the Keycloak 19.0.3 `admin-cli` direct-grant JWT
contains no `realm_access`/`resource_access` claims (decoded independently), so the scanner cannot label the
role from claims; it correctly upgrades `role` to **admin** only after authenticated /admin/serverinfo returns 200 (A2).
Response evidence in the JSON report redacts the access/refresh/id tokens as `[redacted]`; the plaintext password of
the guessed credential is of course present (A7).

## 5. Scan B — explicit credentials clean baseline

~~~bash
./bin/keyclohack scan -u http://127.0.0.1:18090 \
  --admin-user admin --admin-password admin \
  --format json,markdown -o /tmp/keyclohack-audit/baseline2 --progress never --no-banner
~~~

Target: `version=19.0.3`, `version_source="admin/serverinfo (authenticated)"`, `Authenticated=true`.
Stats: **262 findings** — 0 critical, 58 high, 135 medium, 40 low, 29 info. 115 modules, **0 module errors**.
Findings by category: 212 cve, 37 misconfig, 12 recon, 1 exposure.

`core-cve-database` itself emitted **212** version findings; final CVE findings are also **212** because three
version findings were superseded by their dedicated active checks (see §7, A4).

## 6. Expected vs observed CVE audit

### Method

1. Extracted all **382** rows of [reports/cve-matrix.json](../../reports/cve-matrix.json).
2. Parsed every row's `ranges` with the same semantics as `internal/cvedb.ParseRange`: comma/semicolon-separated
   branches are OR-ed intervals, and a **bare `< X` / `<= X` branch matches all older versions**.
3. Evaluated the parsed intervals for **19.0.3** (independent Python implementation, not the scanner code; cross-checked
   against the embedded DB expectation below).
4. Cross-checked the resulting set against the embedded advisory database (`internal/cvedb/{cves,extras,meta}.json`,
   362 advisories) parsed with the scanner's own range rules.

### Expected set

| Metric | Value |
|---|---|
| Matrix rows | 382 |
| Rows with usable range(s) | 331 |
| Rows without a Keycloak-server range | 51 (classified below) |
| **CVEs expected to affect 19.0.3** | **212** |
| Embedded-DB advisories | 362 |
| CVEs expected from embedded DB | **212** — set identical to matrix expectation |

Rows without a range (none can be shown to affect 19.0.3): 23 component/dependency-only,
11 unknown-range (no upstream Keycloak-server range yet), 2 RHBK-downstream-only (>= 26.4),
12 exact-version/tool-scoped NVD CPE rows (<= 9.0.13), 3 CVEProject exact `= 3.4.0` rows.

**Important property of this expected set:** all 212 matches are driven by advisory branches that carry *only an
upper bound* (e.g. `< 22.0.10`, `<= 26.4.7`) — 19.0.3 is older than every maintained-line lower bound. That is
exactly the “Min unbounded” case fixed in `f456369` (see §8); the expected set would be wrong if the matrix
displayed a `Min` of 23.0.0 for those rows.

### Observed set

Scan A and scan B produce the **same 212 unique CVE IDs** (verified: set equality, plus per-finding diff shows only the
`core-brute` finding differs between the scans).

| Metric | Value |
|---|---|
| Unique CVE findings observed | **212** |
| by source | 209 `core-cve-database` (version), 3 dedicated active checks |
| by required access | 69 unauth, 79 user, 61 admin, 3 dedicated findings without extracted access |
| by severity | 55 high, 125 medium, 31 low, 1 info |
| by matrix category | auth-bypass 74, info-disclosure 33, takeover 22, dos 20, other 16, saml 11, jwt 10, xss 10, open-redirect 6, path-traversal 4, rce 3, ssrf 3 |

### Delta

| Delta | Count |
|---|---|
| Expected by matrix, **not reported** (false negatives) | **0** |
| Reported, **not expected** by matrix (false positives) | **0** |
| Expected by embedded DB, not reported | 0 |
| Reported, not expected by embedded DB | 0 |
| Duplicate CVE IDs across findings | 0 |

The complete expected/observed CVE lists with per-CVE matrix metadata and finding evidence are in
[live-audit-19.0.3.json](live-audit-19.0.3.json) under `expected` / `observed` / `deltas`.

## 7. Enrichment fields on version findings

For the **209** `core-cve-database` version findings:

| Check | Result |
|---|---|
| `extracted.required_access` present | **209/209** |
| `extracted.exploitability` present | **209/209** |
| `impact` non-empty | **209/209** |
| `required_access` equals matrix `auth` | **209/209** |
| `exploitability` equals matrix `exploitability` | **209/209** |
| access distribution | unauth 69, user 79, admin 61 |
| exploitability distribution | version 198, check 8, poc 2, ready 1 |
| specific vs generic impact text | 55 specific, **154 generic heuristic fallback** |

Evidence lines are fully populated in the documented shape, e.g. CVE-2023-6544:

~~~text
detected Keycloak 19.0.3 matches advisory range(s): < 22.0.10 OR >= 23.0.0, < 24.0.3 |
required_access=user | exploitability=version (version-only correlation; no exploit attempted) |
active_check=none (version-only) | public_poc=false | version-based correlation only, no exploit was attempted
~~~

Three CVEs are reported by dedicated modules instead of the version finding (the engine drops the superseded version
finding when a dedicated finding covers the same CVE): CVE-2022-4137 (`core-xss-cve-2022-4137`, *certain*, rendered
`javascript:` anchor evidence on 19.0.3), CVE-2024-3656 (`core-broken-access-cve-2024-3656`, *tentative*),
CVE-2023-0264 (`core-session-hijack-cve-2023-0264`, *tentative*). These three have `impact` populated but
`Extracted=null` — the only metadata gap found (A4).

The impact classifier is keyword-based; descriptions that describe XSS/auth-bypass without the exact phrases receive the
generic sentence `The vulnerability may allow an attacker to compromise the affected Keycloak deployment.` — this
includes both focus CVEs CVE-2023-6544 and CVE-2023-6717 (A5). Populated, but not CVE-specific.

## 8. Focus CVEs

### CVE-2023-6544 and CVE-2023-6717 — expected and reported for 19.0.3

| Item | CVE-2023-6544 | CVE-2023-6717 |
|---|---|---|
| Matrix row ranges | `< 22.0.10; >= 23.0.0, < 24.0.3` | `< 22.0.10; >= 23.0.0, < 24.0.3` |
| Matrix min/max after fix | **Min unbounded**, max 24.0.3 | **Min unbounded**, max 24.0.3 |
| 19.0.3 inside the `< 22.0.10` branch | yes | yes |
| Scanner finding | `core-cve-2023-6544`, medium, firm | `core-cve-2023-6717`, high, firm |
| required_access / exploitability | `user` / `version` (= matrix) | `admin` / `version` (= matrix) |
| OSV/GHSA confirmation | [GHSA-46c8-635v-68r2](https://api.osv.dev/v1/vulns/GHSA-46c8-635v-68r2): introduced **0**, fixed **22.0.10**; plus 23.0.0–24.0.3 | [GHSA-8rmm-gm28-pj8q](https://api.osv.dev/v1/vulns/GHSA-8rmm-gm28-pj8q): introduced **0**, fixed **22.0.10**; plus 23.0.0–24.0.3 |

**The earlier misleading “Min 23.0.0” display — explained and fixed.** The generator's `parse_ranges()` used to take
the smallest lower bound across *all* branches (`23.0.0` from `>= 23.0.0, < 24.0.3`) even though the other branch was
a bare `< 22.0.10` that affects every older release. Commit `f456369` (*"matrix: show unbounded Min for
bare-upper-bound branches"*) now marks such rows unbounded; the patch shows exactly:

~~~diff
       "cve": "CVE-2023-6717",
-      "min_version": "23.0.0",
+      "min_version": "",
       "cve": "CVE-2023-6544",
-      "min_version": "23.0.0",
+      "min_version": "",
~~~

[reports/cve-matrix.md](../../reports/cve-matrix.md) now renders `unbounded` for both rows, and
[reports/cve-matrix.csv](../../reports/cve-matrix.csv) leaves the Min column empty. Note this was a **matrix/report
display bug only** — the scanner always correlated using the raw advisory ranges and already reported both CVEs on
19.0.3. The unit test `internal/cvedb/cvedb_test.go` pins `CVE-2023-6717 / 19.0.3 = affected`.

### CVE-2025-14778 — correctly NOT reported for 19.0.3

| Item | Value |
|---|---|
| Matrix ranges | `>= 26.0.0, < 26.2.13; >= 26.5.0, < 26.5.3; >= 26.3.0, < 26.4.9` |
| Embedded DB ranges | identical |
| 19.0.3 vs declared range | not affected (below the 26.0.0 lower bound) |
| Scanner finding for 19.0.3 | **none — confirmed not reported** (also absent from the 212-CVE observed set) |

This is intentional and unit-tested: `internal/cvedb/cvedb_test.go` asserts `19.0.3 = false`, `25.0.0 = false`,
`26.0.0 = true` (commit `a45f331`, *"Branch-aware: the first branch must not swallow pre-26 releases"*). See residual risk
**R1** for the GHSA/OSV literal-reading discrepancy.

## 9. False positives / false negatives / metadata issues

* **False positives: none.** 0 observed CVEs outside the matrix-expected set. The only non-CVE additions vs the
  baseline are the true-positive `core-brute` finding (admin/admin accepted) and the existing misconfig/recon findings.
* **False negatives: none against the declared matrix/DB expectation.** 0 expected-but-missing CVEs. Residual risk
  classes are in §10.
* **Severity metadata mismatches (5, none changes the CVE ID):**

| CVE | Matrix severity | Emitted finding severity | Cause |
|---|---|---|---|
| CVE-2023-0264 | high | low | dedicated module hardcodes Low |
| CVE-2022-4137 | high | medium | dedicated module hardcodes Medium |
| CVE-2026-107123 | medium | high | embedded-DB CVSS/severity differs from regenerated matrix |
| CVE-2026-15571 | medium | high | same |
| CVE-2026-18212 | medium | high | same |

* Other anomalies — see §11 (A1–A7).

## 10. Residual risk / limitations

| ID | Risk | Detail |
|---|---|---|
| R1 | **CVE-2025-14778 advisory-range interpretation** | The live GHSA API range for the first branch is `< 26.2.13` and OSV converts it to *introduced 0 → fixed 26.2.13*, which literally includes 19.0.3. Matrix/DB constrain it to `>= 26.0.0` by design (branch-aware interpretation, unit test). Behaviour matches the declared matrix expectation (not reported). If the GHSA literal reading is authoritative, **19.0.3 would be a false negative for this one CVE**; needs data-owner reconciliation (GHSA/CNA), not a scanner code change. |
| R2 | 51 matrix rows without a Keycloak-server range | Not expected for 19.0.3 by the matrix. Two unknown-range rows carry a max-only hint that would include 19.0.3 under a naive upper-bound reading (CVE-2025-5416 max 26.5.4, CVE-2026-14781 max 26.8.0) — deliberately not correlated until an upstream range is published. |
| R3 | Version findings are correlation-only | All 209 version findings are `confidence=firm`, no exploit attempted; they assert version applicability, not live exploitability. 3 dedicated checks produced active findings on the lab. |
| R4 | Unauthenticated version detection is impossible on 19.0.3 | `/admin/serverinfo` = 401, discovery version empty. CVE correlation needs credentials; the `--brute` path is what made correlation possible in this lab. |
| R5 | Lab scope | Single-realm (`master`), HTTP (no TLS), `start-dev`, stock realm — no client/SAML/IdP fixtures. Findings depending on custom configuration cannot appear. |

## 11. Anomalies (bugs / quality observations)

| ID | Sev | Summary |
|---|---|---|
| A1 | low | Brute-derived auth is indistinguishable in report metadata: both scans show `version_source="admin/serverinfo (authenticated)"`; only the brute finding records that the token came from guessing. |
| A2 | info | `roles=[]` while `role=admin`: the 19.0.3 admin-cli token has no role claims (verified by decoding the JWT); the scanner correctly derives admin from /admin/serverinfo 200. Not a bug, but the evidence string can look contradictory. |
| A3 | medium | 5 severity mismatches between matrix enrichment and emitted severity (§9 table). |
| A4 | low | 3 dedicated CVE findings lack `extracted.required_access`/`exploitability` (CVE-2022-4137, CVE-2024-3656, CVE-2023-0264); consumers of the enrichment fields lose metadata for 3/212 CVE findings. |
| A5 | low | Heuristic `cveImpact()` returns the generic sentence for 154/209 version findings, including both focus CVEs; impact is populated but not CVE-specific. |
| A6 | info | `core-cve-2026-114938` (Java4Shell) correctly did not fire: the check targets OpenJDK 17/21/25/27 and 19.0.3 ships Java 11.0.17. |
| A7 | info | The machine-readable report stores the discovered password in plaintext (`extracted.password`, request body); expected for credential findings, but report files should be treated as secrets. Tokens in HTTP evidence are `[redacted]`. |

No command failures or blockers occurred. Docker, network access to loopback, the build, both scans, the 5 playbook
compose projects and the OSV/GitHub advisory fetches all succeeded.

## 12. Playbook validation (whole corpus static + 48 live, not all live)

**Static validation (whole corpus) — both scripts exit 0:**

* `python3 scripts/validate-playbooks.py` → `RESULT: OK`: 382 matrix CVEs / 382 folders, **308 reproducible labs**, 74
  non-reproducible, 20 dedicated-check rows, 2 lab-verified rows, 32 089 checks executed.
* `python3 scripts/run-playbooks.py --validate` → `RESULT: OK`: every playbook statically runnable and every detection
  command safe; scanner binary ready.

**Live Docker validation — 11 CVEs fully validated (vulnerable → patched), 1 vulnerable side only.**
Each run started the generated `playbooks/<CVE>/docker-compose.yml` (unmodified) with a /tmp override remapping host
ports `8080→18085` and `8081→18086` (host 8081 is occupied by an unrelated container), ran the playbook
`detection.command` verbatim against both services, and tore down with `docker compose down -v --remove-orphans`.
Exit codes: **0 = affected/finding, 2 = not affected/no finding**.

| CVE | Access | Vulnerable image → result | Patched image → result | Verdict |
|---|---|---|---|---|
| CVE-2026-117691 | unauth | 26.8.1 → exit 0, affected, 1 INFO (SAML usage unconfirmed) | 26.8.2 → exit 2, none | **PASS** |
| CVE-2026-92856 | user | 26.8.1 → exit 0, 1 medium | 26.8.2 → exit 2, none | **PASS** |
| CVE-2026-96448 | admin | 26.8.1 → exit 0, 1 medium | 26.8.2 → exit 2, none | **PASS** |
| CVE-2026-107123 | unauth | 26.8.1 → exit 0, 1 high | 26.8.2 → exit 2, none | **PASS** |
| CVE-2026-18963 | unauth | 26.7.1 → exit 0, 1 high (version inside range, active check inconclusive) | 26.7.2 → exit 2, none | **PASS** |
| CVE-2026-15571 | user | 26.7.1 → exit 0, 1 high | 26.7.2 → exit 2, none | **PASS** |
| CVE-2024-11736 | admin | 26.0.7 → exit 0, 1 medium | 26.0.8 → exit 2, none | **PASS** |
| CVE-2024-11734 | unauth | 26.0.7 → exit 0, 1 high | 26.0.8 → exit 2, none | **PASS** |
| CVE-2024-8883 | unauth | 25.0.5 → exit 0, 1 medium | 25.0.6 → exit 2, none | **PASS** |
| CVE-2024-8698 | user | 25.0.5 → exit 0, 1 high | 25.0.6 → exit 2, none | **PASS** |
| CVE-2023-0105 | unauth | 22.0.0 → exit 0, 1 finding | 22.0.1 → exit 2, none | **PASS** |
| [CVE-2022-0225](../../playbooks/CVE-2022-0225/playbook.yaml) | user | **19.0.3 (the audit lab itself)** → exit 0, affected, 1 finding | 20.0.0 not pulled/started | **PARTIAL — vulnerable side verified only** |

* Live-verified table evidence (exit codes, versions, finding names, statuses) is embedded in the JSON under
  `playbooks.live.table`; raw per-run JSON/exit files were captured in `/tmp/keyclohack-audit/playbook-live/`.
* **Additional whole-project batch (after the 19.0.3 audit):** the five locally available image pairs were run with
  full scans and `--brute-users admin --brute-passwords admin`. All **48 CVEs in those 5 groups passed on both
  vulnerable and patched sides** (0 fail): 26.8.1→26.8.2 (37 CVEs), 26.0.7→26.0.8 (2), 26.7.1→26.7.2 (6),
  25.0.5→25.0.6 (2), 22.0.0→22.0.1 (1). Evidence: [live-playbook-batch.json](live-playbook-batch.json).
  Combined live result: **48 PASS + 1 PARTIAL (CVE-2022-0225) + 0 FAIL**.
* **No claim is made that all 308 reproducible playbooks were run live**: 48 were validated live on both sides, 1 on the
  vulnerable side only; the remaining **260 reproducible playbooks were validated statically only**. 74 non-reproducible
  rows are explicitly excluded from live claims. This is a disk/time limitation, not a pass claim: 96 required Keycloak
  image tags are not present locally (11 GB free), so pulling every lab would require a separate batch environment.
* All compose projects were removed cleanly; **no `pbaudit-*` or `pbbatch-*` containers or networks remain**.
* The dedicated checks for CVE-2026-18963/CVE-2026-117691 return a version-correlation INFO/HIGH finding when the
  precondition fixture (reset-password flow / SAML client) is absent — the playbook `vulnerable_expect: finding` is met,
  but the active half remains fixture-limited, consistent with the earlier lab report in
  [playbook-labs.md](playbook-labs.md).

## 13. Safety and cleanup

* All traffic was loopback (`127.0.0.1:18090` and the four `127.0.0.1:1808x` playbook ports). No external host was
  scanned; advisory data was fetched read-only from OSV/GitHub APIs.
* No destructive exploit, no password/account change, no external redirect followed. The only state change was the
  disposable lab itself; brute force tested exactly the two operator-supplied candidates (`admin`/`admin`).
* Teardown: `docker rm -f kc-audit-1903` → *no keycloak/pbaudit containers remain*; ports 18090/18085/18086 free;
  no audit docker networks remain.
* Only the two task deliverables were written in the repository; all raw evidence lived under /tmp.

## 14. Reproduction appendix

~~~bash
# lab
docker run -d --name kc-audit-1903 -p 18090:8080 \
  -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:19.0.3 start-dev

# scanner
make build
./bin/keyclohack scan -u http://127.0.0.1:18090 \
  --admin-user admin --admin-password admin --format json -o /tmp/kch-baseline --progress never
./bin/keyclohack scan -u http://127.0.0.1:18090 \
  --brute --brute-users admin --brute-passwords admin --format json,sarif -o /tmp/kch-brute --progress never

# playbook pair example (no playbook edits; /tmp override remaps host ports)
docker compose -p pbaudit-268 \
  -f playbooks/CVE-2026-117691/docker-compose.yml \
  -f /tmp/keyclohack-audit/ports-override.yml up -d
./bin/keyclohack cve CVE-2026-117691 -u http://127.0.0.1:18085 --json --admin-user admin --admin-password admin
./bin/keyclohack cve CVE-2026-117691 -u http://127.0.0.1:18086 --json --admin-user admin --admin-password admin
docker compose -p pbaudit-268 -f playbooks/CVE-2026-117691/docker-compose.yml \
  -f /tmp/keyclohack-audit/ports-override.yml down -v --remove-orphans

# cleanup
docker rm -f kc-audit-1903
~~~
