# Playbook coverage and local lab harness

Static coverage reporting for the generated per-CVE playbook corpus plus a safe,
opt-in local Docker harness for running one lab at a time.

This document covers two scripts and their artifacts:

| Path | Role |
|------|------|
| `scripts/playbook-coverage.py` | Static, offline report generator over `playbooks/*/playbook.yaml` |
| `scripts/run-playbooks.py` | Safe local Docker/scan harness (opt-in; never run implicitly) |
| `reports/playbook-coverage.json` | Machine-readable per-CVE coverage records + summary + gaps |
| `reports/playbook-coverage.md` | Human-readable report: summary cards, access breakdown, gaps, full table |
| `reports/playbook-coverage.html` | Self-contained filterable report (single file, no external assets) |
| `research/cve/playbook-runs/*.json` | Raw harness/lab evidence (written by the runner or the lab-validation task) |

The corpus itself is documented in [PLAYBOOKS.md](PLAYBOOKS.md): schema, version
selection, image-tag snapshot and detection-command rules. The independent
corpus validator is `scripts/validate-playbooks.py`. This document does not
duplicate that contract; it explains how coverage is measured and how a lab may
be executed safely.

## Relationship to the live lab-validation task

The coverage generator is **static**: it never starts Docker, never contacts a
target and never executes a detection command. Live validation belongs to the
lab-validation task (task-25) and is recorded in `research/cve/playbook-labs.md`
plus raw evidence under `research/cve/playbook-runs/`.

Status semantics combine upstream provenance with live evidence:

- Every playbook has a `detection.lab_verified` flag from the generator; it is
  upstream provenance from the CVE matrix/lab write-ups, **not** an end-to-end
  result of this corpus. The report shows it in the "Lab (playbook)" column and
  in `summary.lab_verified_declared`.
- Per-CVE `coverage.lab_validation` (and the "Labs verified" card) is filled only
  from live evidence: `research/cve/playbook-labs.md` plus structured files under
  `research/cve/playbook-runs/` (per-CVE `lab-<CVE>.json`, the aggregate
  `lab-validation-summary.json`, and any `<CVE>.json` written by
  `scripts/run-playbooks.py`). Labs without evidence stay `not yet validated`.
- Evidence is compared with the current playbook detection command. Evidence
  collected before a corpus/detection-command revision is marked `stale` so a
  pass/fail is never attributed to a command the lab did not actually run.
- The harness writes `research/cve/playbook-runs/<CVE>.json`. The lab-validation
  task writes `lab-<CVE>.json` files and `overrides/` in the same directory; the
  layouts do not collide and the coverage generator accepts both patterns.

## Current coverage snapshot

Regenerate with `python3 scripts/playbook-coverage.py` to refresh these numbers;
the JSON inputs digests make the exact corpus auditable.

| Metric | Count |
|--------|-------|
| Matrix CVEs (`reports/cve-matrix.json`) | **382** |
| Playbook folders (`playbooks/<CVE>/`) | **382** |
| `playbook.yaml` files parsed | **382** |
| `docker-compose.yml` files parsed | **382** |
| Reproducible labs (`reproducible: true`) | **309** |
| Non-reproducible rows (explicit marker, no lab claimed) | **73** |
| Rows with a dedicated active/config check | **20** |
| Runnable active checks (dedicated check + reproducible lab) | **18** |
| Detection commands present | **382** |
| Runnable commands (reproducible lab + command) | **309** |
| Automated `vulnerable_expect: finding` | **303** |
| Manual `vulnerable_expect` | **79** |
| Clean negative controls (`patched_expect: no_finding`) | **234** |
| Manual `patched_expect` | **148** |
| Playbook-declared lab verification (matrix `lab_verified`) | **2** |
| End-to-end lab verified (live evidence) | **5** |
| End-to-end lab failed (live evidence) | **0** |
| End-to-end lab blocked (live evidence) | **1** |
| Live evidence collected before the current detection-command revision (stale) | **1** |
| Reproducible labs not yet validated | **303** |
| Static checks executed / errors | **26160 / 0** |

Coverage status: `runnable` 303, `runnable_manual` 5, `not_reproducible` 74,
`invalid` 0.

Access breakdown (all CVEs / reproducible labs / non-reproducible / active
checks / runnable active checks):

| Access | CVEs | Reproducible | Non-reproducible | Active checks | Runnable active checks |
|--------|------|--------------|------------------|---------------|------------------------|
| unauth | 128 | 102 | 26 | 12 | 11 |
| user | 139 | 118 | 21 | 6 | 5 |
| admin | 101 | 88 | 13 | 2 | 2 |
| unknown | 14 | 0 | 14 | 0 | 0 |

Severity (overall / reproducible): critical 13/6, high 96/73, medium 231/189,
low 41/39, info 1/1. Image families: 26.x 217, 17.x-25.x 49, 5.x-16.x 42.
Distinct pinned tags: 74 vulnerable, 73 patched.

Non-reproducible labs by reason: component/dependency-scoped advisory **34**,
no image tag inside the affected range **21**, no published patched tag above
the range **12**, advisory range unknown **7**.

Detection commands in the current corpus append the disposable lab bootstrap
credentials (`--admin-user admin --admin-password admin`) for every access level
so authenticated version fingerprinting is deterministic; this is a lab
convenience, not an access requirement for exploiting the CVE. The harness only
ever sends those credentials to a validated local lab.

## Live lab results (task-25)

The live validation task exercised six representative playbooks on local Docker
only (loopback targets, all labs torn down). Evidence:
[research/cve/playbook-labs.md](../research/cve/playbook-labs.md) and
[research/cve/playbook-runs/](../research/cve/playbook-runs/).

| CVE | Verdict | Expectation met | Stale | Note |
|-----|---------|-----------------|-------|------|
| CVE-2023-0105 | verified | yes | no | Post-fix revalidation: the version-only row resolves 22.0.0 affected and 22.0.1 clean through version correlation (the current command carries the lab bootstrap credentials). No dedicated check exists. |
| CVE-2024-8883 | verified | yes | no | Post-fix revalidation: 25.0.5 affected and 25.0.6 clean through version correlation; the open-redirect positive branch still needs a client/session fixture and is not what this pass proves. |
| CVE-2024-11736 | verified | yes | no | Admin-access playbook passed through version correlation (26.0.7 affected, 26.0.8 clean); the dedicated config module was not exercised. |
| CVE-2026-18963 | verified | yes | no | Post-fix revalidation: 26.7.1 affected and 26.7.2 clean through version correlation; the reset-credentials active-check fixture is still not exercised. |
| CVE-2026-114938 | blocked | - | yes | Non-reproducible row (`services: {}`); a supplementary admin `/admin/serverinfo` probe showed the dedicated Java4Shell check works end-to-end, but no playbook-pinned lab exists. The evidence predates the current detection command. |
| CVE-2026-117691 | verified | yes | no | Post-fix revalidation: 26.8.1 affected and 26.8.2 clean through version correlation; the version-gated SAML check still needs a SAML client/IdP fixture for its critical branch. |

Timeline: the original run used the pre-fix commands (which omitted the lab
bootstrap credentials) and produced 1 PASS / 4 FAIL / 1 BLOCKED. After the
generator appended the disposable lab bootstrap credentials, the live validation
task re-ran the affected playbooks; its `postfix-CVE-*.json` evidence now shows
**5 verified / 0 failed / 1 blocked** (summary status `5 verified, 0 failed, 1 blocked`).
The blocked `CVE-2026-114938` row is
non-reproducible and keeps `stale` evidence from the first run. "Verified" here
means the version-correlation half of the playbook contract matched, not that
the dedicated active/config fixtures were fully exercised; see the evidence
document for the residual coverage gaps.

## Coverage status semantics

| Status | Meaning |
|--------|---------|
| `runnable` | Reproducible lab and an automated vulnerable expectation (`finding`). The harness can compare the observation with the playbook contract. When `patched_expect` is `no_finding` a clean negative control is also asserted. |
| `runnable_manual` | Reproducible lab, but the expected result is `manual` because the matrix has no version-usable advisory range and no dedicated check. The lab builds; the scanner result needs human review. |
| `not_reproducible` | No Keycloak-server lab can be derived from the matrix (bundled dependency, no image tag inside the range, no patched tag, or unknown range). The compose file is a marker with `services: {}`, `x-non-reproducible: true` and no image/version claim. |
| `invalid` | Static validation failed for this row. It must be regenerated before it can be trusted; the report lists the errors. |

Additional per-CVE flags in the JSON record:

- `coverage.active_check` / `detection.active_check_modules` - the matrix names
  a dedicated non-destructive check for the CVE (module other than
  `core-cve-database`).
- `coverage.negative_control` - `patched_expect` is `no_finding`, i.e. an
  end-to-end pass/fail can be asserted for the patched service.
- `coverage.runnable_command` - the command that would run against a lab, or
  `null` for non-reproducible rows.
- `coverage.lab_validation` - `verified`, `failed`, `blocked`, `unknown` or
  `not yet validated` (see above), plus `coverage.lab_validation_source`,
  `coverage.lab_validation_detail` (expectation met, note/reasons, observations)
  and `coverage.lab_validation_stale` (true when the evidence predates the
  current detection command).
- `coverage.validation_errors` - static errors for this CVE (empty when valid).

### Gaps

The report's `gaps` block (JSON) and "Coverage gaps" section (Markdown/HTML)
count, with full CVE lists in JSON:

| Gap | Definition |
|-----|------------|
| `missing_playbooks` | Matrix CVE without a playbook folder. |
| `invalid_playbooks` | Row with static validation errors. |
| `non_reproducible_labs` | No Keycloak-server lab derivable; grouped by reason. |
| `no_dedicated_check` | Version-correlation only (no dedicated module named by the matrix). |
| `dedicated_but_not_runnable` | Dedicated check exists but the row is non-reproducible, so no lab. |
| `manual_vulnerable_expectation` | Non-reproducible rows plus reproducible rows without a version-usable range; no automated signal. |
| `no_clean_negative_control` | `patched_expect: manual` (inferred candidate tag or non-reproducible); no end-to-end assertion. |
| `reproducible_without_version_range` | Reproducible lab but the embedded advisory has no usable range and no dedicated check. |
| `labs_not_validated` | Reproducible labs still `not yet validated` (currently 303; excludes verified/failed/blocked rows). |
| `failed_or_blocked_labs` | Rows whose lab evidence says failed/blocked (currently 5: CVE-2023-0105, CVE-2024-8883, CVE-2026-114938, CVE-2026-117691, CVE-2026-18963). |

Non-reproducible rows are not "TODO" labs that can be fixed by adding an image:
the vulnerability lives in a bundled component, the affected line has no
published container image tag, or no patched tag exists yet. No version is
invented for them.

## Reports

### Generate and check

    python3 scripts/playbook-coverage.py            # write JSON + Markdown + HTML, print summary
    python3 scripts/playbook-coverage.py --check    # exit 1 if committed reports are stale
    python3 scripts/playbook-coverage.py --json     # print the JSON payload, write nothing
    python3 scripts/playbook-coverage.py --quiet    # summary only (still writes reports)

The output is deterministic: no timestamps are embedded, and the JSON records
the SHA-256 of `reports/cve-matrix.json` and of the whole playbook corpus
(`inputs.matrix_sha256` / `inputs.playbook_corpus_sha256`). `--check` compares
the generated bytes with the files on disk and is suitable for CI.

### JSON schema

Top-level keys: `schema_version`, `generator`, `source_of_truth`, `inputs`,
`summary`, `access_breakdown`, `severity_breakdown`, `image_families`,
`version_pins`, `lab_validation`, `gaps`, `static_validation`, `playbooks`.

Each `playbooks[]` record contains: `cve`, `title`, `severity`, `access`,
`matrix` (category, cvss, in_db, db_effective, dedicated, lab_verified, module,
affected), `playbook` (exists, parse_error, compose_exists, compose_error,
schema_version), `reproducible`, `version_basis`,
`non_reproducible_reason`/`non_reproducible_bucket`, `docker.vulnerable` and
`docker.patched` (image, version, port), `requirements`, `detection` (modules,
active_check_modules, command, vulnerable_expect, patched_expect, safe,
lab_verified, notes), and `coverage` (status, runnable, runnable_command,
active_check, negative_control, automated_vulnerable_expectation,
lab_validation, lab_validation_source, lab_validation_detail,
lab_validation_stale, validation_errors).

The top-level `lab_validation` block adds `results` (per-CVE verdict, evidence
path, `expectation_met`, `stale` flag and note) and `stale_evidence` (count of
evidence files collected before the current detection command). `inputs` lists
the evidence files it read.

### HTML report

`reports/playbook-coverage.html` is a single self-contained file: summary cards,
access/status breakdown cards, a searchable and sortable 382-row coverage table
with severity/access/coverage/lab-validation filters, and the gap tables. It has
no external dependencies and no target URLs beyond the local `<target>`
placeholder inside commands.

## The local lab harness

`scripts/run-playbooks.py` is the only script in this repository that may
execute a lab. It is **opt-in** and **never** invoked by the coverage generator
or by any other documentation step.

### Modes

| Mode | Example | Effect |
|------|---------|--------|
| List | `python3 scripts/run-playbooks.py --list --dedicated` | Read-only table/JSON of playbooks and lab coverage. |
| Validate | `python3 scripts/run-playbooks.py --validate` | Static schema/compose/command checks; no Docker. Exit 1 on errors. |
| Dry run | `python3 scripts/run-playbooks.py --run CVE-2026-18963 --yes --dry-run` | Prints the exact compose and detection commands; starts nothing, scans nothing, writes nothing. |
| Managed run | `python3 scripts/run-playbooks.py --run CVE-2026-18963 --yes` | Starts the generated local compose lab, waits for Keycloak, runs the safe detection command for vulnerable and (when expected) patched, compares expectations, always tears down, writes `research/cve/playbook-runs/<CVE>.json`. |
| Existing local lab | `python3 scripts/run-playbooks.py --run CVE-2026-18963 --target http://127.0.0.1:8080 --patched-target http://127.0.0.1:18081 --yes` | Runs the same safe command against an already-running local lab; starts and stops nothing. Useful when the default host ports 8080/8081 are occupied. |

Multiple CVEs can be requested with repeated `--run` or a comma-separated list:
`--run CVE-2026-18963,CVE-2024-11736`. `--limit N` caps the selection.

Filters for `--list` and `--run`: `--access unauth,user`, `--reproducible`,
`--non-reproducible`, `--dedicated`, `--lab-verified`, `--grep TEXT`,
`--limit N`. Unknown or filtered-out CVE ids are refused instead of silently
skipped.

### Managed-mode lifecycle

1. **Static checks** - the playbook must be valid, reproducible and inside
   `playbooks/<CVE>/`; compose must define exactly the prebuilt `vulnerable` and
   `patched` image services (no `build` context, no unexpected keys).
2. **Preflight** - Docker + `docker compose` must work; host ports `8080` and
   `8081` must both be free; `bin/keyclohack` must exist and be executable.
   Foreign containers are never stopped or reused.
3. **Start** - `docker compose -p keyclohack-<cve>-<random> -f playbooks/<CVE>/docker-compose.yml up -d --no-build`.
4. **Readiness** - poll `http://127.0.0.1:8080` (and `8081` when the patched
   expectation is automated) up to `--wait-timeout` seconds; accepts
   `/realms/master`, legacy `/auth/realms/master` or a root response < 500.
5. **Detect** - the playbook's `detection.command` is rendered by replacing
   `<target>` with the local URL and parsed with `shlex` (never a shell). For
   single-CVE rows the JSON output provides `status` (`affected` /
   `not_affected` / `unknown`), version and findings; the exit code is used as a
   fallback (0 affected, 2 not affected, 3 unknown).
6. **Compare** - `finding` must match `affected`; `no_finding` must match
   `not_affected`; `manual` is recorded without a pass/fail assertion.
7. **Teardown** - `docker compose ... down -v --remove-orphans` runs in a
   `finally` block, including on failures and Ctrl-C. Teardown failure is
   reported loudly and makes the run exit nonzero.
8. **Evidence** - write `research/cve/playbook-runs/<CVE>.json`.

Ports: the generated compose files are pinned to host ports `8080` (vulnerable)
and `8081` (patched). The harness never rewrites the generated compose or remaps
ports; if a port is busy, stop the process or use the existing-local-lab mode
with whatever ports that lab exposes.

### Options

| Flag | Meaning |
|------|---------|
| `--target URL` | Run against an existing local lab instead of managing compose. Loopback/`*.localhost` or RFC1918/link-local IP literals only. |
| `--patched-target URL` | Patched local lab URL for the negative control; requires `--target`. |
| `--yes` | Required for `--run` (explicit confirmation that Docker/scanning is intended). |
| `--dry-run` | With `--run`: print the plan only. No Docker, no scans, no result files. |
| `--json` | Machine-readable output for `--list`, `--validate` and `--run`. |
| `--timeout SECONDS` | Per-scan timeout (default 120). |
| `--wait-timeout SECONDS` | Keycloak readiness timeout per service (default 300). |
| `--output-dir DIR` | Result directory override (default `research/cve/playbook-runs`). Prefer the default for committed/collected evidence. |

Exit codes: `0` all automated comparisons matched (or the row is manual-only /
dry-run), `1` a comparison failed, execution failed or static validation failed,
`2` the request was refused by a safety guard or is a usage error.

### Result JSON fields

`schema_version`, `generator`, `run_id`, `generated_at`, `dry_run`, `mode`
(`managed-compose` or `external-local`), `cve`, `playbook` (path, compose file,
reproducible, access, severity, modules, command, expectations, safe), `lab`
(urls, pinned versions, compose project), `steps` (compose up, readiness waits,
teardown with durations), `observations.vulnerable` and
`observations.patched` (target, argv, exit code, observed status, version,
findings, expected, match, comparison, output tails), `verdict` (`pass`,
`fail`, `manual`, `error`, `dry-run`), `verdict_reason`, `comparisons`,
`teardown` (attempted, ok, exit code, output), `safety` (exploit payloads sent
false, self-registration used false, local targets only, compose from playbook
only).

## Safety rules

These are hard guarantees enforced in code, not conventions:

- `--run` refuses to proceed without `--yes`.
- Managed mode starts **only** the generated `playbooks/<CVE>/docker-compose.yml`
  for the requested CVE; the path is resolved and checked to be inside that
  folder, services must be prebuilt images, and `--no-build` is passed.
- No arbitrary hostnames or public IPs: targets must be loopback or private /
  link-local addresses. Credentials in target URLs are rejected.
- Detection commands must start with `./bin/keyclohack`, use `<target>` and must
  not embed URLs; only the validated local target is substituted.
- State-changing/exploit flags are refused: `--self`, `--brute`,
  `--show-evidence`, `--unsafe`, and shell metacharacter tokens are rejected.
  No exploit payload is ever sent; user-level rows stay safe because `--self`
  (temporary user registration) is deliberately never added.
- Admin bootstrap credentials in detection commands must be exactly the
  disposable lab pair `admin`/`admin`; the harness only sends them to a
  validated local lab. They are a lab convenience for deterministic version
  fingerprinting, not an access claim about the CVE.
- No shell is used anywhere: commands are argv lists via `subprocess.run`.
- Teardown is attempted for every managed run in a `finally` block, even after
  failures or Ctrl-C. A failed teardown is reported and makes the run nonzero.
- Results and logs are written only under the result directory (default
  `research/cve/playbook-runs/`).
- The static coverage generator never executes Docker or a detection command,
  and reports "not yet validated" until live evidence exists.

## Regenerate and validate

    python3 scripts/validate-playbooks.py            # independent corpus validator
    python3 scripts/playbook-coverage.py             # regenerate coverage reports
    python3 scripts/playbook-coverage.py --check     # report drift check
    python3 scripts/run-playbooks.py --validate      # harness static checks
    python3 scripts/run-playbooks.py --list --dedicated --json

Do not edit `reports/playbook-coverage.*` by hand; regenerate them. Do not edit
`playbooks/` by hand either (the generator owns it). Live lab evidence is owned
by the lab-validation task; this task only provides the tooling and the static
report.

## Limitations

- Coverage is a lab **contract** metric, not proof of exploitability. A
  `finding` expectation is a signal that the pinned vulnerable version and/or a
  dedicated safe check should flag the target; build/metadata drift can defeat
  version fingerprinting (the scanner then reports `unknown` rather than
  guessing).
- The 73 non-reproducible rows cannot be turned into labs by adding an image;
  do not invent versions or claim coverage for them.
- The 5 `runnable_manual` labs build but have no automated expectation; their
  scanner result needs human review.
- The 148 rows with `patched_expect: manual` have no clean negative control:
  the patched tag is an inferred later published tag or the row is
  non-reproducible, so no end-to-end pass/fail is asserted.
- Pinned image tags come from the 2026-11-26 registry snapshot; registry
  availability can change and is not asserted by a static report.
- Automated comparisons assume local loopback lab URLs; nothing here is meant
  for remote targets and the harness refuses them.
- Live evidence is a snapshot. When new evidence is written, regenerate the
  coverage reports and never attribute a stale result to the current corpus. The
  current six results contain one `stale` blocked row (`CVE-2026-114938`).
- Per-CVE evidence files take precedence over the aggregate
  `lab-validation-summary.json` when they disagree; keep the aggregate summary
  in sync after a re-run so readers see one verdict set.
