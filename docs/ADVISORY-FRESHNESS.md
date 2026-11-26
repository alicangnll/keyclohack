# Upstream advisory freshness

keyclohack ships an embedded Keycloak advisory database
(`internal/cvedb/cves.json`, `internal/cvedb/extras.json`) that is correlated with
detected server versions. New Keycloak CVEs are published upstream before a
maintainer refreshes that database, and upstream can also correct a fixed
version or add another release line to an existing advisory. This document
describes the read-only checker and the weekly GitHub Actions workflow that
surface that drift.

Components:

| Piece | Path |
|-------|------|
| Checker (Python 3 standard library only) | `scripts/check-advisory-freshness.py` |
| Weekly workflow | `.github/workflows/cve-freshness.yml` |
| Embedded advisory database | `internal/cvedb/cves.json`, `internal/cvedb/extras.json` |
| Published coverage matrix | `reports/cve-matrix.json` |
| Database refresher | `scripts/update-cve-db.py` |
| Offline data audit (unchanged) | `scripts/audit-cve-data.py` |

The checker never writes to the database, the matrix or Go code. It only reads
those files and prints/writes a report.

## What is compared

| Upstream source | Endpoint | Used for |
|-----------------|----------|----------|
| keycloak/keycloak GitHub security advisories | `https://api.github.com/repos/keycloak/keycloak/security-advisories` (paginated, 100 per page) | New CVE discovery, GHSA id, severity, publication date, advisory URL. Version ranges are used only as a fallback for advisories OSV does not carry. |
| OSV.dev | `https://api.osv.dev/v1/query` (Maven packages, `page_token` pagination) | Authoritative introduced/fixed version ranges and additional CVE ids. OSV ingests GHSA and CVE records. |

The OSV query targets the union of the Keycloak Maven components listed in
`scripts/update-cve-db.py` (`BASE_COMPONENTS`) and every component referenced
by the embedded database. Both sources are public and require no secrets.

## What counts as drift

### Failures (exit code 1 with `--check`)

* **New upstream CVE** - a GitHub advisory CVE, or an OSV record whose CVE
  aliases are all missing from the embedded database. Such a CVE is reported
  with its source(s), GHSA id, severity, publication date and upstream ranges.
  If it is already present in `reports/cve-matrix.json` but not in the database,
  the report says so.
* **Range drift** - an upstream affected interval that the embedded ranges do
  not cover. The report lists the upstream ranges, the embedded ranges and the
  missing intervals. Covered means "the database marks at least the versions
  upstream says are affected"; a deliberately broader embedded range is only a
  warning.

### Warnings (reported, never fail the workflow)

* `range_superset` - the embedded range covers versions upstream no longer
  reports (curated range, generator fallback or upstream narrowing). Review it,
  but do not fail on it automatically.
* `alias_cve_missing` - an OSV advisory lists extra CVE aliases that are not in
  the embedded database while at least one alias is tracked (the generator
  stores one CVE per advisory).
* `matrix_gap` - an upstream CVE that is in the embedded database but missing
  from `reports/cve-matrix.json`.
* `matrix_range_mismatch` - the matrix row ranges differ from the embedded
  database for a compared CVE.
* `source_cached`, `stale_cache`, `source_partial`,
  `source_unavailable`, `cache_unreadable` - a source could not be
  refreshed and cached data was used (or no data was usable). Cached source data
  older than `--max-cache-age-hours` (default 168 = one week) is called out.
* `range_compare_skipped` - an open-ended OSV range had no GitHub advisory
  fallback, so the CVE could only be checked for presence, not for ranges.
* `db_invalid_row` / `matrix_invalid_row` - skipped malformed rows in the
  local data files.

### Informational only

* Advisories without a CVE id: they cannot be tracked in a CVE database. This
  includes OSV records such as `GHSA-mwm4-5qwr-g9pf`.
* Database-only advisories without upstream coverage: mostly curated CVEs in
  `extras.json` and older advisories that OSV no longer carries. They are
  counted, not treated as drift.

## Comparison rules

These are the details that keep the checker deterministic and low-noise; the
range transforms intentionally mirror `scripts/update-cve-db.py`.

* **OSV is the range authority.** GitHub advisory ranges are only compared for
  CVEs that OSV does not carry at all. OSV already ingests GHSA records, while
  some GitHub advisory ranges are stale or contain known typos; comparing them
  for every CVE would produce permanent false drift.
* **OSV events are translated like the generator.** `introduced` / `fixed` /
  `last_affected` events become the same interval strings the generator writes
  into `cves.json`, including the synthetic `< 9999.0.0` sentinel.
* **Open-ended OSV ranges use the GitHub fallback.** When an OSV record is
  affected "from the beginning of time" without a fix, the generator falls back
  to the first upper bound of the GitHub advisory range. The checker mirrors that
  fallback; if no GitHub advisory exists it reports `range_compare_skipped`.
* **Semantic interval matching.** Ranges are parsed into OR'd intervals of AND'd
  bounds, versions are normalized to `major.minor.patch[.build]` and
  qualifiers are ignored, exactly like `internal/cvedb.ParseRange`. Coverage is
  checked by interval containment, not by string equality, so reordering or
  reformatting an expression does not create noise.
* **Curated overrides are honoured.** The checker mirrors
  `CURATED_RANGES` from `scripts/update-cve-db.py` (CVE-2021-20323 and
  CVE-2026-16443, whose upstream data is partial or contains a typo). If the
  database stops matching the curated value, that is still reported as drift.
  Keep the two dictionaries in sync when the generator changes.
* **GitHub fallback ranges mirror the generator.** For CVEs that only GitHub
  carries, `expand_all_repo_ranges()` semantics are mirrored, so the expected
  value is what `update-cve-db.py` would write today.
* **Aliases are warnings.** An OSV record with several CVE aliases is compared
  under every alias; untracked aliases are reported, not failed, because the
  generator stores one CVE id per advisory.

## Usage

~~~bash
# Human-readable report; exits 0 unless sources were inconclusive.
python3 scripts/check-advisory-freshness.py

# CI gate: exit 1 when a new upstream CVE or range drift is found.
python3 scripts/check-advisory-freshness.py --check

# Machine-readable report on stdout.
python3 scripts/check-advisory-freshness.py --json

# Offline fixture self-test (no network, no repository access).
python3 scripts/check-advisory-freshness.py --offline

# Report files for CI artifacts / job summaries.
python3 scripts/check-advisory-freshness.py --check \
    --json-out /tmp/freshness.json \
    --markdown-out /tmp/freshness.md
~~~

| Option | Purpose |
|--------|---------|
| `--check` | Exit 1 when drift is found (otherwise a report-only run exits 0). |
| `--json` | Print the full JSON report on stdout (no human summary). |
| `--offline` | Run the embedded fixture self-test; never reads the repository or network. |
| `--repo PATH` | Repository root to check (default: the checkout containing this script). |
| `--cache PATH` | Snapshot cache file (default: `$XDG_CACHE_HOME/keyclohack-advisory-freshness/upstream-snapshot.json`, or `~/.cache/...`). |
| `--no-cache` | Disable reading and writing the snapshot cache. |
| `--max-cache-age-hours H` | Warn when cached source data is older than H hours (default 168). |
| `--timeout S` | Per-request timeout in seconds (default 20). |
| `--retries N` | Retries for transient network errors (default 2). |
| `--json-out PATH` | Write the JSON report to PATH (parent directories are created). |
| `--markdown-out PATH` | Write the Markdown report to PATH. |
| `--verbose` | Log fetch progress to stderr. |

| Exit code | Meaning |
|-----------|---------|
| 0 | Clean, or report-only mode with drift (use `--check` to fail on drift). |
| 1 | `--check` mode and drift was found, or the offline self-test failed. |
| 2 | Inconclusive: no upstream source could be refreshed and no usable cache exists, or an operational failure (unreadable repository file, unwritable report). |

Environment variables:

* `KEYCLOHACK_FRESHNESS_CACHE` - default cache path.
* `KEYCLOHACK_FRESHNESS_GITHUB_API`, `KEYCLOHACK_FRESHNESS_OSV_API` - endpoint
  overrides, intended for testing and mirrors. Defaults are the public APIs.
* `GITHUB_TOKEN` / `GH_TOKEN` - optional. If exported, the token is used for
  the GitHub advisory request to raise the unauthenticated rate limit. The CI
  workflow does not pass a token and does not require one.

## Cache, retries and degraded sources

* A successful run stores the normalized upstream snapshot (GitHub advisories
  and per-component OSV records with their fetch timestamps) in the cache file.
  The cache lives outside the repository by default.
* HTTP requests have a configurable timeout. Transient failures
  (`URLError`, `OSError`, timeouts, 5xx, truncated JSON) are retried with
  exponential backoff. A GitHub `403`/`429` rate limit is retried only when
  `Retry-After`/`X-RateLimit-Reset` is short (at most 10 seconds); otherwise
  the source falls back to the cache immediately.
* TLS failures are reported as `TLS failure for ...` and fall back to the cache
  like any other source failure. Certificate verification is never disabled.
* If a source (or individual OSV component) fails, its cached data is used and a
  warning is emitted. If no source has data (fresh or cached), the run is
  inconclusive (exit 2) instead of silently clean.
* Responses are capped at 8 MiB and every extracted value is length-capped.

## Offline fixture self-test

`--offline` runs 19 deterministic scenarios against embedded fixtures and exits
0 only if all pass. It covers: a clean database, new upstream CVE detection
(report and `--check` exit codes), OSV range drift, GitHub-only range drift,
open-ended OSV fallback without false drift, matrix gaps, extra CVE aliases,
broader embedded ranges, curated overrides suppressing a known upstream typo,
inconclusive sources, informational advisories without CVE, cache fallback when
a source fails, and the text/Markdown/JSON renderers. It is the first step of
the workflow, so a broken checker is caught before any network request.

## Weekly workflow

`.github/workflows/cve-freshness.yml` runs:

* **Schedule:** every Monday at 05:17 UTC (`17 5 * * 1`), plus manual
  `workflow_dispatch`.
* **Permissions:** `contents: read` only. No secrets are configured.
* **Steps:** checkout, actions/setup-python 3.12, offline self-test, restore the
  snapshot cache, run the checker with `--check` and JSON/Markdown outputs,
  append the Markdown report to the job summary, upload the report artifact
  (30-day retention), save the snapshot cache. Report steps use `if: always()`
  so they run when drift fails the job.
* **Fail behaviour:** a non-zero checker exit fails the job. No issue is opened
  automatically; the job summary and the `advisory-freshness-` artifact contain
  the actionable report. This keeps the workflow simple and secret-free. If an
  issue is wanted later, a follow-up step can use the report JSON.
* **Cache:** `actions/cache/restore` / `actions/cache/save` keep the last
  snapshot under `~/.cache/keyclohack-advisory-freshness`. This limits
  unauthenticated GitHub API usage to roughly one request per run and keeps a
  rate-limited run from becoming a false failure.
* **Concurrency:** one run at a time, queued (no cancellation).
* **Re-runs:** the cache and artifact keys include `github.run_id` and
  `github.run_attempt`, so a re-run restores the previous snapshot and saves
  its own.

Run it manually from the repository Actions tab ("cve-freshness" -> "Run
workflow"), or locally with the commands above.

## Responding to drift

1. Open the failed run summary (or the uploaded artifact) and read the drift
   section. Every entry names the CVE, the upstream source, the upstream ranges,
   the embedded ranges and the missing intervals.
2. For a new upstream CVE, review the advisory first. Run
   `python3 scripts/update-cve-db.py` to pull it in when OSV/GHSA covers it. If
   the CVE needs a curated range or research metadata, add it to
   `internal/cvedb/extras.json` and the matrix sources following the existing
   patterns.
3. For range drift, run `python3 scripts/update-cve-db.py` to regenerate
   `internal/cvedb/cves.json` from the current OSV/GHSA data. Verify unexpected
   changes against the linked advisory before committing.
4. Regenerate the published matrix with
   `python3 scripts/generate-cve-matrix.py` and
   `python3 scripts/render-cve-matrix-html.py`, then run
   `python3 scripts/audit-cve-data.py --check` and `go test ./...`.
5. Commit the refreshed database and reports; no Go changes are needed unless a
   new active check should cover the CVE. Do not edit this checker to hide real
   drift; only update `CURATED_RANGES` (in both scripts) for a documented
   upstream data problem, with a comment explaining it.
6. Warnings can be handled without touching the database (regenerate the matrix
   for matrix warnings; cached/degraded source warnings usually disappear on the
   next run). An inconclusive run (exit 2) means "retry later", not "drift".

## Current baseline (2026-11-26)

Local results against this checkout, with a warm cache:

~~~text
$ python3 scripts/check-advisory-freshness.py --offline
... 19/19 scenarios passed
offline self-test: OK

$ python3 scripts/check-advisory-freshness.py --check
repo: 362 embedded advisories (internal/cvedb/cves.json, internal/cvedb/extras.json; 365 rows), 382 matrix rows (reports/cve-matrix.json)
source github: fresh (84 advisories)
source osv: fresh (175 CVEs, 19/19 components fresh)

RANGE DRIFT (1) - embedded coverage is narrower than upstream
  DRIFT CVE-2025-14778 (osv)
        upstream: < 26.2.13; >= 26.5.0, < 26.5.3; >= 26.3.0, < 26.4.9
        embedded: >= 26.0.0, < 26.2.13; >= 26.5.0, < 26.5.3; >= 26.3.0, < 26.4.9
        missing:  < 26.2.13
...
RESULT: DRIFT - refresh the embedded database (see above)
exit code: 1
~~~

This is the expected first signal: OSV now marks the first release line of
CVE-2025-14778 as affected "from the beginning of time" (`introduced: 0`),
while the embedded entry still starts at 26.0.0. Running
`scripts/update-cve-db.py` is the fix; it is out of scope for read-only
maintenance runs. No upstream CVE was missing, there were no warnings, and 190
range comparisons were made. The curated GHSA typo cases are suppressed by the
`CURATED_RANGES` mirror as documented above. Without `--check` the same run
exits 0; with `--json` it emits a machine-readable report.

Other verified behaviours at that baseline:

* a copy of the repository with the CVE-2025-14778 range corrected reports
  CLEAN and exits 0;
* removing CVE-2026-18963 from a copy of the database reports it as a new
  upstream CVE (GitHub + OSV, GHSA-6qm4-x97f-55fh, critical) and exits 1;
* dead endpoints with a warm cache report the cached source and still detect
  drift (exit 1); without a cache they exit 2 (inconclusive);
* an expired/self-signed TLS endpoint is reported as a TLS failure and falls
  back to the cache;
* a malformed cache file is reported as `cache_unreadable` and replaced by fresh
  data.

## Security and data handling

Upstream content is treated strictly as data:

* Only fixed JSON fields are read. CVE ids, GHSA ids, package names, version
  ranges, severities and timestamps are validated against strict regular
  expressions; everything else is discarded.
* Free text (summaries, error messages) is length-capped, control characters are
  stripped, and URLs are allowlisted to `https://github.com/...` before being
  reported. No URL from the response is ever fetched.
* Markdown reports escape HTML/markdown characters in every untrusted value, so
  an upstream summary cannot inject links, HTML or table structure.
* Nothing from the network is executed, evaluated, written into the repository
  or interpolated into a shell command. The checker only reads the repository
  and writes the cache/report paths explicitly requested on the command line.
* No credentials are needed by the workflow. The optional
  `GITHUB_TOKEN`/`GH_TOKEN` environment variables are only read locally and are
  never written to reports or the cache.

## Limitations

* The GitHub repository advisory API is queried unauthenticated in CI, so it is
  subject to the public rate limit (60 requests/hour per IP). The snapshot cache
  and the short retry policy keep that from turning into false drift; OSV (no
  authentication) remains the range authority if GitHub is limited.
* OSV only knows Maven package advisories. Keycloak CVEs that are curated into
  `extras.json` and never appear on OSV/GHSA cannot be checked for freshness;
  they are counted as database-only advisories.
* GitHub advisories without a CVE id cannot be tracked in a CVE database and are
  reported as informational only.
* Version comparison is numeric (qualifiers such as `.Final` / `Beta1` are
  ignored), matching `internal/cvedb.ParseRange`. This is deliberate: the
  embedded ranges are written the same way.
* The range transforms mirror `scripts/update-cve-db.py`. If the generator's
  fallback algorithms change, update `_expand_repo_ranges()`,
  `_expand_all_repo_ranges()`, `_events_to_range_exprs()` and
  `CURATED_RANGES` in the checker and add an offline fixture scenario.
* This is an advisory-data freshness gate, not a vulnerability scanner. It does
  not change findings, severities or active checks.

## Related files

* `scripts/update-cve-db.py` - refreshes `internal/cvedb/cves.json` from
  GHSA metadata and OSV ranges (see the README "Refresh the CVE database"
  section).
* `scripts/audit-cve-data.py` - offline integrity checks for the database and
  matrix (CI gate, unchanged by this workflow).
* `scripts/generate-cve-matrix.py`, `scripts/render-cve-matrix-html.py` -
  regenerate `reports/` after a database refresh.
* `research/cve/README.md` - advisory research method and caveats.
