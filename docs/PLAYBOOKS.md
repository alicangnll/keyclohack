# CVE playbooks

Generated, reproducible lab definitions for every row of the keyclohack CVE
coverage matrix.  One folder per CVE under `playbooks/` describes how to run a
vulnerable and (where possible) a patched Keycloak container and how to verify
the result with keyclohack's safe detection modules.

- Generator: `scripts/generate-playbooks.py`
- Validator: `scripts/validate-playbooks.py`
- Source of truth: `reports/cve-matrix.json` (382 rows)
- Enrichment input: `research/cve/vulnrichment.json` (SSVC/KEV notes)

## Current coverage

| Metric | Count |
|--------|-------|
| Matrix CVEs | **382** |
| Playbook folders (`playbook.yaml` + `docker-compose.yml`) | **382** |
| Reproducible playbooks (`reproducible: true`) | **309** |
| Non-reproducible rows (`reproducible: false`, explicit marker) | **73** |
| Rows with a dedicated safe check module | 20 |
| Rows covered by a version-usable advisory range (`db_effective`) | 331 |
| Rows with lab verification recorded in the matrix | 2 |

Non-reproducible rows by reason:

| Reason | Rows | Meaning |
|--------|------|---------|
| Bundled dependency / component-scoped advisory | 34 | 19 matrix `category: dependency` rows plus 15 rows the matrix marks as adapter/tool/component-scoped; there is no Keycloak-server version to pin, so no version is invented. |
| No pinned image tag inside the affected range | 21 | Keycloak 1.x-4.x rows (below the earliest pinned tag 5.0.0) plus the exact `= 9.0.13` row (that patch has no upstream image tag in the snapshot). |
| Newest affected release has no published patched tag | 12 | Rows whose patched candidate would be above 26.8.2 (the newest tag in the pinned snapshot), e.g. exact `= 26.8.2` rows: a negative control cannot be built yet. |
| Advisory range unknown in the matrix | 7 | No server version interval is available at all. |

Reproducible rows by access level: `unauth` 102, `user` 118, `admin` 88.
Reproducible rows by image family: 26.x 217, 17.x-25.x 49, 5.x-16.x 42
(pre-Quarkus legacy images).
Patched candidates: 236 come from a published fix upper bound, 72 are an
inferred later published tag (documented per playbook in `version_basis`, with a
manual patched expectation).

## Folder layout

`playbooks/<CVE-ID>/playbook.yaml` - stable test contract (schema below).

`playbooks/<CVE-ID>/docker-compose.yml` - local lab with two services:
`vulnerable` on host port 8080 and `patched` on host port 8081, both mapping to
container port 8080.  For non-reproducible rows the file carries the
`x-non-reproducible: true` marker and a `NON-REPRODUCIBLE` comment, defines no
services, and claims no image or version.

Everything under `playbooks/` is generated.  Do not edit it by hand; change the
generator (or refresh the tag snapshot) and regenerate.

## Playbook schema (schema_version 1)

`"..."` values are strings; the order below is the order the generator emits.

    schema_version: 1                  # integer, always 1
    cve: "CVE-YYYY-NNNN"               # equals the folder name
    title: "..."                       # matrix title
    severity: critical|high|medium|low|info
    access: unauth|user|admin|unknown  # from the matrix auth column
    reproducible: true|false
    version_basis: "..."               # how the pinned versions were derived
    docker:
      vulnerable: {image: "...", version: "...", port: 8080, env: {...}}
      patched:    {image: "...", version: "...", port: 8081, env: {...}}
      compose_file: "docker-compose.yml"
    requirements:
      admin: true|false
      user: true|false
      self_registration: true|false
      notes: "..."
    setup: ["..."]                     # human-readable lab steps
    detection:
      modules: ["core-cve-database", "..."]
      command: "./bin/keyclohack ... -u <target> ..."
      vulnerable_expect: finding|no_finding|manual
      patched_expect: finding|no_finding|manual
      safe: true                       # always true; no exploit payloads
      notes: "..."
      lab_verified: true|false
    notes: "..."
    references: ["..."]                # URLs already present in the matrix row

`docker.*.image` is the repository (`quay.io/keycloak/keycloak`) and
`docker.*.version` is the tag; compose uses the combined `image:version` form.
Environment maps are copied verbatim into compose so the two files are
mechanically consistent.

## Version selection rules

1. **Component/dependency rows are never given a Keycloak version.**  A row is
   treated as component-scoped when the matrix category is `dependency` or when
   the matrix `affected`/`range_display`/`title` marks it as
   component-scoped/adapter/tool/Gatekeeper/Node.js adapter/httpd-client-install/
   apicast/not-Keycloak-specific.  These rows are `reproducible: false` with a
   reason; no version is invented.
2. **Range parsing.**  Affected branches come from the matrix `ranges` list, or
   from `range_display` (NVD CPE/CNA exact-version forms such as
   "Keycloak: = 9.0.13 (NVD CPE)"), or from `min_version`/`max_version` when no
   branch is available.  Both `<=`/`<`/`>=`/`>`/`=` and comma or space separated
   ranges are handled.
3. **Vulnerable version.**  For a reproducible row the newest affected branch is
   selected (highest upper bound; for multi-branch adverts like
   ">= 26.7.0, < 26.7.2" the newest line wins).  The vulnerable tag is the
   highest tag from the pinned registry snapshot inside that branch.  This is the
   "last affected patch" rule: `< 26.7.2` -> `26.7.1`.  If the matrix records a
   lab-verified build in the lab note (for example Keycloak 26.7.1), that build
   is used instead when it is inside an affected branch.
4. **Patched candidate.**  When the branch has an exclusive upper bound and that
   exact version is a published tag, the patched service uses it and the patched
   expectation is `no_finding` (the end-to-end negative control).  Otherwise the
   next published tag above the requested fix / last affected version is pinned
   as a candidate and the patched expectation is `manual`.
5. **No plausible tag, no false claim.**  If no pinned tag lies inside the
   affected range, or no tag exists above the affected upper bound, the row is
   `reproducible: false` and the compose file is a marker only.
6. **Image repository.**  All pinned images use `quay.io/keycloak/keycloak`
   because the pinned snapshot proves those tags exist, including historical
   tags 5.0.0-16.1.1.  `jboss/keycloak` is accepted by the validator for
   pre-Quarkus legacy versions only (< 19.0.0) but is not pinned: the registry
   metadata probe on 2026-11-26 returns "object not found" for that repository,
   so claiming its tags would be a false reproducibility claim.

### Image tag snapshot

The generator embeds a fixed, sorted list of the plain release tags returned by
the public `https://quay.io/api/v1/repository/keycloak/keycloak/tag/` registry
API on **2026-11-26** (135 tags, 5.0.0 through 26.8.2; preview/build suffixed
tags such as `26.8.2-0` and nightly/latest are excluded).  Generation is fully
offline and deterministic: every pinned tag must be in this snapshot, and the
snapshot is refreshed deliberately (edit the constant and the date in
`docs/PLAYBOOKS.md`).  Tags are plausible published tags, not a promise that a
particular run-time registry mirror still serves them.

### Lab detection credentials

Every generated detection command for a reproducible lab passes the disposable
lab's bootstrap credentials (`--admin-user admin --admin-password admin`), even
for unauth/user CVEs, so that authenticated `/admin/serverinfo` can provide an
exact version. This is a **lab-only detection convenience**, not an access
requirement for exploiting the CVE; the `requirements.admin/user` fields and
`access` column still describe the vulnerability prerequisite. Real targets
should not be given disposable credentials unless they are explicitly in scope.

### Bootstrap admin environment

| Image family | Environment | Compose start command |
|--------------|-------------|-----------------------|
| Keycloak >= 26.0.0 (Quarkus) | `KC_BOOTSTRAP_ADMIN_USERNAME` / `KC_BOOTSTRAP_ADMIN_PASSWORD` (admin/admin) | `start-dev` |
| Keycloak 17.0.0-25.x (Quarkus) | `KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD` (admin/admin) | `start-dev` |
| Keycloak 5.0.0-16.1.1 (WildFly) | `KEYCLOAK_USER` / `KEYCLOAK_PASSWORD` (admin/admin) | image default entrypoint |

The credentials are for the disposable local lab only.  The playbooks never
suggest changing passwords, creating users, or sending exploit traffic.

## Detection semantics

`detection.modules` mirrors the matrix `module` column:
`core-cve-database` plus every dedicated `core-*` module named there, or
`["core-cve-database"]` when the matrix has no dedicated module.

`detection.command` is a template written from the repository root; `<target>`
must be replaced with the base URL of the vulnerable or patched service.

- Rows in the embedded advisory DB use
  `./bin/keyclohack cve <CVE> -u <target> --json`.  The single-CVE runner
  automatically selects the same `core-cve-database` plus dedicated modules and
  reads the version against the advisory ranges.  Exit codes: 0 affected,
  2 not affected, 3 unknown.
- The 20 rows outside the advisory DB (bundled dependencies) use
  `./bin/keyclohack scan -u <target> --modules core-cve-database --format console
  --no-banner --quiet`; those rows have no version fingerprint of their own, so
  expectations are `manual`.
- `--admin-user admin --admin-password admin` is added **only** when the matrix
  access level is `admin`, and therefore only ever points at the local lab
  bootstrap account.
- User-level rows never pass `--self` in the command: `--self` registers a
  temporary user and is state-changing.  `detection.notes` explains when that
  opt-in flow would be needed for manual confirmation.
- `detection.safe` is always `true`.  No exploit payload is embedded anywhere;
  the playbooks are tests, not exploits.

Expectation meaning:

- `vulnerable_expect: finding` - the pinned vulnerable image is expected to be
  flagged by version correlation and/or the dedicated safe check.
- `patched_expect: no_finding` - the pinned patched image is expected to be
  clean; this is only asserted when the matrix gives an explicit published fix
  tag.
- `manual` - the result must be reviewed by a human (component/dependency rows,
  unknown ranges, rows whose embedded advisory has no usable version range, and
  inferred patched candidates).
- Unauthenticated version fingerprinting is best-effort on recent Keycloak
  releases; when the target does not disclose its version the scanner reports
  `unknown` instead of guessing, so a `finding` expectation may need the version
  to be fingerprinted from the lab image.

## Regenerate and validate

    # write/refresh playbooks (deterministic; only changed files are rewritten)
    python3 scripts/generate-playbooks.py

    # fail if the committed corpus drifts from the generator output
    python3 scripts/generate-playbooks.py --check

    # independent schema + matrix-contract + compose validation (exit 1 on error)
    python3 scripts/validate-playbooks.py

The validator proves: 382 folders equal the 382 matrix CVEs, unique CVE IDs,
parseable YAML for every playbook and compose file, every row has
`access`/`reproducible`/`detection`, docker/compose image+version+port+env
consistency, no docker entries that claim a version for a non-reproducible row,
matrix-matched severity/access/title/modules/lab_verified, detection
command/module and `--admin` flag rules, references limited to matrix URLs, and
byte-for-byte agreement with the generator.  It also cross-checks that
`research/cve/vulnrichment.json` covers all 382 matrix CVEs and that present
SSVC records are reflected in the notes.

## Lab validation

The static corpus is validated for all 382 rows (32,089 checks; 0 errors). Live
local Docker validation is tracked in `research/cve/playbook-labs.md`:
5 representative CVEs verified the finding/no-finding contract after the
detection-credential fix, 0 failed and 1 (CVE-2026-114938, no pinned runtime
image) is explicitly blocked. Version correlation passes do not claim that every
dedicated active branch/fixture was exercised.

## Limitations

Detailed per-CVE reasons for all 73 non-reproducible rows:
[NON-REPRODUCIBLE-PLAYBOOKS.md](NON-REPRODUCIBLE-PLAYBOOKS.md) (grouped into the
15 component-scoped, 19 dependency, 21 no-vulnerable-tag, 12 no-patched-tag and
7 no-range cases).


- The corpus is a **lab contract**, not an executed test matrix.  Generation and
  validation need neither Docker nor network access; running a lab requires
  Docker and the pinned images.
- Image tags come from the 2026-11-26 registry snapshot.  A tag can disappear
  from a mirror later; a playbook does not assert current registry availability.
- Non-reproducible rows cannot be turned into labs by adding an image: either
  the vulnerability lives in a bundled component (no Keycloak-server version),
  the affected line has no published container image, or no patched image exists
  yet.  Do not invent versions for them.
- Version correlation cannot detect back-ported patched builds that keep the
  vulnerable version string; the lab expectation is a coverage signal, not proof
  of exploitability.
- Dedicated modules are safe, non-destructive checks.  The playbooks do not
  cover destructive exploitation and must not be extended with exploit payloads.
