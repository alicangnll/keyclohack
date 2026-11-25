# Keycloak CVE dossier - Vulmon + GitHub issue tracker (vulmon-github)

Task: task-10 (CVE source: Vulmon + GitHub keycloak cve issues). Snapshot date: 2026-11-25. Research only: no scanning or exploit traffic was sent to any third party.

Deliverables: research/cve/vulmon-github.json (242 CVE dossier records), this report, and the raw evidence + generator under research/cve/raw/.

Schema of every JSON record: cve, title, severity, cvss, affected, min_version, max_version, category, auth, poc, poc_url, source_urls, notes.

## 1. Provenance (what was fetched)

| Source | Endpoint | Result |
|---|---|---|
| Vulmon search (required) | https://vulmon.com/searchpage?q=keycloak pages 0-5 | HTTP 200, server-rendered HTML (no JavaScript needed); 10 hits/page, 60 raw hits / 45 unique CVEs after de-duplication |
| Vulmon detail pages | https://vulmon.com/vulnerabilitydetails?qid=<CVE> | HTTP 200 for the 13 CVEs that needed cross-checking (full summary, CVSSv3, CWE, product/version labels, references) |
| GitHub issues (required), HTML | https://github.com/keycloak/keycloak/issues?q=type:%22cve%22 | HTTP 200 (442 KB). Results are client-rendered React data, so the Search API below was used as the machine-readable path |
| GitHub issues (required), Search API | https://api.github.com/search/issues?q=repo:keycloak/keycloak+type:cve&per_page=100&page=1..4 | HTTP 200; total_count=337, 337 issues fetched (335 carry kind/cve), 314 unique CVEs in issue titles |
| Enrichment fallback (allowed by brief) | https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<shard>/<CVE>.json | 440 CVE records pulled; only 5 candidates had no cvelistV5 record |
| Enrichment fallback (allowed by brief) | https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE> | 11 gap CVEs queried (rate-limit-safe ~6.6 s spacing, no API key); NVD supplied CVSS for older records and CPE version data for 2 LDAP CVEs |

All fetched content was treated as untrusted data; HTML/text was only parsed, never executed or followed as instructions.

Raw evidence in research/cve/raw/:
- vulmon-keycloak.html, vulmon-keycloak-p1..p5.html (6 files) - search result pages.
- vulmon-parsed.json - normalized search hits; vulmon-detail/*.html (13) - detail captures.
- github-issues-all.json - all 337 issues (number, title, state, labels, body, html_url).
- github-product-issues.json, github-dependency-issues.json, github-other-issues.json - triage split (161/104/72 issues by primary title CVE).
- cvelist/*.json - 440 cvelistV5 records; nvd/*.json - 11 NVD records.
- build.py - reproducible build of the JSON; gen_md.py - this report; excluded.json - every candidate excluded with reason.

## 2. Method

### 2.1 Candidate collection and inclusion rules
1. All CVEs mentioned in the 45 unique Vulmon hits and in the titles of all 337 type:cve GitHub issues were collected (union).
2. A candidate was kept as a Keycloak product vulnerability when at least one of these held:
   - it is in the project embedded CVE DB (original 189-CVE snapshot);
   - its CVEProject cvelistV5 record lists a Keycloak product (vendor/product/package/CPE contains keycloak, e.g. Red Hat Build of Keycloak, or the CNA is Keycloak/Red Hat for keycloak-*);
   - a Vulmon detail page exists for it and the summary describes a Keycloak server flaw;
   - a GitHub issue describes a Keycloak server flaw and carries Keycloak functional labels (manual inclusion for 4 CVEs that had no cvelistV5/NVD record at collection time).
3. Excluded (see raw/excluded.json, 111 candidates):
   - 104 third-party dependency CVEs that Keycloak ships/patches (Netty, jackson-databind, Bouncy Castle, Guava, lodash, React Router, flatted, Brotli, Undertow, XNIO, WildFly, pgjdbc, Quarkus, Vert.x, Oracle Java SE) plus GitHub issues tagged area/dependencies or source/scan-dependencies;
   - 2 rejected CVE IDs (CVE-2026-105301, CVE-2026-1518 - NVD/cvelistV5 state REJECTED);
   - 2 different products: Keycloak Gatekeeper/Louketo proxy (CVE-2020-1723) and keycloak-httpd-client-install (CVE-2017-15112).

Scope note: this dossier is Keycloak server CVE research, not a "which dependencies are bundled" inventory. Dependency CVEs were deliberately excluded rather than guessed into Keycloak version ranges.

### 2.2 Field derivation (precedence)
| Field | Precedence |
|---|---|
| title | cleaned GitHub issue title -> embedded-DB summary -> cvelistV5 CNA title -> Vulmon full summary -> description first sentence. CVE prefixes and duplicated Keycloak: prefixes stripped. |
| severity | embedded DB -> GitHub severity/* label -> CVSS band (>=9 critical, >=7 high, >=4 medium, >0 low) -> "info" placeholder when no score exists anywhere. |
| cvss | cvelistV5 CNA CVSSv3.1 -> NVD CVSS -> embedded DB score -> Vulmon CVSSv3. null when no source carries a number (4 records). |
| affected | embedded DB ranges -> affected/version lines in GitHub issue body -> GitHub release/* fix labels (< fix; patch releases preferred, minor .0 releases only as fallback) -> cvelistV5 semver ranges -> NVD CPE configurations -> description text (prior to / before X). "unknown" only when none of these exist. |
| min_version / max_version | numeric lower/upper bound extracted from the raw range atoms; max_version is the exclusive fix boundary (e.g. 26.8.2 for < 26.8.2) or last affected version for exact-version ranges. Multi-line advisories keep outer bounds; the raw affected field carries every branch-specific range. |
| category | deterministic keyword/CWE classifier, precedence: takeover -> rce -> ssrf -> open-redirect -> xss -> path-traversal -> dos -> info-disclosure -> saml -> jwt -> auth-bypass -> other. CWE hints from cvelistV5, NVD and the embedded DB. |
| auth | CVSS PR (N=none, L=user, H=admin) from cvelistV5/NVD/DB vector -> description text heuristic (unauthenticated, administrator, authenticated client) -> unknown. |
| poc / poc_url | cvelistV5/NVD reference tags and URLs: exploit tag or exploit/PoC URL -> public; vendor advisory (GHSA, Red Hat CVE/erratum, Bugzilla) -> vendor-advisory; record exists with no such reference -> none; no CVE metadata at all -> unknown. Only 1 public exploit reference was found in the metadata; exploit-db/exploit cross-check is task-11, not duplicated here. |
| source_urls | GitHub issue URL(s) and/or Vulmon detail URL (the two required sources); cvelistV5/NVD URL only when a record has no direct source URL (none in the final set). |

### 2.3 De-duplication
- Unit of de-duplication is the CVE ID. Vulmon hits and GitHub issues for the same CVE were merged into one record; 7 CVEs appeared in both sources.
- 337 GitHub issues collapsed to 314 unique title CVEs: 4 CVEs have two issues each (duplicate/follow-up tickets: CVE-2026-118947, CVE-2026-117688, CVE-2026-17048, CVE-2026-95503); issue titles that reference a fix CVE (incomplete fix for ...) were kept as separate records because they are distinct CVEs.
- Issues whose title lists several CVEs were split into one dossier record per CVE; dependency ones were then excluded by the rules above.
- CVEs already present in the project embedded DB are marked in notes; 144 of the 242 records are new relative to the original 189-CVE DB snapshot.
- The embedded DB changed concurrently during this task (internal/cvedb/extras.json grew from 4 to 176 entries while another teammate merged work), so every record also notes whether it is present in the DB at build time; 0 records are absent from the current DB. This is why notes says both "NEW vs original embedded DB snapshot" and "also present after concurrent team updates" for many entries.

## 3. Counts

Total records: 242 (currently embedded DB: 188 cves.json + 176 extras.json entries).

| Dimension | Breakdown |
|---|---|
| Severity | critical 5 - high 55 - medium 155 - low 26 - info 1 |
| CVSS | 238 records with numeric score, 4 null (no score in any source) |
| Category | auth-bypass 118 - info-disclosure 43 - dos 18 - takeover 15 - jwt 11 - saml 9 - path-traversal 7 - xss 6 - open-redirect 5 - ssrf 4 - other 4 - rce 2 |
| Auth required | none 68 - user 107 - admin 48 - unknown 19 |
| PoC evidence | vendor-advisory 237 - unknown 4 - public 1 |
| Year | 2014 3 - 2017 1 - 2019 7 - 2020 12 - 2021 7 - 2022 2 - 2023 1 - 2024 1 - 2025 11 - 2026 197 |
| Affected-range source | embedded-db 233 - github-release-labels 4 - nvd-cpe-configurations 2 - description-text 1 - github-issue-body-exact-versions 1 - unknown 1 |
| Primary source | GitHub only 199 - Vulmon only 36 - both 7 |

Explicit, not-guessed coverage gaps:
- 1 record has no affected version range: CVE-2026-136703 (open GitHub issue, body only says "Keycloak 26.8").
- 4 records have no numeric CVSS at all (no cvelistV5/NVD record yet; GitHub issue did not give a score): CVE-2026-116470, CVE-2026-119605, CVE-2026-133220, CVE-2026-6856.
- 1 record has severity info because no score/severity label existed: CVE-2026-6856.
- min_version null in 168 records (advisories are <=/< only, introduced version never stated - not invented). max_version null in 3 records (< 1.1.0.Beta1 / < 1.0.3.Final use non x.y.z suffixes, and one unknown).

## 4. New CVEs relative to the original embedded DB (144)

CVE-2019-10169, CVE-2019-14832, CVE-2019-14909, CVE-2019-14910, CVE-2020-14302, CVE-2020-14366, CVE-2020-1725, CVE-2020-1727, CVE-2021-20222, CVE-2021-3513, CVE-2025-14777, CVE-2025-5416, CVE-2026-0707, CVE-2026-101333, CVE-2026-103112, CVE-2026-103884, CVE-2026-105302, CVE-2026-105305, CVE-2026-105306, CVE-2026-107121, CVE-2026-107123, CVE-2026-107124, CVE-2026-107602, CVE-2026-107604, CVE-2026-107623, CVE-2026-107889, CVE-2026-109081, CVE-2026-109082, CVE-2026-110931, CVE-2026-110932, CVE-2026-112201, CVE-2026-112208, CVE-2026-114232, CVE-2026-114438, CVE-2026-116468, CVE-2026-116470, CVE-2026-117627, CVE-2026-117688, CVE-2026-117859, CVE-2026-1180, CVE-2026-118030, CVE-2026-118425, CVE-2026-118947, CVE-2026-118959, CVE-2026-119605, CVE-2026-11986, CVE-2026-12388, CVE-2026-125652, CVE-2026-133220, CVE-2026-133221, CVE-2026-133224, CVE-2026-133225, CVE-2026-133226, CVE-2026-133228, CVE-2026-133430, CVE-2026-133435, CVE-2026-133536, CVE-2026-133537, CVE-2026-136703, CVE-2026-14209, CVE-2026-14613, CVE-2026-14614, CVE-2026-14615, CVE-2026-14781, CVE-2026-15571, CVE-2026-15943, CVE-2026-15945, CVE-2026-16072, CVE-2026-16089, CVE-2026-1609, CVE-2026-16093, CVE-2026-16103, CVE-2026-16104, CVE-2026-16105, CVE-2026-16106, CVE-2026-16108, CVE-2026-17048, CVE-2026-17059, CVE-2026-17526, CVE-2026-18201, CVE-2026-18203, CVE-2026-18206, CVE-2026-18207, CVE-2026-18208, CVE-2026-18209, CVE-2026-18211, CVE-2026-18212, CVE-2026-18214, CVE-2026-18215, CVE-2026-18217, CVE-2026-18218, CVE-2026-18569, CVE-2026-18570, CVE-2026-18571, CVE-2026-18572, CVE-2026-18573, CVE-2026-18967, CVE-2026-19607, CVE-2026-19608, CVE-2026-19688, CVE-2026-19729, CVE-2026-2366, CVE-2026-3047, CVE-2026-4366, CVE-2026-4629, CVE-2026-6856, CVE-2026-74909, CVE-2026-79651, CVE-2026-79652, CVE-2026-82965, CVE-2026-82968, CVE-2026-88770, CVE-2026-89298, CVE-2026-92358, CVE-2026-92855, CVE-2026-92856, CVE-2026-92857, CVE-2026-93998, CVE-2026-93999, CVE-2026-94000, CVE-2026-94001, CVE-2026-94213, CVE-2026-94215, CVE-2026-94217, CVE-2026-94218, CVE-2026-95503, CVE-2026-96445, CVE-2026-96446, CVE-2026-96447, CVE-2026-96448, CVE-2026-96453, CVE-2026-96457, CVE-2026-96460, CVE-2026-96547, CVE-2026-97174, CVE-2026-97175, CVE-2026-97176, CVE-2026-97177, CVE-2026-97311, CVE-2026-97367, CVE-2026-97846, CVE-2026-97847, CVE-2026-97848, CVE-2026-9796

Most valuable families: the 2026 GitHub-tracked CVE wave (150+ CVEs fixed in 26.4.x/26.6.x/26.7.x/26.8.x lines, e.g. CVE-2026-133536 open redirect, CVE-2026-133537 UMA authz bypass, CVE-2026-116470 SCIM PII disclosure, CVE-2026-107889 stored XSS, CVE-2026-82965 SAML SOAP DoS), the 2019-2021 Vulmon-only LDAP/offline-session/certificate flaws (CVE-2019-14909, CVE-2019-14910, CVE-2020-35509, CVE-2021-3513, CVE-2021-20222, ...), and CVE-2025-14777 / CVE-2025-5416 / CVE-2025-12110.

## 5. Blockers / limitations
- Vulmon search is not exhaustive. The query keycloak returns 6 result pages (60 relevance-ranked hits) and there is no public API; older 2014-2022 CVEs appear only when they rank. Vulmon descriptions in search HTML are truncated ("..."), so detail pages were fetched only for the 13 CVEs that needed them. This is a sampled source, not a complete Keycloak CVE list.
- GitHub issue search covers only type:cve issues that exist in the public tracker. Keycloak only started migrating CVE work to public issues recently, so pre-2023 CVEs are mostly absent from this source; 337 issues is the entire result set for repo:keycloak/keycloak type:cve (incomplete_results=false).
- GitHub rendered page vs API: the required issues page is client-rendered; the API was used for machine-readable results (allowed and stated here). The HTML page was still captured for evidence.
- No cvelistV5/NVD record existed at collection time for CVE-2026-116470, CVE-2026-119605, CVE-2026-133220, CVE-2026-6856 (NVD totalResults=0); their metadata comes from the GitHub security issues alone and their CVSS is null (severity from GitHub labels where present).
- Version ranges for the newest 2026 CVEs come from GitHub release/* fix labels when the embedded DB has no range: < fix per maintained line is inferred mechanically (patch releases used; .0 minor releases only when no patch label exists). Introduced-version lower bounds are not invented, so min_version stays null in those records unless the source states it (e.g. exact NVD CPE versions "= 7.0.0; = 7.0.1" for the two 2019 LDAP CVEs).
- NVD API rate limiting (no API key): only gap CVEs were queried, with ~6.6 s spacing; no bulk NVD crawl was done because task-11 owns the NVD cross-check.
- PoC detection is metadata-only (cvelistV5/NVD reference tags/URLs). Only 1 record carries a public exploit reference; exploit-db 52699 and any PoC hunting are task-11 scope. vendor-advisory in poc means "only a vendor advisory is known to this source set", not "exploit exists".
- Concurrent workspace changes: another teammate merged CVE data into internal/cvedb/extras.json during this task, so "already in embedded DB" notes are relative to both the original 189 snapshot and the build-time DB (both stated per record).
- Known low-precision ranges inherited from the concurrently-updated embedded DB: CVE-2026-107889 (exact 26.1.3/26.8.0), CVE-2026-116470 (exact 26.8.0/26.8.1) and CVE-2026-133220 (exact 26.8.2) currently carry exact-version hints from issue ## Version sections instead of intervals. Their GitHub fix labels (e.g. release/26.6.8, release/26.8.2 / release/26.8.3 for the first two) indicate a broader affected range; flagged in each record notes for the DB owner to widen.

## 6. Compact table (242 records)

Legend: AU = auth required; P = poc class (public, vendor-advisory, none, unknown); SRC: GH = GitHub issue, V = Vulmon, GH+V both.

| CVE | Severity | CVSS | Affected (raw range) | Category | AU | P | SRC | Title |
|---|---|---|---|---|---|---|---|---|
| CVE-2014-3651 | high | 7.5 | < 1.0.3 | dos | unknown | vendor-advisory | V | Vulnerable to uncontrolled resource consumption |
| CVE-2014-3656 | medium | 6.1 | < 1.1.0.Beta1 | xss | unknown | vendor-advisory | V | JBoss KeyCloak Cross-site Scripting Vulnerability |
| CVE-2014-3709 | high | 8.8 | < 1.0.3.Final | auth-bypass | unknown | vendor-advisory | V | JBoss Keycloak CSRF Vulnerability |
| CVE-2017-12161 | medium | 8.8 | < 3.4.2 | info-disclosure | unknown | vendor-advisory | V | Moderate severity vulnerability that affects org.keycloak:keycloak-core |
| CVE-2019-10169 | medium | 6.6 | <8.0.0 | auth-bypass | admin | vendor-advisory | V | Script execution via UMA policy trigger |
| CVE-2019-10170 | high | 6.6 | < 8.0.0 | auth-bypass | admin | vendor-advisory | V | Privilege Defined With Unsafe Actions in Keycloak |
| CVE-2019-10199 | high | 4.6 | < 7.0.0 | auth-bypass | user | vendor-advisory | V | Improper Input Validation and Cross-Site Request Forgery in Keycloak |
| CVE-2019-14832 | high | 5.0 | <7.0.1 | auth-bypass | user | vendor-advisory | V | Cross-realm user access auth bypass |
| CVE-2019-14909 | high | 9.3 | = 7.0.0; = 7.0.1 | auth-bypass | none | vendor-advisory | V | LDAP authentication accepts invalid passwords with bindType none |
| CVE-2019-14910 | critical | 9.3 | = 7.0.0; = 7.0.1 | auth-bypass | none | vendor-advisory | V | LDAP authentication accepts invalid passwords when using StartTLS |
| CVE-2019-3868 | medium | 3.8 | < 6.0.0 | info-disclosure | admin | vendor-advisory | V | Exposure of Sensitive Information to an Unauthorized Actor in Keycloak |
| CVE-2020-10686 | medium | 4.1 | < 9.0.2 | auth-bypass | admin | vendor-advisory | V | Users may be able to remove MFA from other users' devices |
| CVE-2020-10770 | medium | 5.3 | < 13.0.0 | ssrf | none | public | V | Blind SSRF via OIDC request_uri parameter |
| CVE-2020-10776 | medium | 4.8 | < 12.0.0 | xss | unknown | vendor-advisory | V | Cross-site Scripting in keycloak |
| CVE-2020-14302 | medium | 4.9 | <13.0.0 | auth-bypass | unknown | vendor-advisory | V | Reusable "state" parameter at redirect_uri endpoint enables possibility of replay attacks |
| CVE-2020-14366 | medium | 6.8 | <12.0.0 | path-traversal | none | vendor-advisory | V | Path traversal in resources |
| CVE-2020-14389 | high | 8.1 | < 12.0.0 | auth-bypass | unknown | vendor-advisory | V | Improper privilege management in Keycloak |
| CVE-2020-1698 | medium | 5.0 | < 9.0.0 | info-disclosure | user | vendor-advisory | V | Leaks sensitive information in logged exceptions |
| CVE-2020-1725 | medium | 5.4 | < 13.0.0 | auth-bypass | unknown | vendor-advisory | V | Gatekeeper: improper usage of parsed claims for authorization leads to improper resource access (adapter/tool  |
| CVE-2020-1727 | medium | 6.4 | <9.0.2 | auth-bypass | user | vendor-advisory | V | Missing input validation in IDP authorization URLs |
| CVE-2020-1731 | critical | 9.1 | < 8.0.2 | other | none | vendor-advisory | V | Predictable password in Keycloak |
| CVE-2020-1744 | medium | 5.6 | < 9.0.1 | auth-bypass | none | vendor-advisory | V | Exposure of Sensitive Information in keycloak |
| CVE-2020-35509 | medium | 5.4 | < 14.0.0 | auth-bypass | user | vendor-advisory | V | Vulnerable to Improper Certificate Validation |
| CVE-2021-20195 | critical | 9.6 | < 13.0.0 | takeover | unknown | vendor-advisory | V | Self Stored Cross-site Scripting vulnerability |
| CVE-2021-20202 | high | 7.3 | < 13.0.0 | auth-bypass | unknown | vendor-advisory | V | Temporary Directory Hijacking Vulnerability in Keycloak |
| CVE-2021-20222 | high | 7.5 | >=9.0.0 <13.0.0 | xss | unknown | vendor-advisory | V | Reflected XSS attack with referrer in new account console |
| CVE-2021-20323 | medium | 6.1 | < 18.0.0 | xss | unknown | vendor-advisory | V | Reflected XSS on clients-registrations endpoint |
| CVE-2021-3513 | high | 7.5 | <13.0.0 | info-disclosure | unknown | vendor-advisory | V | Brute force attack is possible even after the account lockout |
| CVE-2021-3856 | medium | 4.3 | < 15.1.0 | path-traversal | unknown | vendor-advisory | V | Has Files or Directories Accessible to External Parties |
| CVE-2021-4133 | high | 8.8 | < 15.1.1 | auth-bypass | unknown | vendor-advisory | V | Incorrect authorization allows unpriviledged users to create other users |
| CVE-2022-1245 | medium | 9.8 | < 18.0.0 | auth-bypass | unknown | vendor-advisory | V | Privilege escalation vulnerability on Token Exchange feature |
| CVE-2022-3782 | high | 9.1 | < 20.0.2 | path-traversal | none | vendor-advisory | V | Path traversal via double URL encoding |
| CVE-2023-0091 | low | 3.8 | < 20.0.3 | auth-bypass | admin | vendor-advisory | V | Lack of validation of access token on client registrations endpoint |
| CVE-2024-7260 | medium | 6.1 | < 24.0.7 | open-redirect | none | vendor-advisory | V | Open redirect on the account page via referrer parameters |
| CVE-2025-10939 | low | 3.7 | < 26.4.4 | other | none | vendor-advisory | GH | Normalizing of Keycloak URLs not documented |
| CVE-2025-12110 | medium | 5.4 | < 26.2.3 | auth-bypass | user | vendor-advisory | V | Does not invalidate offline sessions when the offline_access scope is removed |
| CVE-2025-12150 | low | 3.1 | < 26.4.4 | auth-bypass | none | vendor-advisory | GH+V | REST Services has a WebAuthn Attestation Statement Verification Bypass |
| CVE-2025-13467 | medium | 5.5 | >= 26.3.0, < 26.4.6; < 26.2.11 | rce | admin | vendor-advisory | GH | Deserialization of untrusted data in ldap user federation |
| CVE-2025-13881 | low | 2.7 | >= 26.5.0, < 26.5.2; < 26.4.9 | auth-bypass | admin | vendor-advisory | GH | Keycloak: Limited administrator can retrieve sensitive user attributes via Admin API |
| CVE-2025-14082 | low | 2.7 | < 26.5.0 | info-disclosure | admin | vendor-advisory | GH | Server: Keycloak Admin REST API: Improper Access Control leads to sensitive role metadata information disclosu |
| CVE-2025-14083 | low | 2.7 | <= 26.2.5 | info-disclosure | admin | vendor-advisory | GH | Server: Keycloak: Improper Access Control in Admin REST API leads to information disclosure |
| CVE-2025-14777 | medium | 6.0 | < 26.4.11; < 26.5.6 | auth-bypass | admin | vendor-advisory | GH | IDOR in realm client creating/deleting |
| CVE-2025-14778 | medium | 5.4 | < 26.2.13; >= 26.5.0, < 26.5.3; >= 26.3.0, < 26.4.9 | auth-bypass | user | vendor-advisory | GH | Incorrect ownership checks in /uma-policy/ |
| CVE-2025-5416 | low | 2.7 | < 26.5.4 | info-disclosure | admin | vendor-advisory | GH | Core: Keycloak Environment Information |
| CVE-2025-8419 | medium | 5.3 | < 26.2.8; >= 26.3.0, < 26.3.3 | other | none | vendor-advisory | V | SMTP Inject Vulnerability |
| CVE-2026-0707 | medium | 5.3 | < 26.4.10; < 26.4.13; < 26.5.4; < 26.6.3 | auth-bypass | none | vendor-advisory | GH | Authorization Header Parsing Leading to Potential Security Control Bypass |
| CVE-2026-101333 | low | 3.7 | < 26.6.8; < 26.8.1 | dos | none | vendor-advisory | GH | Unbounded metric series creation via idp tag on broker login endpoint |
| CVE-2026-103112 | high | 7.5 | < 26.4.17; < 26.6.8; < 26.8.2 | takeover | user | vendor-advisory | GH | Account Takeover via Authentication Race |
| CVE-2026-1035 | low | 3.1 | <= 26.2.5 | auth-bypass | user | vendor-advisory | GH | Refresh Token Reuse Bypass via TOCTOU Race Condition |
| CVE-2026-103884 | medium | 6.5 | = 26.7.4 | path-traversal | none | vendor-advisory | GH | Path traversal via X.509 CRL Distribution Point - client-supplied CRL path escapes $KC_HOME/conf |
| CVE-2026-105302 | medium | 5.7 | = 26.7.3; = 26.8.0 | info-disclosure | user | vendor-advisory | GH | User Session Note mapper exposes upstream access tokens to managed clients |
| CVE-2026-105305 | medium | 5.4 | = 26.7.1 | auth-bypass | user | vendor-advisory | GH | Device Authorization Grant bypasses per-client minimum.acr.value enforcement |
| CVE-2026-105306 | medium | 6.5 | = 26.4.0; = 26.8.0 | auth-bypass | user | vendor-advisory | GH | Token Introspection Audience Bypass via Dynamic Client Registration |
| CVE-2026-107121 | medium | 6.5 | = 26.8.0 | other | none | vendor-advisory | GH | SMTP starttls=true permits plaintext credential and message downgrade |
| CVE-2026-107123 | medium | 7.5 | < 26.6.8; < 26.8.2 | dos | none | vendor-advisory | GH | Unauthenticated DoS in Keycloak SAML endpoint |
| CVE-2026-107124 | medium | 6.4 | < 26.6.8; < 26.8.2 | takeover | user | vendor-advisory | GH | Session takeover by victim logout with injected id_token_hint |
| CVE-2026-107602 | high | 7.5 | < 26.4.17; < 26.6.8; < 26.8.2 | dos | none | vendor-advisory | GH | Unauthenticated CPU and worker-pool exhaustion (restart required) via SAML 1.1 KeyInfo parser loop on a legal  |
| CVE-2026-107604 | medium | 4.9 | = 26.8.0 | info-disclosure | admin | vendor-advisory | GH | Incomplete fix for CVE-2026-89298 - view-clients role allows client secret retrieval via installation provider |
| CVE-2026-107623 | medium | 4.3 | = 26.8.0 | auth-bypass | user | vendor-advisory | GH | OIDC DCR read-modify-write silently disables offline token revocation on backchannel logout |
| CVE-2026-107889 | medium | 5.5 | = 26.1.3; = 26.8.0 | xss | admin | vendor-advisory | GH | Stored XSS on the login page via kcSanitize bypass |
| CVE-2026-109081 | medium | 6.8 | <26.6.8 | dos | admin | vendor-advisory | GH | Principal with only create-client can inject a role into the realm default-roles — #YWH-PGM40475-290 |
| CVE-2026-109082 | medium | 6.8 | = 26.8.0 | info-disclosure | none | vendor-advisory | GH | CIBA confidential-only contract not enforced — public clients obtain user access tokens end-to-end |
| CVE-2026-110931 | high | 7.5 | < 26.4.17; < 26.6.8; < 26.8.2 | dos | none | vendor-advisory | GH | Unauthenticated single-request JVM termination (OutOfMemoryError) via SAML 1.1 AuthorityBinding parser loop, i |
| CVE-2026-110932 | high | 7.5 | < 26.6.8; < 26.8.2 | dos | none | vendor-advisory | GH | Unauthenticated persistent disk exhaustion (theme gzip cache) |
| CVE-2026-112201 | medium | 4.8 | >=26.8.0 <26.8.2 | auth-bypass | none | vendor-advisory | GH | Login-failure upsert trusts MySQL/MariaDB affected-row count |
| CVE-2026-112208 | high | 8.1 | < 26.6.8; < 26.8.2 | takeover | user | vendor-advisory | GH | Account takeover via stale SSO_AUTH note in Organization identity-first login (reproduced on 26.8.1) |
| CVE-2026-114232 | high | 8.1 | < 26.4.17; < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | UMA user-managed permission resourceType field not validated — cross-owner resource access — #YWH-PGM40475-306 |
| CVE-2026-114438 | medium | 4.2 | < 26.4.19; < 26.6.10; < 26.8.3 | auth-bypass | user | vendor-advisory | GH | Update User Locale can bypass required OTP enrollment |
| CVE-2026-116468 | medium | 6.6 | = 26.8.1 | auth-bypass | admin | vendor-advisory | GH | Privilege escalation: delegated admin to realm-admin via group move (incomplete fix of CVE-2026-94000) |
| CVE-2026-116470 | medium | null | = 26.8.0; = 26.8.1 | info-disclosure | unknown | unknown | GH | SCIM user listing returns all users' PII without per-user VIEW authorization |
| CVE-2026-117627 | medium | 5.4 | = 26.8.1 | jwt | user | vendor-advisory | GH | JWT Authorization Grant bypasses identity provider login restrictions |
| CVE-2026-117688 | medium | 5.3 | = 26.8.1 | info-disclosure | user | vendor-advisory | GH | Incomplete fix: DCR RAT-controlled Vault reference exposes plaintext secrets |
| CVE-2026-117691 | critical | 9.1 | >=26.4.0 <26.8.2 | takeover | none | vendor-advisory | GH | SAML redirect binding signature bypass via percent-encoded parameter name (%53AMLResponse) — broker login as a |
| CVE-2026-117859 | medium | 5.4 | = 26.8.1 | auth-bypass | user | vendor-advisory | GH | Incomplete fix of CVE-2026-96446: PAR single-use bypass via /login-actions/restart |
| CVE-2026-1180 | medium | 5.8 | < 26.4.11; < 26.5.6 | ssrf | none | vendor-advisory | GH | Blind Server-Side Request Forgery (SSRF) in Keycloak OIDC Dynamic Client Registration via jwks_uri |
| CVE-2026-11800 | high | 8.1 | < 26.6.4 | jwt | user | vendor-advisory | GH | Authentication bypass via JWT algorithm confusion |
| CVE-2026-118030 | medium | 4.2 | = 26.8.1 | auth-bypass | user | vendor-advisory | GH | HOTP Race Condition — Single OTP Code Reused for Multiple Concurrent Logins |
| CVE-2026-118425 | medium | 6.8 | = 26.8.0 | open-redirect | none | vendor-advisory | GH | Redirect URI Domain Allowlist Bypass |
| CVE-2026-118947 | medium | 4.3 | = 26.8.1 | auth-bypass | user | vendor-advisory | GH | Authorization Bypass via UMA Registration |
| CVE-2026-118959 | medium | 5.4 | = 26.0.1; = 26.8.1 | auth-bypass | user | vendor-advisory | GH | Required actions VERIFY_PROFILE and TERMS_AND_CONDITIONS bypassed via kc_action (26.8.1) |
| CVE-2026-1190 | low | 3.1 | <= 26.5.2 | dos | none | vendor-advisory | GH | SAML brokering: Response delay due to unchecked NotOnOrAfter in SubjectConfirmationData |
| CVE-2026-119605 | low | null | = 26.8.1 | auth-bypass | unknown | unknown | GH | Forged authorization code lets any client detach another client's client session (token endpoint) |
| CVE-2026-11986 | medium | 4.9 | = 26.6.3 | auth-bypass | admin | vendor-advisory | GH | FGAP v1 allows unassigning any role |
| CVE-2026-12388 | medium | 6.5 | < 26.6.8 | auth-bypass | admin | vendor-advisory | GH | IdP mapper admin role escalation |
| CVE-2026-125652 | medium | 6.8 | = 26.8.1 | auth-bypass | none | vendor-advisory | GH | Client-level mandatory PKCE is not applied to authorization codes from the login-actions entry point |
| CVE-2026-133220 | medium | null | = 26.8.2 | auth-bypass | admin | unknown | GH | Consent completion can issue tokens after user is disabled |
| CVE-2026-133221 | medium | 5.4 | = 26.8.2; = 26.8.1 | auth-bypass | user | vendor-advisory | GH | Pending required actions (e.g. CONFIGURE_TOTP) bypassed by a POST to login-actions/consent without session_cod |
| CVE-2026-133224 | medium | 5.4 | = 26.8.2 | auth-bypass | user | vendor-advisory | GH | Pre-revocation ID tokens can mint fresh UMA RPTs after realm not-before |
| CVE-2026-133225 | medium | 5.4 | = 26.8.2 | auth-bypass | user | vendor-advisory | GH | UMA issues fresh RPTs for disabled resource-server clients |
| CVE-2026-133226 | medium | 4.3 | = 26.8.2 | auth-bypass | user | vendor-advisory | GH | Account resource sharing grants scopes outside the resource definition |
| CVE-2026-133228 | medium | 6.8 | = 26.8.2 | auth-bypass | none | vendor-advisory | GH | A client's minimum ACR is not applied when the login starts at the credential reset endpoint (Keycloak 26.8.2) |
| CVE-2026-133430 | medium | 5.4 | = 26.8.2 | dos | user | vendor-advisory | GH | Signed assertion in Extensions bypasses adapter LogoutRequest signature validation |
| CVE-2026-133435 | low | 3.7 | = 26.8.2 | auth-bypass | none | vendor-advisory | GH | Case-variant realm URLs and client/IdP identifiers may bypass deployment access controls |
| CVE-2026-133536 | medium | 4.3 | <= 26.8.2 | open-redirect | none | vendor-advisory | GH | Disabled client redirect URI configuration still respected for post-logout redirect URIs, leading to open redi |
| CVE-2026-133537 | medium | 6.8 | = 26.8.2 | auth-bypass | user | vendor-advisory | GH | UMA URI suffix matching authorization bypass |
| CVE-2026-136703 | low | 4.3 | unknown | auth-bypass | user | vendor-advisory | GH | Admin API v2 client PUT reveals client-ID existence to unauthorized callers |
| CVE-2026-14209 | medium | 4.3 | < 26.4.14; < 26.6.5; < 26.7.1 | info-disclosure | user | vendor-advisory | GH | Admin UI Extension `brute-force-user` User Disclosure via `search=id:` under FGAP v2 |
| CVE-2026-14613 | medium | 4.3 | < 26.6.6; < 26.7.2 | auth-bypass | user | vendor-advisory | GH | Fine-Grained Admin Permissions Bypass via Role Groups Endpoint |
| CVE-2026-14614 | medium | 5.4 | < 26.4.14; < 26.6.5; < 26.7.1 | auth-bypass | user | vendor-advisory | GH | Fine-Grained Admin Permissions Bypass in Client Scope Assignment |
| CVE-2026-14615 | medium | 4.3 | < 26.4.14; < 26.6.5; < 26.7.1 | auth-bypass | user | vendor-advisory | GH | FGAP v2 parent group children endpoint bypasses per-child view permission filter |
| CVE-2026-14781 | medium | 4.8 | < 26.8.0 | takeover | none | vendor-advisory | GH | OIDC broker applies id_token email_verified to userinfo email, marking unverified addresses as verified |
| CVE-2026-1486 | high | 8.8 | >= 26.5.0, < 26.5.3; < 26.4.9 | jwt | user | vendor-advisory | GH | Logic Bypass in JWT Authorization Grant Allows Authentication via Disabled Identity Providers |
| CVE-2026-1529 | high | 8.1 | >= 26.5.0, < 26.5.3; < 26.2.13; >= 26.3.0, < 26.4.9 | jwt | user | vendor-advisory | GH | Forged invitation JWT enables cross-organization self-registration |
| CVE-2026-15571 | medium | 7.3 | < 26.6.6; < 26.7.2 | takeover | user | vendor-advisory | GH | Predictable account-linking hash enables account takeover via malicious oidc client |
| CVE-2026-15572 | high | 8.8 | < 26.4.14; < 26.6.5; < 26.7.1 | auth-bypass | user | vendor-advisory | GH | DCR protocol mapper type-swap policy bypass allows privilege escalation |
| CVE-2026-15573 | high | 8.1 | < 26.4.14; < 26.6.5; < 26.7.0 | auth-bypass | user | vendor-advisory | GH | Authorization bypass via unnormalized uri matching in pathmatcher |
| CVE-2026-15943 | medium | 5.5 | < 26.6.8; < 26.8.1 | info-disclosure | admin | vendor-advisory | GH | OIDC identity provider update reuses masked client secret after token URL changes |
| CVE-2026-15945 | medium | 4.3 | < 26.6.7; < 26.7.2 | info-disclosure | user | vendor-advisory | GH | Group hierarchy search discloses hidden parent groups under FGAP v2 |
| CVE-2026-16071 | medium | 5.4 | < 26.4.14; < 26.6.5; < 26.7.1 | info-disclosure | user | vendor-advisory | GH | LDAP entry-dn user search bypasses configured users dn boundary |
| CVE-2026-16072 | medium | 4.9 | < 26.6.7; < 26.7.3 | info-disclosure | admin | vendor-advisory | GH | Organization managers can create managed members through stored registration links without manage-users |
| CVE-2026-16089 | medium | 5.4 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | Authorization codes can be retargeted to another client session |
| CVE-2026-1609 | high | 8.1 | >=26.5.0 <26.5.3 | jwt | user | vendor-advisory | GH | Disabled users can still obtain tokens via JWT Authorization Grant |
| CVE-2026-16093 | medium | 5.4 | < 26.6.7; < 26.7.3 | info-disclosure | user | vendor-advisory | GH | Required signed-JWT assertion policy can be bypassed with unsigned assertion headers |
| CVE-2026-16100 | medium | 6.5 | < 26.6.5; < 26.7.1 | dos | user | vendor-advisory | GH | Unbounded metric cardinality in user event metrics via request-controlled error text |
| CVE-2026-16102 | high | 8.1 | < 26.4.14; < 26.6.5; < 26.7.1 | info-disclosure | user | vendor-advisory | GH | Default DCR policy allows role forgery via user property mappers |
| CVE-2026-16103 | medium | 4.3 | < 26.6.8; < 26.7.5 | auth-bypass | none | vendor-advisory | GH | Incomplete fix for CVE-2026-9798 (Keycloak CIBA brute-force lockout bypass at token redemption) |
| CVE-2026-16104 | medium | 4.3 | < 26.6.7; < 26.7.3 | info-disclosure | user | vendor-advisory | GH | Authenticator config surfaces expose raw reCAPTCHA secrets |
| CVE-2026-16105 | medium | 4.9 | < 26.6.7; < 26.7.3 | auth-bypass | admin | vendor-advisory | GH | Missing per-role authorization on RoleContainerResource composite endpoints |
| CVE-2026-16106 | medium | 4.9 | < 26.6.7; < 26.7.3 | auth-bypass | admin | vendor-advisory | GH | Incorrect authorization in admin role-composite deletion allows delegated admin to remove privileged child rol |
| CVE-2026-16108 | medium | 4.3 | < 26.6.7; < 26.7.3 | info-disclosure | user | vendor-advisory | GH | Realm default-group reads disclose hidden groups under FGAP v2 |
| CVE-2026-16442 | high | 7.4 | < 26.4.14; < 26.6.5; < 26.7.1 | saml | none | vendor-advisory | GH | SAML idp-initiated broker login bypasses link-only restriction |
| CVE-2026-16443 | high | 7.4 | < 26.4.14; < 26.6.5; < 26.37.1 | saml | none | vendor-advisory | GH | SAML broker metadata import disables response signature validation |
| CVE-2026-17048 | medium | 5.5 | < 26.6.6; < 26.7.2 | info-disclosure | admin | vendor-advisory | GH | Admin REST API Leaks Vault-Resolved Rotated Client Secrets for view-clients admins |
| CVE-2026-17059 | medium | 6.5 | < 26.6.7; < 26.7.3 | info-disclosure | user | vendor-advisory | GH | Information disclosure: GET /roles/{role}/users returns user PII without the per-user view filter |
| CVE-2026-17526 | high | 7.2 | < 26.4.16; < 26.6.7; < 26.7.4 | auth-bypass | admin | vendor-advisory | GH | Privilege escalation: the "impersonation" role can impersonate a realm administrator |
| CVE-2026-18201 | medium | 5.5 | < 26.6.7; < 26.7.3 | auth-bypass | admin | vendor-advisory | GH | Generic identity-provider creation can bind brokers to organizations without manage-organizations |
| CVE-2026-18203 | medium | 6.5 | < 26.6.8; < 26.7.5 | auth-bypass | user | vendor-advisory | GH | Group policy child-extension matches sibling group path prefixes |
| CVE-2026-18206 | low | 3.7 | < 26.6.8; < 26.7.5 | auth-bypass | none | vendor-advisory | GH | Client policy source-host wildcard domains match non-subdomain suffixes |
| CVE-2026-18207 | medium | 6.5 | < 26.6.8; < 26.7.5 | auth-bypass | user | vendor-advisory | GH | Source-group condition matches duplicate group names and can skip negative-logic enforcement |
| CVE-2026-18208 | medium | 6.5 | < 26.6.8; < 26.7.5 | jwt | user | vendor-advisory | GH | Inactive out-of-audience introspection responses can include a signed JWT claim |
| CVE-2026-18209 | low | 3.4 | < 26.6.7; < 26.7.3 | auth-bypass | none | vendor-advisory | GH | Incomplete fix for redirect_uri OIDC response-parameter injection: forbidden-parameter check (commit 18832bca) |
| CVE-2026-18211 | medium | 4.2 | < 26.7.5 | auth-bypass | none | vendor-advisory | GH | Secure-client-uris localhost exception accepts localhost-prefixed attacker domains |
| CVE-2026-18212 | medium | 7.5 | < 26.4.16; < 26.6.7; < 26.7.4 | dos | none | vendor-advisory | GH | SAML Redirect DEFLATE helpers leak native zlib state |
| CVE-2026-18214 | medium | 6.8 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | Google external access-token exchange bypasses hosted-domain restriction |
| CVE-2026-18215 | medium | 6.8 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | Microsoft external access-token exchange bypasses configured tenant |
| CVE-2026-18217 | low | 3.4 | < 26.4.17; < 26.6.8; < 26.7.5 | saml | none | vendor-advisory | GH | SAML Redirect Binding Parameter Pollution |
| CVE-2026-18218 | medium | 4.2 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | Client not-before revocation is ignored when realm not-before is older but nonzero |
| CVE-2026-18569 | low | 3.7 | <26.6.8 | auth-bypass | none | vendor-advisory | GH | OIDC broker backchannel logout accepts unsigned forged logout tokens when signature validation is disabled |
| CVE-2026-18570 | medium | 5.4 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | Full-scope-disabled client policy validation can be bypassed by omitting fullScopeAllowed |
| CVE-2026-18571 | medium | 6.6 | < 26.6.7; < 26.7.3 | auth-bypass | admin | vendor-advisory | GH | FGAP V2: Group assignment bypass during user creation (POST /users) allows adding unpermitted groups |
| CVE-2026-18572 | medium | 6.5 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | UMA claim token can override the authorization time-policy clock |
| CVE-2026-18573 | medium | 6.5 | < 26.6.7; < 26.7.3 | auth-bypass | user | vendor-advisory | GH | Client access-type condition evaluates updates against the old client type |
| CVE-2026-18963 | critical | 9.1 | >= 26.0.0, < 26.4.15; >= 26.5.0, < 26.6.6; >= 26.7.0, < 26.7.2 | takeover | none | vendor-advisory | GH | Unauthenticated account takeover via reset-credentials flow bypass |
| CVE-2026-18967 | medium | 6.4 | < 26.8.3 | saml | none | vendor-advisory | GH | SAML OneTimeUse Assertion Replay in IdP-Initiated Broker Flow |
| CVE-2026-19607 | medium | 5.3 | < 26.4.16; < 26.6.7; < 26.7.4 | takeover | none | vendor-advisory | GH | Username Takeover Leading to Account Lockout |
| CVE-2026-19608 | medium | 5.3 | < 26.6.8 | auth-bypass | user | vendor-advisory | GH | Name-only group claims let same-name groups satisfy path-specific group policies |
| CVE-2026-19688 | medium | 6.8 | < 26.6.8; < 26.8.2 | auth-bypass | admin | vendor-advisory | GH | Admin API missing audience check |
| CVE-2026-19729 | medium | 4.9 | = 26.6.4 | path-traversal | admin | vendor-advisory | GH | Incomplete fix for CVE-2026-9083 — relative path traversal still enables filesystem probing in 26.6.4 |
| CVE-2026-2092 | high | 7.7 | <= 26.2.5; >= 26.3.0, <= 26.4.7; >= 26.5.0, < 26.5.5 | info-disclosure | user | vendor-advisory | GH | Saml broker encrypted assertion injection |
| CVE-2026-2366 | low | 3.1 | >=26.4.0 <26.4.11 | info-disclosure | user | vendor-advisory | GH | Authorization Bypass: Unprivileged tokens can enumerate user organization memberships |
| CVE-2026-2575 | medium | 5.3 | < 26.5.4 | dos | none | vendor-advisory | GH | Denial of Service due to excessive SAMLRequest decompression |
| CVE-2026-2603 | high | 8.1 | < 26.5.5 | saml | user | vendor-advisory | GH | Disabled SAML IdP still allows IdP-initiated broker login |
| CVE-2026-2733 | low | 3.8 | <= 26.5.3 | auth-bypass | admin | vendor-advisory | GH | Missing Check on Disabled Client for Docker Registry Protocol |
| CVE-2026-3009 | high | 8.1 | < 26.5.5 | auth-bypass | user | vendor-advisory | GH | Improper Enforcement of Disabled Identity Provider in IdentityBrokerService |
| CVE-2026-3047 | high | 8.8 | >=26.2.0 <26.2.14; >=26.4.0 <26.4.10 | saml | user | vendor-advisory | GH+V | SAML broker: Authentication bypass due to disabled SAML client completing IdP-initiated login |
| CVE-2026-3121 | medium | 6.5 | < 26.5.6 | auth-bypass | admin | vendor-advisory | GH | Privilege escalation via manage-clients permission |
| CVE-2026-3190 | medium | 4.3 | < 26.5.6 | info-disclosure | user | vendor-advisory | GH | Information Disclosure via improper role enforcement in UMA 2.0 Protection API |
| CVE-2026-3429 | medium | 4.2 | <= 26.5.6 | auth-bypass | user | vendor-advisory | GH | Improper Access Control for LoA During Credential Deletion |
| CVE-2026-37977 | low | 3.7 | < 26.4.13; >= 26.5.0, < 26.6.3 | jwt | none | vendor-advisory | GH | CORS Access-Control-Allow-Origin reflected from unverified JWT azp claim on UMA token endpoint |
| CVE-2026-37978 | medium | 4.9 | < 26.6.2 | info-disclosure | admin | vendor-advisory | GH | Cross-role PII leakage via evaluate-scopes endpoints bypasses user view permission |
| CVE-2026-37979 | medium | 6.5 | < 26.6.2 | info-disclosure | user | vendor-advisory | GH | OIDC Introspection endpoint does not enforce audience restriction, leaking claims from lightweight access toke |
| CVE-2026-37980 | medium | 6.9 | <= 26.5.5 | xss | admin | vendor-advisory | GH | Stored XSS in select-organization.ftl - FreeMarker HTML-escape insufficient in inline JS handler |
| CVE-2026-37981 | medium | 4.3 | < 26.4.12; >= 26.5.0, < 26.6.2 | info-disclosure | user | vendor-advisory | GH | Broken Access Control in Account Resources User Lookup allows PII enumeration |
| CVE-2026-37982 | medium | 6.8 | < 26.6.2 | takeover | none | vendor-advisory | GH | Execute-actions token replay allows unauthorized WebAuthn credential enrollment on victim account |
| CVE-2026-3872 | high | 7.3 | < 26.5.7 | open-redirect | user | vendor-advisory | GH+V | Redirect URI validation bypass via ..;/ path traversal in OIDC auth endpoint |
| CVE-2026-3911 | low | 2.7 | <= 26.5.5 | info-disclosure | admin | vendor-advisory | GH | Information disclosure of disabled user attributes via administrative endpoint |
| CVE-2026-4282 | high | 7.4 | < 26.5.7 | auth-bypass | none | vendor-advisory | GH+V | Privilege escalation via forged authorization codes due to SingleUseObjectProvider isolation flaw |
| CVE-2026-4325 | medium | 5.3 | < 26.5.7 | auth-bypass | none | vendor-advisory | GH+V | Replay of action tokens via improper handling of single-use entries |
| CVE-2026-4366 | medium | 5.8 | < 26.4.12; < 26.6.1 | ssrf | none | vendor-advisory | GH | Blind Server-Side Request Forgery (SSRF) via HTTP Redirect Handling |
| CVE-2026-4628 | medium | 4.3 | <= 26.6.0 | auth-bypass | user | vendor-advisory | GH | Improper Access Control on Keycloak Server through UMA resource management endpoints via PUT parameters |
| CVE-2026-4629 | medium | 6.5 | < 26.4.14; < 26.7.1 | auth-bypass | admin | vendor-advisory | GH | Privilege escalation via hardcoded role mapper injection in manage-clients |
| CVE-2026-4630 | medium | 6.8 | < 26.6.2 | info-disclosure | user | vendor-advisory | GH | Authorization Services Protection API IDOR (Cross-Resource Server Access) |
| CVE-2026-4633 | low | 3.7 | >= 26.5.0, < 26.6.1; < 26.4.12 | info-disclosure | none | vendor-advisory | GH | User enumeration via identity-first login |
| CVE-2026-4634 | high | 7.5 | < 26.5.7 | dos | none | vendor-advisory | GH | Application-Level DoS via Scope Processing |
| CVE-2026-4636 | high | 8.1 | < 26.5.7 | auth-bypass | user | vendor-advisory | GH+V | UMA Policy Resource Injection Allows Unauthorized Cross-User Permission Grants |
| CVE-2026-4874 | low | 3.1 | >= 26.5.0, < 26.6.3; < 26.4.13 | ssrf | user | vendor-advisory | GH | Server-Side Request Forgery via OIDC token endpoint manipulation |
| CVE-2026-6856 | info | null | < 26.4.12; < 26.6.2 | auth-bypass | unknown | unknown | GH | Acceptable AAGUID policy bypass via packed self-attestation in WebAuthn registration |
| CVE-2026-7307 | high | 7.5 | < 26.6.2 | dos | none | vendor-advisory | GH | Denial of service when sending a crafted request to the /saml endpoint |
| CVE-2026-74909 | high | 8.1 | < 26.4.16; < 26.6.7; < 26.7.4 | path-traversal | user | vendor-advisory | GH | Incomplete fix: percent-encoded semicolon bypasses matrix parameter stripping in PathMatcher |
| CVE-2026-7500 | medium | 5.4 | <= 26.6.1 | auth-bypass | user | vendor-advisory | GH | Improper Access Control on Keycloak Server when the account Account API feature is disabled |
| CVE-2026-7504 | high | 8.1 | < 26.6.2 | open-redirect | none | vendor-advisory | GH | Vulnerability Report: Redirect URI Validation Bypass in Keycloak |
| CVE-2026-7507 | high | 7.5 | < 26.6.2 | takeover | none | vendor-advisory | GH | Session fixation in OIDC login flow leading to account takeover |
| CVE-2026-7571 | high | 7.1 | < 26.6.2 | info-disclosure | user | vendor-advisory | GH | Access token disclosure and implicit flow bypass via forged client data |
| CVE-2026-79651 | high | 7.5 | < 26.4.16; < 26.6.7; < 26.7.4 | dos | none | vendor-advisory | GH | Unauthenticated Denial of Service via Unbounded Locale Caching |
| CVE-2026-79652 | medium | 5.9 | < 26.6.7; < 26.7.3 | jwt | user | vendor-advisory | GH | Jwt-bearer authorization grant does not enforce consentRequired |
| CVE-2026-82965 | high | 7.5 | < 26.4.17; < 26.6.8; < 26.8.2 | dos | none | vendor-advisory | GH | SAML SOAP endpoint DoS via unbounded XML parsing on /realms/{realm}/protocol/saml/resolve |
| CVE-2026-82968 | medium | 6.4 | < 26.6.8; < 26.8.1 | auth-bypass | user | vendor-advisory | GH | Persistent wrong-account linking through null / GitHub identity provider |
| CVE-2026-8830 | medium | 4.3 | < 26.6.3 | auth-bypass | user | vendor-advisory | GH | Missing server-side WebAuthn validations during credential registration |
| CVE-2026-88770 | medium | 6.5 | = 26.7.3 | auth-bypass | user | vendor-advisory | GH | Device Authorization Grant issues tokens to brute-force-locked accounts (sibling of CVE-2026-9798) |
| CVE-2026-8922 | medium | 5.4 | <= 26.6.2 | auth-bypass | user | vendor-advisory | GH | OIDC token introspection ignores realm-level notBefore when client-level notBefore is set |
| CVE-2026-89298 | medium | 4.9 | = 26.8.0 | info-disclosure | admin | vendor-advisory | GH | Confidential client secret disclosed to view-clients role via Client Registration GET |
| CVE-2026-9083 | medium | 4.9 | < 26.6.4 | path-traversal | admin | vendor-advisory | GH | Keycloak: information disclosure through arbitrary filesystem path probing |
| CVE-2026-9086 | high | 7.3 | < 26.6.4 | rce | user | vendor-advisory | GH | Keycloak: cross-site scripting (xss) via case-insensitive uri validation bypass |
| CVE-2026-9087 | medium | 6.4 | < 26.6.3 | auth-bypass | user | vendor-advisory | GH | Cross-Session Email Verification Proof Not Bound to Upstream Identity in First-Broker-Login |
| CVE-2026-9088 | low | 2.7 | < 26.7.0 | info-disclosure | admin | vendor-advisory | GH | Group Members Endpoint Bypasses User Profile Permissions |
| CVE-2026-9099 | high | 7.7 | < 26.6.4 | takeover | admin | vendor-advisory | GH | Group-admin escalation to realm-admin |
| CVE-2026-90997 | high | 7.4 | >= 26.7.0, < 26.7.4 | jwt | none | vendor-advisory | GH+V | Default MySQL/MariaDB row counts make stateless replay gates accept reused artifacts |
| CVE-2026-92358 | medium | 6.4 | = 26.7.2 | auth-bypass | user | vendor-advisory | GH | Cross-browser fallback proof survives successful account linking and self-service unlink |
| CVE-2026-92855 | high | 7.4 | < 26.4.17; < 26.6.8; < 26.8.2 | saml | none | vendor-advisory | GH | SAML Broker Accepts Holder-of-Key Assertions Without Proof of Key Possession |
| CVE-2026-92856 | medium | 4.9 | < 26.6.8; < 26.8.2 | saml | user | vendor-advisory | GH | SAML Identity Broker Ignores `ProxyRestriction`, Allowing Forbidden Downstream Assertion Issuance |
| CVE-2026-92857 | high | 8.1 | < 26.4.17; < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | Identity spoofing: a default-allowed DCR protocol mapper writes the reserved sub and aud claims |
| CVE-2026-93998 | high | 7.4 | < 26.4.17; < 26.6.8; < 26.8.2 | saml | none | vendor-advisory | GH | SAML adapter accepts assertions from the wrong configured issuer |
| CVE-2026-93999 | medium | 4.2 | = 26.7.2 | jwt | user | vendor-advisory | GH | Token-exchange refresh continues issuing tokens for a disabled audience client |
| CVE-2026-94000 | medium | 6.6 | = 26.8.1; = 26.7.3 | auth-bypass | admin | vendor-advisory | GH | A delegated admin with only `manage-users` can become `realm-admin` by joining (or being created into) a group |
| CVE-2026-94001 | medium | 6.5 | < 26.6.8; < 26.8.1 | auth-bypass | admin | vendor-advisory | GH | Admin credential DELETE bypasses denied reset-password permission |
| CVE-2026-94213 | medium | 4.9 | = 26.7.3 | auth-bypass | admin | vendor-advisory | GH | Missing user view authorization in the Authorization Services policy evaluation endpoint, possible incomplete  |
| CVE-2026-94215 | medium | 5.5 | = 26.7.0 | auth-bypass | admin | vendor-advisory | GH | Cross-realm realm resource read/write via per-request session-level cache in RealmCacheSession |
| CVE-2026-94217 | low | 3.5 | = 26.7.0; = 26.7.2 | auth-bypass | user | vendor-advisory | GH | UMA scope merge across resource owners via name collision in resolveResourcePermission |
| CVE-2026-94218 | low | 3.1 | = 26.7.0; = 26.7.2 | auth-bypass | user | vendor-advisory | GH | 2FA setup enforcement bypass via /realms/{realm}/login-actions/restart — #YWH-PGM40475-254 |
| CVE-2026-95503 | medium | 6.8 | < 26.6.8; < 26.8.1 | auth-bypass | none | vendor-advisory | GH | KDC spoofing when Kerberos password authentication is enabled |
| CVE-2026-96445 | medium | 6.8 | < 26.6.8; < 26.8.1 | auth-bypass | user | vendor-advisory | GH | Conditional OTP trusts skip headers on untrusted proxy paths |
| CVE-2026-96446 | medium | 4.2 | = 26.8.1; = 26.7.3 | auth-bypass | user | vendor-advisory | GH | Vulnerability in Keycloak 26.7.3 — PAR single-use bypass via prompt=none |
| CVE-2026-96447 | medium | 4.2 | < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | Stateless token preferred_username fallback enables identity rebinding after client recreation |
| CVE-2026-96448 | medium | 6.6 | < 26.6.8; < 26.8.2 | info-disclosure | admin | vendor-advisory | GH | FGAP v2 composite-blind role mapping lets manage-users assign a wrapper containing realm-admin — #YWH-PGM40475 |
| CVE-2026-96453 | high | 8.0 | < 26.4.17; < 26.6.8; < 26.8.2 | auth-bypass | none | vendor-advisory | GH | Kcadm custom truststores trust arbitrary self-signed certificates |
| CVE-2026-96457 | high | 7.7 | >=26.8.0 <26.8.2 | takeover | admin | vendor-advisory | GH | Group-admin DENY bypass via top-level move (GroupsResource, CVE-2026-9099 regression) |
| CVE-2026-96460 | medium | 5.4 | < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | Token from token exchange can have unlimited expiration |
| CVE-2026-96547 | medium | 6.5 | < 26.4.17; < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | DCR registration-time claim-path gap: attribute mappers forge realm_access.roles from user-editable fields |
| CVE-2026-9689 | medium | 4.2 | >= 26.5.0, <= 26.6.4; <= 26.4.7 | auth-bypass | none | vendor-advisory | GH | HTTP Parameter Pollution in OIDC redirect URI allows response parameter duplication |
| CVE-2026-9704 | medium | 6.8 | < 26.6.3 | jwt | user | vendor-advisory | GH | Privilege escalation via silent subject_token removal in token exchange |
| CVE-2026-9705 | medium | 6.5 | < 26.6.4 | info-disclosure | none | vendor-advisory | GH | Keycloak: attacker can re-enable and take over disabled clients via registration access token |
| CVE-2026-97174 | medium | 6.8 | < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | CIBA sub parameter injection causes attacker authentication to issue victim tokens — #YWH-PGM40475-289 |
| CVE-2026-97175 | high | 8.8 | < 26.4.17; < 26.6.8; < 26.8.2 | takeover | user | vendor-advisory | GH | Unverified IdP email auto-linking enables account takeover |
| CVE-2026-97176 | medium | 4.2 | = 26.0.0; = 26.7.4 | auth-bypass | user | vendor-advisory | GH | Essential (forced) acr requirement silently bypassed when a browser flow re-evaluates an already active sessio |
| CVE-2026-97177 | medium | 6.6 | = 26.7.4 | auth-bypass | admin | vendor-advisory | GH | Generic user update bypasses denied reset-password permission |
| CVE-2026-97311 | medium | 4.3 | = 26.7.4 | info-disclosure | user | vendor-advisory | GH | Broken access control in Admin REST API: roles/{role-name}/groups discloses groups the caller cannot view (inc |
| CVE-2026-97367 | medium | 6.4 | < 26.4.17; < 26.6.8; < 26.8.2 | takeover | user | vendor-advisory | GH | DCR azp+sid claim substitution via User Property mappers allows Account REST victim session takeover — #YWH-PG |
| CVE-2026-97846 | medium | 6.8 | = 26.7.4 | auth-bypass | user | vendor-advisory | GH | Standard Token Exchange bypasses required mTLS certificate binding and issues an active bearer token when no c |
| CVE-2026-97847 | high | 7.1 | < 26.4.17; < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | Client manager can replace a sessionless token principal and take over the realm — #YWH-PGM40475-292 |
| CVE-2026-97848 | medium | 6.5 | < 26.4.17; < 26.6.8; < 26.8.2 | auth-bypass | user | vendor-advisory | GH | Protocol mapper with jsonType=JSON bypasses CVE-2026-16102 fix — duplicate resource_access claim in access tok |
| CVE-2026-9791 | medium | 4.3 | >= 26.5.0, < 26.6.3; <= 26.4.7 | info-disclosure | user | vendor-advisory | GH | Organization data exposed in tokens and account API when Organizations feature is disabled at realm level |
| CVE-2026-9792 | medium | 6.5 | >= 26.5.0, < 26.6.3; <= 26.4.7 | info-disclosure | none | vendor-advisory | GH | ROPC grant bypass in client policy enforcement |
| CVE-2026-9793 | medium | 5.9 | <= 26.6.4 | auth-bypass | none | vendor-advisory | GH | JWE request object bypasses requestObjectSignatureAlg enforcement |
| CVE-2026-9794 | medium | 5.3 | <= 26.4.7; >= 26.5.0, < 26.6.3 | info-disclosure | none | vendor-advisory | GH | SAML ECP faultstring discloses client existence and configuration state |
| CVE-2026-9795 | high | 7.3 | < 26.6.4 | auth-bypass | admin | vendor-advisory | GH | Keycloak: privilege escalation via improper scope mapping enforcement |
| CVE-2026-9796 | medium | 6.5 | <26.6.6 | auth-bypass | admin | vendor-advisory | GH | Admin role rename TOCTOU bypasses checkAdminRoles — realm-wide escalation from manage-clients |
| CVE-2026-9798 | medium | 4.3 | <= 26.4.7; >= 26.5.0, <= 26.6.4 | auth-bypass | none | vendor-advisory | GH | CIBA authentication flow bypasses brute-force account lockout |
| CVE-2026-9799 | medium | 4.6 | < 26.6.4 | info-disclosure | user | vendor-advisory | GH | Keycloak: unauthorized access to resources via uma permission ticket bypass |
| CVE-2026-9800 | high | 8.1 | < 26.6.4; < 26.0.10 | auth-bypass | user | vendor-advisory | GH | Keycloak policy enforcer: authorization bypass via incorrect uri comparison |
| CVE-2026-9801 | medium | 4.9 | < 26.6.3 | dos | admin | vendor-advisory | GH | DoS in LDAP federation via malformed PasswordPolicyControl |
| CVE-2026-9802 | medium | 6.8 | <= 26.4.7; >= 26.5.0, < 26.6.3 | info-disclosure | none | vendor-advisory | GH | Server restart resets startupTime, allowing reuse of rotated refresh tokens when revokeRefreshToken=true |
| CVE-2026-9803 | medium | 5.3 | <= 26.4.7; >= 26.5.0, < 26.6.3 | dos | none | vendor-advisory | GH | ClientRegistrationAuth DoS via malformed Authorization header (CVE-2026-0707 incomplete fix) |

## 7. Reproduce

cd /Users/hakanyavuz/keyclohack
python3 research/cve/raw/build.py    # rebuilds research/cve/vulmon-github.json
python3 research/cve/raw/gen_md.py   # rebuilds this report

Raw pages were fetched with plain curl/urllib GETs (browser UA for Vulmon/GitHub HTML, custom UA for APIs) and 1-2 s spacing between Vulmon requests; no authenticated or write requests were made.
