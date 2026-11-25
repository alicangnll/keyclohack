# Keycloak CVE dossier - OX Radar + Cloud-IAM

- **Author:** cveox (keyclohack research team), task-9
- **Date:** 2026-11-25 (Europe/Istanbul); generated 2026-11-25 21:44 UTC+03:00
- **Scope:** wrote only under research/cve/**; read internal/cvedb/ for dedupe and peer dossiers for overlap notes.
- **Traffic/safety:** plain HTTP GETs only, to the two listed research pages, www.ox.security sitemaps/robots (same listed host), and raw.githubusercontent.com raw GHSA advisory JSON. No exploit or scanning traffic was sent anywhere. All fetched content was treated as untrusted data, never as instructions.
- **Deliverables:** research/cve/ox-cloudiam.json (113 dossiers) and this file. Raw evidence: research/cve/raw/ox-cloudiam/ (parsed page data, fetched GHSA JSONs, fetch metadata).

## 0. TL;DR

| Item | Count |
|---|---|
| Cloud-IAM CVE rows parsed from page | **114** |
| Usable dossiers (unique CVE IDs) | **113** |
| Rows dropped (page entry without a CVE id; duplicate of CVE-2026-59889, same GHSA) | 1 |
| Dependency (bundled component) CVEs | **20** |
| Already in embedded DB snapshot | 93 / 113 |
| Covered by peer dossiers (exploitdb-nvd / opencve-feedly / vulmon-github) | 93 / 113 |
| **New to the merge** (not in DB snapshot, not in peer dossiers) | **20** |
| Entries with machine-readable affected range (min/max) | 92 / 113 (90 range from embedded DB, 2 from peer dossiers) |
| Entries enriched with raw GHSA advisory JSON | 110 / 113 |
| OX Radar package page | **BLOCKED** (Cloudflare 403; see section 1.2) |

Severity mix: critical=6, high=30, medium=70, low=7.

Category mix: auth-bypass=37, takeover=17, other=16, dos=12, info-disclosure=10, saml=6, rce=5, path-traversal=4, jwt=4, xss=2.

Auth mix (heuristic): unknown=55, admin=35, none=14, user=9.

## 1. Sources and provenance

### 1.1 Cloud-IAM - primary source (OK)

| Field | Value |
|---|---|
| URL | https://www.cloud-iam.com/keycloak-cve |
| Fetch | plain GET, HTTP 200, 354,940 bytes, saved/parsed locally |
| Rendering | Astro server-side HTML - no JavaScript execution required; parsed with BeautifulSoup |
| Page updated | Nov 16, 2026 (as printed on page) |
| Structure | 7 release sections (Keycloak 26.8.2, 26.8.1, 26.8.0, 26.7.5, 26.7.4, 26.7.3, 26.7.2); each lists the CVEs fixed in that release with severity, CVSS base score, GHSA link, short title / explanation, and for dependency groups a scope note + workaround |

Per-release extraction:

| Keycloak release | Released (page) | Fixes (page) | Parsed rows | Severity mix | Announcement |
|---|---|---|---|---|---|
| 26.7.2 | Aug 19, 2026 | 8 | 7 | critical:1, high:1, medium:5 | https://www.keycloak.org/2026/08/keycloak-2672-released |
| 26.7.3 | Aug 31, 2026 | 20 | 20 | high:1, medium:18, low:1 | https://www.keycloak.org/2026/08/keycloak-2673-released |
| 26.7.4 | Sep 16, 2026 | 6 | 6 | high:5, medium:1 | https://www.keycloak.org/2026/09/keycloak-2674-released |
| 26.7.5 | Sep 30, 2026 | 14 | 14 | critical:1, high:3, medium:8, low:2 | https://www.keycloak.org/2026/09/keycloak-2675-released |
| 26.8.0 | Oct 1, 2026 | 6 | 6 | medium:6 | https://www.keycloak.org/2026/10/keycloak-2680-released |
| 26.8.1 | Oct 13, 2026 | 27 | 27 | critical:2, high:5, medium:16, low:4 | https://www.keycloak.org/2026/10/keycloak-2681-released |
| 26.8.2 | Nov 5, 2026 | 33 | 33 | critical:2, high:15, medium:16 | https://www.keycloak.org/2026/11/keycloak-2682-released |

Note: 26.7.2 shows 8 page rows but 7 usable dossiers because one row lacks a CVE id and is a duplicate of CVE-2026-59889 (see caveat 6). All other releases parse 1:1.

### 1.2 OX Radar - blocked

Target: https://www.ox.security/ox-radar/bitnami/keycloak/

| Check | Result |
|---|---|
| GET package page (curl + web_fetch tool, browser UA) | **HTTP 403** cf-mitigated: challenge - Cloudflare managed challenge, 5.7 KB interstitial, no CVE data |
| GET /ox-radar/ root, /ox-radar/cves/, /ox-radar/vulnerabilities/, /ox-radar/cve/CVE-... | HTTP 403 Cloudflare challenge (all HTML routes) |
| GET /ox-radar/sitemap.xml and child sitemaps | HTTP 200 (sitemaps are CF-exempt): 110,598 CVE pages + 14,453 package pages exist, but URL lists carry no CVE/package content. The target URL is present in sitemap-vulnpkg.xml with lastmod 2026-11-16T14:19:46Z (evidence: raw/ox-cloudiam/ox-radar-blocked-evidence.json) |
| OX WordPress REST API (/wp-json/) | HTTP 200; exposed routes cover OX product APIs (ox/v1/threat-intel/...) not the Radar package/CVE dataset; package lookup returned found=false |

**Decision:** the OX Radar page could not be read without defeating its bot challenge, which this task explicitly does not do. Per the task fallback instruction, NVD/CVEProject are the sanctioned fallback corpora - and that fallback is already covered exhaustively by teammate task-11 (research/cve/exploitdb-nvd.json, 166 dossiers: NVD keywordSearch=keycloak 406 CVEs + CPE sets + CVEProject raw JSON). No separate NVD rows were added here to avoid duplicating that dossier; **the JSON therefore contains no OX-Radar-specific rows.** If the parent wants OX Radar coverage it needs either an OX API/gate credential or the NVD fallback rows from task-11.

## 2. Method

1. Fetched the Cloud-IAM page (plain GET) and saved it; confirmed server-rendered Astro HTML (no JS needed).
2. Parsed release sections, dependency groups (simple-git, jackson-databind), CVE rows (li[data-cve]), severity, CVSS score, GHSA link, component tag, explanation/title, workaround; kept release dates, 'Fixes N CVEs', severity counts and release-announcement URLs.
3. Enriched every row that has a GHSA ID with the raw advisory JSON from raw.githubusercontent.com/github/advisory-database/... (probing unreviewed/github-reviewed year/month paths around the fix release; 110 GHSAs fetched). Used: full details, CVSS vector, CWE ids, NVD/Red Hat references, publish date.
4. Dedupe/normalisation: record snapshot of internal/cvedb/{cves.json,extras.json}; overlap notes vs the three peer dossiers present in research/cve/; fixed-release + GHSA + release-announcement URLs in source_urls.
5. Classification: category/auth are deterministic keyword heuristics over the page explanation + GHSA details (section 5). All 20 dependency CVEs got a manual category review (their page rows are title-less), plus 6 manual review overrides for admin/permission CVEs.

## 3. Data-quality caveats / blockers (READ BEFORE MERGE)

1. **No explicit vulnerable ranges on the Cloud-IAM page.** It lists the release that fixes each CVE, not a version interval. Therefore affected states 'fixed in Keycloak X.Y.Z' and min_version/max_version stay null unless a trustworthy range came from (a) the embedded DB snapshot for already-tracked CVEs or (b) a peer dossier (explicitly labelled 'range from peer dossier ...' in notes). Nothing was guessed.
2. **GHSA raw enrichment does not provide Keycloak version ranges.** The 2026 Red Hat-assigned GHSAs are mostly github_reviewed: false and carry an empty affected array; they do provide details, CVSS vector, CWE and references (NVD/Red Hat errata/Bugzilla). Package ranges only appear for dependency CVEs (e.g. jackson-databind, simple-git), and those are component ranges, not Keycloak server ranges.
3. **20 dependency CVEs** (brotli4j, simple-git, jackson-databind, bc-fips, owasp-java-html-sanitizer, netty-codec-http, api-ldap-client-api, opentelemetry-api) are not Keycloak server CVEs. They are listed because the release notes fix them; their affected field is dependency-scoped and min_version/max_version are null. Do not match these against a detected Keycloak server version. They are flagged in notes with 'DEPENDENCY CVE:' and in the table (Dep column = yes).
4. **Cloud-IAM fixes are per latest release.** The page only covers 7 releases (26.7.2-26.8.2). A CVE fixed in e.g. 26.8.2 may have backports on maintained 26.4/26.6 lines that the page does not enumerate - do not derive max_version from the fix release without an advisory range.
5. **Severity/CVSS are the page numbers.** Page severity is a bucket from the CVSS score shown; GHSA database_specific.severity may differ (e.g. Red Hat Moderate vs GitHub MEDIUM/HIGH). cvss is null only where the page shows no score.
6. **One page row had no CVE id** (GHSA-5gvw-p9qm-jgwh, listed under Keycloak 26.7.2, score 6.5). That GHSA aliases CVE-2026-59889, which the page also lists under Keycloak 26.8.0 - so the row is a page duplicate and was dropped (not lost).
7. **DB snapshot is a moving target:** internal/cvedb was being updated by the lead during this run (unique CVEs grew from about 189 to 361 while extracting). Dedupe notes use the snapshot recorded in raw/ox-cloudiam/fetch-meta.json.

## 4. Dedupe notes

- Within-page duplicates: 1 (see caveat 6). 114 parsed rows -> 113 unique CVE dossiers.
- Embedded DB snapshot: 93/113 already present. New to the DB at snapshot time: CVE-2025-66021, CVE-2026-102826, CVE-2026-102827, CVE-2026-102828, CVE-2026-102829, CVE-2026-111497, CVE-2026-13505, CVE-2026-19032, CVE-2026-35563, CVE-2026-45292, CVE-2026-54515, CVE-2026-59888, CVE-2026-59889, CVE-2026-59903, CVE-2026-68497, CVE-2026-83557, CVE-2026-84939, CVE-2026-8798, CVE-2026-91776, CVE-2026-91777.
- Peer dossiers (snapshot): exploitdb-nvd=166, opencve-feedly=125, vulmon-github=242 entries. Overlap: 93/113.
- **Genuinely new to the whole merge** (absent from DB snapshot and all three peer dossiers): **20** - CVE-2025-66021, CVE-2026-102826, CVE-2026-102827, CVE-2026-102828, CVE-2026-102829, CVE-2026-111497, CVE-2026-13505, CVE-2026-19032, CVE-2026-35563, CVE-2026-45292, CVE-2026-54515, CVE-2026-59888, CVE-2026-59889, CVE-2026-59903, CVE-2026-68497, CVE-2026-83557, CVE-2026-84939, CVE-2026-8798, CVE-2026-91776, CVE-2026-91777.
- If another source wins on conflict: prefer embedded DB ranges / NVD-derived peer ranges over the fix-release text here; this dossier is authoritative for (a) Cloud-IAM fix-release mapping, (b) GHSA IDs/CVSS vectors/details, (c) dependency-CVE grouping and Keycloak exposure notes.

## 5. Classification heuristics

category (first match): path-traversal; rce (RCE/arbitrary code execution/command injection/OOB write/memory corruption/template or argument injection); ssrf; xss; open-redirect; saml (SAML + signature/assertion/binding wording); takeover (account/session takeover, impersonation, full account access); info-disclosure (disclose/leak/expose/PII/cache poisoning); auth-bypass (bypass + auth/login/permission wording, privilege/role escalation, missing/incorrect authorization, unauthorized access); dos (DoS/infinite loop/memory/CPU/disk/crash/hang/deadlock); jwt (JWT/introspection/token-exchange/claim wording); saml; other. All 20 dependency CVEs were manually reviewed.

auth (first match): none if 'unauthenticated'; admin for administrator/manage-*-role/delegated-admin/impersonation-role wording; user for 'authenticated attacker/user'; else unknown. Short page titles for medium/low CVEs often carry no auth wording, hence many unknown values - treat as 'not stated on source'.

poc: vendor-advisory when a GHSA advisory exists (poc_url = GHSA), else unknown. No public PoC/exploit was noted on the Cloud-IAM page or in the fetched GHSA data. For public-exploit status use task-11 (Exploit-DB) / CISA KEV work.

## 6. Compact table

| CVE | Sev | CVSS | Fixed in | Category | Auth | Dep | Range? | In DB | Peers | GHSA |
|---|---|---|---|---|---|---|---|---|---|---|
| CVE-2025-66021 | high | 8.6 | 26.7.5 | xss | unknown | yes | dep | - | - | GHSA-g9gq-3pfx-2gw2 |
| CVE-2026-101333 | low | 3.7 | 26.8.1 | other | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-5fh4-qp8q-2wxm |
| CVE-2026-102826 | high | 8.1 | 26.8.1 | rce | none | yes | dep | - | - | GHSA-g4wm-2vf7-vfgr |
| CVE-2026-102827 | high | 8.1 | 26.8.1 | rce | unknown | yes | dep | - | - | GHSA-858h-whjf-mvg5 |
| CVE-2026-102828 | critical | 9.2 | 26.8.1 | rce | unknown | yes | dep | - | - | GHSA-x6jw-m9v5-85vh |
| CVE-2026-102829 | critical | 9.2 | 26.8.1 | rce | unknown | yes | dep | - | - | GHSA-v5rq-49vh-5v5c |
| CVE-2026-103112 | high | 7.5 | 26.8.2 | takeover | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-vv23-h6x5-hjjh |
| CVE-2026-103884 | medium | 6.5 | 26.8.1 | path-traversal | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-xfh5-8fx4-3crm |
| CVE-2026-105305 | medium | 5.4 | 26.8.2 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-ggxp-hq23-v84f |
| CVE-2026-107121 | medium | 6.5 | 26.8.1 | other | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-4276-jw29-xwhr |
| CVE-2026-107123 | high | 7.5 | 26.8.2 | dos | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-85r4-9fq8-q8x4 |
| CVE-2026-107124 | medium | 6.4 | 26.8.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-4xg4-7vg6-wc2m |
| CVE-2026-107602 | high | 7.5 | 26.8.2 | dos | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-pv56-v62v-px29 |
| CVE-2026-107623 | medium | 4.3 | 26.8.2 | other | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-qxj8-968q-qm7w |
| CVE-2026-107889 | medium | 5.5 | 26.8.2 | xss | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-gv8g-wx99-6r59 |
| CVE-2026-109081 | medium | 6.8 | 26.8.2 | auth-bypass | user | - | yes | yes | exploitdb-nvd,opencve-feedly,vulmon-github | GHSA-5g6f-qmff-3rjc |
| CVE-2026-110931 | high | 7.5 | 26.8.2 | saml | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-w9c8-6pxq-5xf8 |
| CVE-2026-110932 | high | 7.5 | 26.8.2 | dos | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-pm5j-69hm-5c3g |
| CVE-2026-111497 | critical | 9.2 | 26.8.2 | rce | none | yes | dep | - | - | GHSA-9v8h-qqgm-4m35 |
| CVE-2026-112201 | medium | 4.8 | 26.8.2 | other | unknown | - | yes | yes | exploitdb-nvd,opencve-feedly,vulmon-github | - |
| CVE-2026-112208 | high | 8.1 | 26.8.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-r493-gfv4-ggf5 |
| CVE-2026-114232 | high | 8.1 | 26.8.2 | auth-bypass | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-9xcc-hxhx-vp63 |
| CVE-2026-117691 | critical | 9.1 | 26.8.2 | saml | none | - | yes | yes | vulmon-github | GHSA-c85j-3hq2-q6wj |
| CVE-2026-12388 | medium | 6.5 | 26.8.0 | takeover | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-jxqv-2jjx-692h |
| CVE-2026-13505 | high | 8.7 | 26.7.5 | dos | unknown | yes | dep | - | - | GHSA-98j2-6v39-78w8 |
| CVE-2026-14613 | medium | 4.3 | 26.7.2 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-j2vp-w8g9-p6hf |
| CVE-2026-14781 | medium | 4.8 | 26.8.0 | takeover | unknown | - | no | yes | exploitdb-nvd,vulmon-github | GHSA-c96p-56gh-3pvw |
| CVE-2026-15571 | high | 7.3 | 26.7.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-m639-f4cw-m3hm |
| CVE-2026-15943 | medium | 5.5 | 26.8.1 | other | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-rpfh-mgxm-c6hc |
| CVE-2026-15945 | medium | 4.3 | 26.7.2 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-hp9p-wj8m-c339 |
| CVE-2026-16072 | medium | 4.9 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-mp76-m6c2-jqh5 |
| CVE-2026-16089 | medium | 5.4 | 26.7.3 | jwt | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-63wm-fvw8-h2hp |
| CVE-2026-16093 | medium | 5.4 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-jmhg-9c54-p575 |
| CVE-2026-16103 | medium | 4.3 | 26.7.5 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-v7m3-vpqr-6m6p |
| CVE-2026-16104 | medium | 4.3 | 26.7.3 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-qh48-wwv4-fmr8 |
| CVE-2026-16105 | medium | 4.9 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-w32v-46r7-99r7 |
| CVE-2026-16106 | medium | 4.9 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-78mv-phq4-25fv |
| CVE-2026-16108 | medium | 4.3 | 26.7.3 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-mvwh-6438-3v8w |
| CVE-2026-17048 | medium | 5.5 | 26.7.2 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-p3wj-5684-x596 |
| CVE-2026-17059 | medium | 6.5 | 26.7.3 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-4w3x-69m8-478c |
| CVE-2026-17526 | high | 7.2 | 26.7.4 | takeover | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-j7cq-x5cp-qpcx |
| CVE-2026-18201 | medium | 5.5 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-fvjx-r757-3r6r |
| CVE-2026-18203 | medium | 6.5 | 26.7.5 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-wx5m-whr8-48h5 |
| CVE-2026-18206 | low | 3.7 | 26.7.5 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-2w88-g477-cxmj |
| CVE-2026-18207 | medium | 6.5 | 26.7.5 | other | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-rfxv-6gx8-3fm6 |
| CVE-2026-18208 | medium | 6.5 | 26.7.5 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-jg59-c35g-76r8 |
| CVE-2026-18209 | low | 3.4 | 26.7.3 | other | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-c8xx-fr3x-6m5w |
| CVE-2026-18211 | medium | 4.2 | 26.7.5 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-6j79-4gfx-fm6f |
| CVE-2026-18212 | high | 7.5 | 26.7.4 | dos | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-wgrv-cjmx-4vfw |
| CVE-2026-18214 | medium | 6.8 | 26.7.3 | jwt | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-wmhp-w67v-6jm5 |
| CVE-2026-18215 | medium | 6.8 | 26.7.3 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-v8h5-7wp9-qxxv |
| CVE-2026-18217 | low | 3.4 | 26.7.5 | saml | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-82v3-6227-jc8x |
| CVE-2026-18218 | medium | 4.2 | 26.7.3 | other | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-vhxw-j6h3-48jm |
| CVE-2026-18569 | low | 3.7 | 26.8.1 | other | unknown | - | yes | yes | exploitdb-nvd,opencve-feedly,vulmon-github | GHSA-pcf4-9g97-7cpf |
| CVE-2026-18570 | medium | 5.4 | 26.7.3 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-r6f5-hj4x-7mq7 |
| CVE-2026-18571 | medium | 6.6 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-5vmc-qhfj-qxc3 |
| CVE-2026-18572 | medium | 6.5 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-mcjq-c4g7-wcfh |
| CVE-2026-18573 | medium | 6.5 | 26.7.3 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-wm3j-jpqg-fwv2 |
| CVE-2026-18963 | critical | 9.1 | 26.7.2 | takeover | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-4gv3-mc9p-5wqc |
| CVE-2026-19032 | medium | 5.3 | 26.8.1 | other | unknown | yes | dep | - | - | GHSA-wjgm-6hv5-3cvf |
| CVE-2026-19607 | medium | 5.3 | 26.7.4 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-h87q-rx56-87wm |
| CVE-2026-19608 | medium | 5.3 | 26.8.0 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-qxf7-g44v-fgwh |
| CVE-2026-19688 | medium | 6.8 | 26.8.2 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-5624-rq7x-6m4q |
| CVE-2026-19729 | medium | 4.9 | 26.7.3 | path-traversal | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-g77f-483m-m79j |
| CVE-2026-35563 | high | 8.8 | 26.7.3 | other | unknown | yes | dep | - | - | GHSA-85rw-g4f4-jprr |
| CVE-2026-45292 | medium | 5.3 | 26.7.2 | dos | unknown | yes | dep | - | - | GHSA-rcgg-9c38-7xpx |
| CVE-2026-54515 | medium | 5.3 | 26.8.0 | other | unknown | yes | dep | - | - | GHSA-5jmj-h7xm-6q6v |
| CVE-2026-59888 | medium | 6.5 | 26.7.2 | other | unknown | yes | dep | - | - | GHSA-3pjw-73gf-8qr5 |
| CVE-2026-59889 | medium | 6.5 | 26.8.0 | other | unknown | yes | dep | - | - | GHSA-5gvw-p9qm-jgwh |
| CVE-2026-59903 | medium | 6.5 | 26.8.0 | info-disclosure | user | yes | dep | - | - | GHSA-8c42-7qj2-3j46 |
| CVE-2026-68497 | high | 7.5 | 26.8.1 | dos | none | yes | dep | - | - | GHSA-q4xh-88c3-wmh7 |
| CVE-2026-74909 | high | 8.1 | 26.7.4 | path-traversal | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-5639-qg9x-rw29 |
| CVE-2026-79651 | high | 7.5 | 26.7.4 | dos | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-8qv5-pjhw-3gx4 |
| CVE-2026-79652 | medium | 5.9 | 26.7.3 | auth-bypass | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-9f9p-c2v5-98rx |
| CVE-2026-82965 | high | 7.5 | 26.8.2 | dos | none | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-8pp2-6pp7-q768 |
| CVE-2026-82968 | medium | 6.4 | 26.8.1 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-2w6p-j7xq-6p7v |
| CVE-2026-83557 | medium | 5.6 | 26.8.1 | other | unknown | yes | dep | - | - | GHSA-gx83-3vf8-gh7j |
| CVE-2026-84939 | critical | 9.1 | 26.7.5 | path-traversal | unknown | yes | dep | - | - | GHSA-27j2-h3m2-8237 |
| CVE-2026-8798 | high | 8.7 | 26.7.5 | dos | unknown | yes | dep | - | - | GHSA-v6w3-qrh8-qccc |
| CVE-2026-88770 | medium | 6.5 | 26.7.5 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-q4q6-f3mm-hfmv |
| CVE-2026-89298 | medium | 4.9 | 26.7.5 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-386r-m7rr-67p4 |
| CVE-2026-90997 | high | 7.4 | 26.7.4 | auth-bypass | unknown | - | yes | yes | opencve-feedly,vulmon-github | - |
| CVE-2026-91776 | high | 7.5 | 26.8.1 | dos | unknown | yes | dep | - | - | GHSA-wv8q-qhhj-9h54 |
| CVE-2026-91777 | high | 7.5 | 26.8.1 | dos | none | yes | dep | - | - | GHSA-cxp5-3px4-pw24 |
| CVE-2026-92358 | medium | 6.4 | 26.8.2 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-prm3-wvj6-64vx |
| CVE-2026-92855 | high | 7.4 | 26.8.2 | saml | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-486h-gxch-8c4x |
| CVE-2026-92856 | medium | 4.9 | 26.8.2 | saml | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-p9f7-q656-992q |
| CVE-2026-92857 | high | 8.1 | 26.8.2 | takeover | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-xw5c-j6m6-2hxj |
| CVE-2026-93998 | high | 7.4 | 26.8.2 | saml | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-rxhm-ghrc-q7h4 |
| CVE-2026-93999 | medium | 4.2 | 26.7.5 | jwt | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-82wc-7jr6-wxgm |
| CVE-2026-94000 | medium | 6.6 | 26.8.1 | takeover | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-3g7j-6fqv-v2q4 |
| CVE-2026-94001 | medium | 6.5 | 26.8.1 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-p353-3p63-7h28 |
| CVE-2026-94213 | medium | 4.9 | 26.8.1 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-7238-mjjf-8jj4 |
| CVE-2026-94215 | medium | 5.5 | 26.8.1 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-v5q7-f26g-qxgh |
| CVE-2026-94217 | low | 3.5 | 26.8.1 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-2cpw-3v2x-mh42 |
| CVE-2026-94218 | low | 3.1 | 26.8.1 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-rm49-qjx7-5qm5 |
| CVE-2026-95503 | medium | 6.8 | 26.8.1 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-35j3-ccrv-pgvj |
| CVE-2026-96445 | medium | 6.8 | 26.8.1 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-jj9w-64w4-2wcx |
| CVE-2026-96446 | medium | 4.2 | 26.8.1 | auth-bypass | user | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-j24v-wv3r-fjch |
| CVE-2026-96447 | medium | 4.2 | 26.8.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-7frc-6h33-jg59 |
| CVE-2026-96448 | medium | 6.6 | 26.8.2 | auth-bypass | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-x6m6-7qg7-7r64 |
| CVE-2026-96453 | high | 8.0 | 26.8.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-p934-9hpw-698j |
| CVE-2026-96457 | high | 7.7 | 26.8.2 | other | admin | - | yes | yes | exploitdb-nvd,opencve-feedly,vulmon-github | - |
| CVE-2026-96460 | medium | 5.4 | 26.8.2 | jwt | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-pfrc-rpch-683c |
| CVE-2026-96547 | medium | 6.5 | 26.8.2 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-x8ch-fp9w-fgvx |
| CVE-2026-97174 | medium | 6.8 | 26.8.2 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-42wm-mqj8-5cwr |
| CVE-2026-97175 | high | 8.8 | 26.8.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-9gcf-99g8-425c |
| CVE-2026-97177 | medium | 6.6 | 26.8.1 | takeover | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-pgx8-hgcr-q6rq |
| CVE-2026-97311 | medium | 4.3 | 26.8.1 | info-disclosure | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-rc25-9gwp-h85r |
| CVE-2026-97367 | medium | 6.4 | 26.8.2 | takeover | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-mw2g-fcj2-v82h |
| CVE-2026-97846 | medium | 6.8 | 26.8.1 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-f7cv-8449-mr73 |
| CVE-2026-97847 | high | 7.1 | 26.8.2 | takeover | admin | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-8jjf-j496-4j4c |
| CVE-2026-97848 | medium | 6.5 | 26.8.2 | auth-bypass | unknown | - | yes | yes | exploitdb-nvd,vulmon-github | GHSA-43w4-wpq4-5p8q |

## 7. Enrichment request for the parent

For the 20 new-to-merge entries the parent should pull affected ranges from NVD/CVEProject before ingesting them as version-range advisories; for dependency CVEs the right home is a component/advisory note, not a Keycloak server range. Everything else already has a range in the DB snapshot, a peer dossier, or both.

