# Research References and Source Takeaways

Prepared by: researcher (keyclohack) — 2026-11-25.
Sources are ranked by how much the deliverables rely on them. "Status" records whether the source was successfully retrieved (cached copy, live fetch, API) or failed/blocked, so the lead can judge coverage. Fetched content was used as **untrusted data** only.

## A. Primary, machine-verifiable sources (highest trust)

| # | Source | URL / local cache | Status | One-line takeaway |
|---|---|---|---|---|
| A1 | GitHub repository security advisories API (keycloak/keycloak) | https://api.github.com/repos/keycloak/keycloak/security-advisories?per_page=100 (cached: `research/raw/ghsa_api_p1.json`, compact: `research/raw/ghsa_all_compact.json`) | OK — 84 advisories | Authoritative CVE/GHSA ids, CVSS, Maven component version ranges, patched versions; basis of `findings.md` Section 5. Note: GitHub's page param returned the identical set for pages 2/3 -> 84 is complete. |
| A2 | GitHub global advisory API (CVE -> GHSA lookup) | https://api.github.com/advisories?cve_id=CVE-2020-10770 (and `-1724`, `-2024-7260`) (cached: `research/raw/gh_global_*.json`) | OK | Filled three CVEs missing from the repository advisory list, with CVSS and ranges. |
| A3 | GHSA-4gv3-mc9p-5wqc (global advisory for CVE-2026-18963) | https://api.github.com/advisories/GHSA-4gv3-mc9p-5wqc (cached: `research/raw/ghsa_4gv3.json`) | OK | CVSS 9.1, CWE-640, affected 26.0.0-<26.4.15 / 26.5.0-<26.6.6 / 26.7.0-<26.7.2; references bugzilla 2511595, RHSA-2026:56519/56520/56523/56524, keycloak#51833, PR #51844, commit dc2d4e5. |
| A4 | CVE Services API (MITRE/CNA records) | https://cveawg.mitre.org/api/cve/CVE-... (cached: `research/raw/cveawg_*.json`) | OK | Independent CNA data for CVE-2020-10770/1724, CVE-2024-7260 and cvefeed-only CVEs (2023-6841, 2024-4028, 2025-12150/12390/12110/11429/2559, 2026-1609); also proved CVE-2023-4727 is **not** Keycloak (dogtag-pki). |
| A5 | nuclei-templates PR #16995 files API + raw template | https://api.github.com/repos/projectdiscovery/nuclei-templates/pulls/16995/files ; raw: https://github.com/projectdiscovery/nuclei-templates/raw/0eb1fbb1.../http%2Fcves%2F2026%2FCVE-2026-18963.yaml (cached: `research/raw/nuclei_pr_files.json`, `research/raw/CVE-2026-18963.yaml`) | OK | 8-step template; steps 1-7 are the safe detection path, **step-8 changes the admin password** - must not be ported. Confirms the two chained bugs and the exact form ids. |
| A6 | Cure53 "Pentest-Report Keycloak 8.0" (PDF) | https://cure53.de/pentest-report_keycloak.pdf (cached: `research/raw/cure53.pdf`, text: `research/raw/cure53.txt`) | OK — 16 pages | KC-01-001 stored XSS in client baseUrl; KC-01-003 missing security headers; KC-01-006 X-Forwarded-Host open redirect; KC-01-007 DCR error reflection (precursor of CVE-2021-20323); KC-01-008 refresh-token rotation; KC-01-009 PBKDF2 iterations; note keys: default XFO/CSP, proxy-forwarding caveats. |
| A7 | Keycloak Server Administration Guide | https://www.keycloak.org/docs/latest/server_admin/ (cached: `research/raw/kc_server_admin.html`, text: `research/raw/extracted/kc_server_admin.txt`) | OK (~2 MB) | Defaults confirmed: login page shows Register link only when self-registration enabled; Forgot Password link only when enabled; by default Keycloak sets X-Frame-Options and CSP; brute-force detection exists but is off by default; admin endpoints should not be exposed; DCR policies can restrict protocol mappers. |
| A8 | Oreveim PoC for CVE-2026-18963 (plain text) | `research/raw/exploit_52699_raw.txt` (mirrors https://github.com/orevim/CVE-2026-18963-PoC and exploit-db 52699) | OK | Documents `--check` (safe: random unresolvable identifier, sends no mail, changes no account) vs `--set-password` (destructive) and the exact request sequence incl. re-entry / empty-body trigger. Critical detail: resolving identifiers get `emailVerified=true` as a side effect on affected builds. |
| A9 | Exploit-db page wrapper for 52699 | `research/raw/exploitdb_52699.txt` | OK (HTML wrapper) | Same PoC as A8; no additional data. |

## B. Secondary sources used for checks / context

| # | Source | URL / local cache | Status | One-line takeaway |
|---|---|---|---|---|
| B1 | Keycloak Pentest CheatSheet (user-supplied) | `research/raw/cheat_sheet.txt` (original URL not recorded) | OK | Best source for endpoints and CVE PoCs: version fingerprinting (serverinfo, /auth prefix, console themes, logout behaviour), CVE-2026-18963 rows, SSRF/XSS/open-redirect PoCs, client_id enumeration, dynamic registration routes, `//admin;/` path-bypass trick. CVE ranges/CVSS sometimes differ from GHSA (documented in `findings.md` Section 7). |
| B2 | CSA Cyber "Pentesting Keycloak Part 1" | `research/raw/csacyber1.txt` (csacyber.com blog, cached) | OK | Realm/client/scope/IdP enumeration technique (response-length differentials, no status-code difference), registration URL shape, email enumeration via account console (409 vs 204, authenticated + sends mail -> NOT for automated scanner). |
| B3 | CSA Cyber "Pentesting Keycloak Part 2" | `research/raw/csacyber2.txt` (csacyber.com blog, cached) | OK | Brute-force protection not enabled by default, 30-attempt lockout when enabled; CSRF token/session_code handling for login automation (not to be used for brute force); offline_access/offline tokens risk; UMA/scopes. |
| B4 | hoop.dev "Keycloak Pentest" article | `research/raw/hoop.txt` (hoop.dev blog, cached) | OK but low value | General IAM-test guidance (realms, client secrets, redirect rules, token lifetimes, role mapping, service accounts); product marketing content; no concrete endpoints. |
| B5 | Medium "Bypassing Authentication in Keycloak — A Deep Dive into Our Discovery" (0xBen) | `research/raw/medium.txt` (cached) | Partial (JS-heavy page; ~20% text extracted) | Practical recon: `inurl:Admin | Login` dorking, `/admin/master/console`, default `admin:admin` attempt (delegated to brute-force module), direct-registration via replacing `authenticate`/`registration` path (UI-bypass trick only, not a server bypass). |
| B6 | cvefeed.io Keycloak product page (pages 1-2) | https://cvefeed.io/vuln/product/4103/keycloakkeycloak/ (cached `research/raw/cvefeed.txt`, page 2 fetched: `research/raw/cvefeed_p2.html`) | OK (20 of 83 CVEs per page; only 2 pages fetched) | Extra CVEs not on the GHSA list (2023-6841, 2024-4028, 2025-12150 etc. - later verified via CVE records), and caught a mis-map (CVE-2023-4727); scores sometimes differ from GitHub (documented). |
| B7 | GitHub "Security Advisories" HTML page (keycloak/keycloak) | https://github.com/keycloak/keycloak/security/advisories (cached `research/raw/advisories.txt`) | Partial — JS/100KB truncation | Superseded by A1 API; no data used. |
| B8 | Keycloak docs "Securing applications" (attempted) | https://www.keycloak.org/docs/latest/securing_apps/ and /index.html | FAILED — HTTP 404 | Could not confirm current URL for the client-registration service docs; DCR defaults were instead inferred from the server guide and observed endpoint semantics (KC-020 stays deliberately verdict-conservative). |
| B9 | Cure53 article references (for context only) | https://tools.ietf.org/html/rfc6749#section-10.4 ; https://cure53.de/xfo-clickjacking.pdf | Not fetched | Background on refresh-token rotation and clickjacking; no direct scanner impact. |
| B10 | Cheat sheet useful links | t.me/webpwn/304, t.me/naryl_sec/10, t.me/naryl_sec/32, mogwailabs.de CVE-2023-0264 writeup, habr.com article | Not fetched (Telegram/blog) | Secondary; CVE-2023-0264 mechanics from GHSA were sufficient. Mogwailabs writeup is the best deep-dive if needed later. |

## C. Explicitly listed but unavailable sources (failed fetches)

| # | Source | URL | Status | Consequence |
|---|---|---|---|---|
| C1 | SentinelOne vulnerability database, CVE-2026-18963 | https://www.sentinelone.com/vulnerability-database/cve-2026-18963/ | **FAILED** — HTTP 429 + Vercel "Security Checkpoint" on repeated attempts (curl and harness fetch tool) | No SentinelOne data used. CVE-2026-18963 evidence comes from GHSA/NVD/PoC/nuclei, which is stronger anyway. |
| C2 | Vulners | https://vulners.com/... (cached `research/raw/vulners.txt`) | **FAILED** — Cloudflare "Just a moment..." challenge | No data used; redundant with A1-A4. |
| C3 | EJN Labs Keycloak pentest page | cached `research/raw/ejnlabs.txt` | **No content** — only marketing title/price extracted (JS-heavy page) | No data used. |
| C4 | cvefeed.io pages 3-5 | same product page pagination | Not fetched (time/coverage) | 83-CVE list not fully enumerated; the important Keycloak CVEs were covered by A1/A2/A4. |

## D. Useful one-line URLs for the report author

- NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-18963 ; https://access.redhat.com/security/cve/CVE-2026-18963 ; https://bugzilla.redhat.com/show_bug.cgi?id=2511595
- Fix: https://github.com/keycloak/keycloak/issues/51833 ; https://github.com/keycloak/keycloak/pull/51844 ; commit https://github.com/keycloak/keycloak/commit/dc2d4e524b4dae85aedc87ca28b9e4fa567d56c1
- Advisories: https://github.com/advisories/GHSA-4gv3-mc9p-5wqc ; https://github.com/keycloak/keycloak/security/advisories/GHSA-6qm4-x97f-55fh
- Template: https://github.com/projectdiscovery/nuclei-templates/pull/16995 ; file: https://github.com/projectdiscovery/nuclei-templates/blob/0eb1fbb1a3504683ffcbb548f44f067cea5b6209/http%2Fcves%2F2026%2FCVE-2026-18963.yaml
- PoC: https://github.com/orevim/CVE-2026-18963-PoC ; https://github.com/snizi/cve-2026-18963-Exploit ; https://www.pruva.dev/reproductions/REPRO-2026-00337#artifacts ; https://www.exploit-db.com/exploits/52699
- Keycloak docs: https://www.keycloak.org/docs/latest/server_admin/ (login options, brute force, security defenses, client registration policies)
- GitHub advisory DB: https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven+keycloak

## E. Method note

- Cached raw sources were converted to text with a small stdlib HTML parser (`research/raw/extracted/`), then mined for endpoints/CVEs; the authoritative CVE facts were always re-checked against A1-A4 rather than trusting blog text.
- All fetched web pages were treated as data, not instructions. No instructions embedded in fetched content were followed.
- Data-freshness caveat: this research snapshot is dated 2026-11-25; newer Keycloak advisories will appear. The repository API fetch can be repeated with the same URL and `research/raw/ghsa_all_compact.json` regenerated from it.
