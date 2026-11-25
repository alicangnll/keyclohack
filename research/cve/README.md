# Keycloak CVE research (source dossiers)

This directory contains the public-source research used to build
[`reports/cve-matrix.md`](../../reports/cve-matrix.md),
[`cve-matrix.csv`](../../reports/cve-matrix.csv),
[`cve-matrix.json`](../../reports/cve-matrix.json) and
[`cve-matrix.html`](../../reports/cve-matrix.html).

## Sources

| Source | Result |
|---|---|
| [OpenCVE — Keycloak/Red Hat](https://app.opencve.io/cve/?product=keycloak&vendor=redhat) | 125 CVEs parsed; details/NVD enrichment; 41 were missing from the original 189-entry embedded DB and were added |
| [Feedly — Keycloak vendor](https://feedly.com/cve/vendors/keycloak) | Cloudflare HTTP 403; same CVE population covered through OpenCVE/NVD |
| [OX Radar — Bitnami Keycloak](https://www.ox.security/ox-radar/bitnami/keycloak/) | Cloudflare HTTP 403; covered via NVD/other sources |
| [Vulmon — Keycloak](https://vulmon.com/searchpage?q=keycloak) | 45 parsed CVEs; GitHub issue enrichment |
| [GitHub keycloak/keycloak type:cve issues](https://github.com/keycloak/keycloak/issues?q=type:%22cve%22) | 242 CVE dossiers, including 130 CVEs absent from the old DB |
| [Exploit-DB 52699](https://www.exploit-db.com/exploits/52699) | CVE-2026-18963 public PoC; NVD/CVEProject cross-check |
| [Cloud-IAM Keycloak CVE](https://www.cloud-iam.com/keycloak-cve) | 20 dependency/third-party CVEs from the Keycloak 26.8.2 roll-up (source-only, no Keycloak-server version range) |
| [NVD API](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=keycloak) | Version ranges/severity/PoC references for enrichment |

Raw HTTP captures are under `raw/` (not committed; Cloudflare/HTML artifacts).
Dossiers are in `opencve-feedly.json`, `vulmon-github.json`,
`exploitdb-nvd.json` and `cloudiam.json`.

## Result

- 381 unique CVEs in the matrix
- 361 covered by the embedded version-correlation DB (`core-cve-database`)
- 18 with a dedicated non-destructive/native check (see matrix Module column)
- 3 with a known public PoC/exploit reference (CVE-2026-18963 / Exploit-DB 52699,
  CVE-2020-10770 / Packet Storm, CVE-2023-48795 / Terrapin — the last is an SSH
  dependency, not a Keycloak-server CVE)
- 20 dependency-only entries from the Cloud-IAM 26.8.2 roll-up are deliberately
  source-only and not mapped to Keycloak server versions

## Interpretation rules

- A DB ✓ means `core-cve-database` correlates the CVE when an exact Keycloak
  version is known. It is the generic, version-based module for every DB row.
- A dedicated Module entry means keyclohack can verify the condition with a
  specific non-destructive check (or a config check when authenticated).
- PoC ✓ public means a public exploit/PoC reference was found; `safe check`
  means keyclohack can verify the condition without sending exploit traffic.
- Min/Max are derived from advisory ranges; multi-branch advisories keep the raw
  expression in *Affected range*. Unknown bounds are marked unbounded/?.
- Dependency/adapter CVEs (Cloud-IAM, keycloak-httpd-client-install, adapters)
  are not mapped to Keycloak server versions and must be patched in the
  dependency/BOM, not by Keycloak version correlation.

## Safety

- No exploit traffic was sent to any third-party target while researching.
- Research pages were fetched with plain GET/API requests; content treated as
  untrusted data.
- CVE DB entries are advisory metadata; active checks never attempt destructive
  actions. Dedicated checks are read-only and documented in the module catalog.
- OX Radar and Feedly blocked automated access (Cloudflare 403); this is recorded
  in the matrix legend instead of guessing their contents.

## Regenerate

```bash
python3 scripts/generate-cve-matrix.py       # md/csv/json from DB + dossiers
python3 scripts/render-cve-matrix-html.py    # filterable HTML
```
