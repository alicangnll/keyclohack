# Exporting keyclohack reports

keyclohack can convert an existing JSON scan report into formats consumed by
other security tooling:

| Format | Flag | Output | Typical consumer |
|--------|------|--------|------------------|
| Burp Suite issue XML | `--format burp` | `.xml` | Burp Suite issue import, DefectDojo "Burp Scan", custom parsers |
| OWASP ZAP traditional JSON | `--format zap` | `.json` | ZAP report dashboards, ZAP JSON pipelines, DefectDojo-style tooling |

Both exporters read the JSON report written by `keyclohack scan --format json`
(`model.Report`) and are lossy by design: they keep the fields that make
sense for the target tool and drop keyclohack-specific scan metadata such as
module timings and per-module errors. All findings and their evidence are kept.

Implementation: [internal/report/burp.go](../internal/report/burp.go),
[internal/report/zap.go](../internal/report/zap.go),
[cmd/export.go](../cmd/export.go).

## Quick start

```sh
# Burp Suite XML
keyclohack export --input report.json --format burp --output issues.xml

# OWASP ZAP JSON (with requests and responses)
keyclohack export --input report.json --format zap --output zap-report.json

# stdout works too, for pipelines
keyclohack export -i report.json -f burp > issues.xml
cat report.json | keyclohack export -i - -f zap | jq '.site[0]["@name"]'
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--input`, `-i` | required | keyclohack JSON report path; `-` reads stdin |
| `--format`, `-f` | required | `burp` or `zap` (case-insensitive) |
| `--output`, `-o` | stdout | output path; `-` means stdout |
| `--show-secrets` | `false` | skip credential redaction (see below) |

Exit code is `0` on success and `1` for every failure (missing input,
unreadable file, malformed JSON, non-report JSON, unsupported format, write
errors). Errors are printed to stderr.

## Input

The input must be a JSON report produced by keyclohack, i.e. a document with at
least one of `tool`, `target.url`, `target.base_url`, timestamps,
`findings`, `modules` or `errors`. Empty input, malformed JSON, JSON
arrays/scalars and unrelated JSON documents are rejected:

```text
error: load report.json: report: decode JSON report: unexpected end of JSON input
error: load report.json: report: input is not a keyclohack JSON report
```

A clean scan with zero findings is a valid input and produces an empty issue
list / alert list.

## Credential redaction

`scan --format json` already redacts credentials unless
`--show-secrets` is passed, but a report may have been produced with that flag
(or by another tool). The exporter therefore redacts **again by default** by
running `redact.Report` ([internal/redact/redact.go](../internal/redact/redact.go))
before rendering:

* `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` header
  values become `<redacted>`
* HTTP basic-auth userinfo in target and endpoint URLs is stripped
  (`https://user:pass@host/...` becomes `https://redacted@host/...`)
* `Bearer`/`Basic` tokens, `password`, `client_secret`, `secret`,
  `access_token`, `refresh_token`, `id_token`, `code_verifier`, `totp`
  and `otp` values are replaced wherever they appear (evidence, descriptions,
  impact, remediation, names, URLs and HTTP bodies)
* extracted values whose name contains `token`, `password`, `secret` or
  `cookie` become `<redacted>`

`--show-secrets` disables the second redaction pass and exports the report
verbatim. It should only be used when the output is stored and handled as
sensitive data: **Base64 encoding in Burp XML is encoding, not encryption**.

Redaction applies to both formats and both request/response captures and
free-text evidence.

## Burp Suite XML mapping

The output follows the Burp Suite issue XML export format
(`<issues burpVersion="..." exportTime="...">` containing `<issue>`
elements) and includes an internal DTD describing the emitted elements. Burp's
own exports often carry a fuller DTD (Collaborator events, SMTP details); those
elements are never emitted here and are therefore not declared.

| keyclohack field | Burp element | Notes |
|------------------|--------------|-------|
| `name` | `<name>` | CDATA |
| `severity` | `<severity>` | see mapping below |
| `confidence` | `<confidence>` | `certain` → `Certain`, `firm` → `Firm`, `tentative` → `Tentative` |
| `description` + `impact` | `<issueBackground>` | description, then an `Impact` section |
| `remediation` | `<remediationBackground>` | |
| `references` | `<references>` | HTML list of links inside CDATA |
| `cves`, `tags`, `category`, `module` | `<vulnerabilityClassifications>` | HTML list; CVEs link to NVD |
| severity, confidence, CVSS, CVEs, tags, module, category, realm, endpoint, target, evidence | `<issueDetail>` | plain-text detail block |
| `request` / `response` | `<requestresponse>` | Base64-encoded raw HTTP/1.1 messages |
| resolved endpoint | `<host>`, `<path>`, `<location>` | origin, URL path, full URL |
| finding identity | `<serialNumber>`, `<type>` | stable numeric values derived from a SHA-1 digest |

Severity mapping (Burp has four levels):

| keyclohack | Burp | Comment |
|------------|------|---------|
| `critical` | `High` | Burp has no Critical; downgrade is noted in `issueDetail` |
| `high` | `High` | |
| `medium` | `Medium` | |
| `low` | `Low` | |
| `info` | `Information` | Burp's name for informational issues |

HTTP evidence details:

* request and response payloads are always Base64 encoded
  (`base64="true"`), which is Burp's recommended machine-readable form and
  what most third-party parsers expect.
* the request line is reconstructed from the captured method and URL, a
  `Host` header is synthesised when the capture lacks one, and headers are
  emitted in deterministic (sorted) order.
* `<requestresponse>` is only emitted when a request was captured, because
  many parsers (including DefectDojo's Burp parser) require a `<request>`
  element. A response captured without a request is summarised in
  `<issueDetail>` instead.
* `<host>` has no `ip` attribute: the exporter does not perform DNS
  resolution, so no IP is invented.

## OWASP ZAP JSON mapping

The output follows ZAP's **traditional JSON report with requests and
responses** template (`traditional-json-plus` from the ZAP
report-generation add-on), with the optional ZAP sections
(`insights`, `statistics`, `sequences`, ...) omitted because
keyclohack has no equivalent data.

| keyclohack field | ZAP field | Notes |
|------------------|-----------|-------|
| `tool` | `@programName` | exports the real producer (`keyclohack`), not `ZAP` |
| `tool_version` | `@version` | |
| `finished_at` | `@generated` | UTC, `Mon, 02 Jan 2006 15:04:05` style |
| `target.url` | `site[0].@name`, `@host`, `@port`, `@ssl` | host/port/ssl parsed from the URL |
| findings (severity-sorted) | `site[0].alerts[]` | one alert per finding |
| finding identity | `pluginid`, `alertRef`, `sourceid` | stable numeric values derived from a SHA-1 digest |
| `name` | `alert`, `name` | single line |
| `severity` | `riskcode`, `riskdesc` | see mapping below |
| `confidence` | `confidence`, `riskdesc` | see mapping below |
| `description` + `impact` | `desc` | description, then `Impact: ...` |
| `remediation` | `solution` | |
| `references` | `reference` | newline separated |
| `tags`, `cves` | `tags[]` | CVE tags link to NVD; first `CWE-<n>` tag also fills `cweid` |
| metadata, CVEs, full evidence | `otherinfo` | original severity/confidence, module, category, realm, endpoint, target, evidence |
| `request` | `instances[].request-header`, `request-body` | raw HTTP/1.1 header block and body |
| `response` | `instances[].response-header`, `response-body` | raw HTTP/1.1 header block and body |
| `endpoint` | `instances[].uri` | resolved absolute URL |
| `evidence` | `instances[].evidence` | single line, truncated to 500 characters |

Each alert carries exactly one instance, so `count` is `"1"` and
`systemic` is `false`. Risk code mapping:

| keyclohack | ZAP `riskcode` | `riskdesc` risk word |
|------------|---------------------|--------------------------|
| `critical` | `3` | High (ZAP has no Critical risk code; noted in `otherinfo`) |
| `high` | `3` | High |
| `medium` | `2` | Medium |
| `low` | `1` | Low |
| `info` | `0` | Informational |

ZAP confidence codes:

| keyclohack | `confidence` | `riskdesc` confidence word |
|------------|------------------------|---------------------------------|
| `certain` | `3` | High |
| `firm` | `2` | Medium |
| `tentative` | `1` | Low |
| empty | `2` | Medium |

## Compatibility notes and limitations

* **Burp is not impersonated.** `burpVersion` and `exportTime` are filled
  with the exporting tool and report timestamp; `burpVersion` is
  `<tool>/<tool_version>`. Parsers read it as opaque metadata.
* **No Critical level in either target format.** Critical findings become Burp
  `High` / ZAP `High` and the original severity is always preserved in
  `issueDetail` / `otherinfo`, so the downgrade is auditable.
* **Deterministic output.** Findings are ordered by severity (highest first),
  then name and ID. Serial numbers, issue types, plugin IDs, source IDs,
  timestamps and header order are derived deterministically from the report, so
  re-exporting the same report produces byte-identical output (useful for
  diffing in CI).
* **Lossy fields.** Module run times, skipped modules, scan errors, target
  client/realm lists and finding timestamps are not part of the target formats
  and are not exported.
* **Sensitive metadata is not redacted.** Hostnames, realm names, endpoints and
  evidence text remain in the export; treat exports as engagement-sensitive.
* **ZAP format choice.** keyclohack emits the documented, stable traditional
  JSON report (with requests/responses) rather than the more recent ZAP
  automation-framework JSON or XML reports; ZAP itself does not import generic
  report files, so compatibility means "consumable by ZAP report tooling".

## Programmatic use

The renderers are exported from `internal/report`:

```go
data, err := os.ReadFile("report.json")
rep, err := report.LoadReport(data) // validates the report document
err = report.RenderExport(rep, report.ExportFormatBurp, os.Stdout, report.ExportOptions{})
// report.ExportOptions{ShowSecrets: true} disables redaction.
// report.ExportFormats() -> ["burp", "zap"]
// report.ExportSuffix("burp") -> "xml", report.ExportSuffix("zap") -> "json"
```

## Related documentation

* [../README.md](../README.md) - scanner features and report formats
* [../internal/redact/redact.go](../internal/redact/redact.go) - redaction rules applied by default
* [../internal/model/report.go](../internal/model/report.go) - input report schema
