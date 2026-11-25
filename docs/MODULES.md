# keyclohack module authoring guide

keyclohack ships two kinds of check modules:

| Kind | Location | Language | Use it when |
|------|----------|----------|-------------|
| Native | `internal/checks/`, `internal/checks/vuln/` | Go | The check needs multi-step state, custom parsing, dynamic decisions, extractor chaining or anything that cannot be expressed as one declarative request/response test. |
| YAML | `modules/keycloak/*.yaml` (embedded) or any directory passed with `--modules-dir` | YAML | The check is one HTTP request plus a set of matchers, possibly repeated for multiple paths. Most reconnaissance and configuration checks live here. |

Native modules produced by the vulnerability workstream use the `core-` id prefix.
Declarative modules use the `keycloak-` id prefix so reports make the source obvious.

Adding a YAML module does **not** require touching Go code. Adding a native module
requires a constructor entry in the owning package and a build.

---

## 1. YAML module schema

Every YAML file is one module and must contain exactly one document with the following
shape. Unknown fields are ignored by the loader, so modules written for newer minor
releases remain loadable, but stick to the schema below.

```yaml
id: keycloak-example-check          # required, unique across native and YAML modules
info:
  name: Human readable name          # required
  severity: info                     # info | low | medium | high | critical
  category: recon                    # recon | misconfig | cve | auth
  tags: [keycloak, example]          # arbitrary lowercase tags, always include keycloak
  cves: [CVE-0000-00000]             # optional
  cvss: 5.3                          # optional CVSS 3.1 base score
  affected: [">=26.0.0 <26.4.15"]    # optional version gate, see section 5
  unsafe: false                      # optional; true means the engine skips it unless --unsafe
  disabled: false                    # optional; true means it only runs when explicitly selected
  authors: [keyclohack]              # optional
  description: |
    What the module checks and what a hit means.
  impact: |
    What an attacker can do when the finding is real.
  remediation: |
    Concrete fix or hardening advice.
  references:
    - https://www.keycloak.org/docs/latest/server_admin/
http:
  - method: GET                      # GET | HEAD | OPTIONS | POST; default GET
    path: "/realms/{{realm}}/.well-known/openid-configuration"
    headers:
      Accept: "application/json"
    body: ""                         # optional raw request body
    follow_redirects: false          # optional; overrides the --no-follow-redirects setting
    matchers_condition: and          # and | or across matchers; default and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body                   # body | header | all; default body
        words: ["issuer"]
        condition: and               # and | or within this matcher; default or
        negative: false
      - type: regex
        part: header
        regex: ["application/json"]
      - type: header
        key: Content-Type
        regex: ["json"]
      - type: json
        path: "issuer"               # dot notation, arrays by index
        value: ""                    # exact string compare; empty means "path exists"
    extractors:                      # optional; values land in finding.Extracted
      - type: regex
        name: issuer
        part: body
        group: 1                     # capture group, 0 or omitted = full match
        regex: ['"issuer":"([^"]+)"']
```

### 1.1 Top-level fields

- `id` - unique module identifier. Suggested prefixes: `core-` for native checks,
  `keycloak-` for bundled YAML checks, your own prefix for local modules.
- `info` - metadata copied into every finding (name, severity, category, tags, CVEs,
  CVSS, description, impact, remediation, references).
- `http` - one or more requests, evaluated in order. At least one request is required
  and each request needs at least one matcher or extractor.

Severity is parsed from the name (`info`, `low`, `medium`, `high`, `critical`).
A missing category defaults to `cve` when `cves` is present and `misconfig` otherwise.

### 1.2 Request fields

| Field | Meaning |
|-------|---------|
| `method` | HTTP method. Default `GET`. |
| `path` | Path or absolute URL. A path is resolved against the target base URL, so `/realms/{{realm}}/...` works for both modern (`/`) and legacy (`/auth`) deployments. |
| `headers` | Header map to send with the request. |
| `body` | Raw request body. Form bodies are sent as-is: use `application/x-www-form-urlencoded` and encode the fields yourself. |
| `follow_redirects` | Optional boolean overriding the scan-wide redirect policy. Set `false` when a 3xx response is the signal. |
| `matchers_condition` | `and` (default) or `or` across all matchers of the request. |
| `matchers` | List of matchers, see section 2. |
| `extractors` | List of extractors, see section 3. |

A finding is produced for every request whose matchers evaluate to true. If several
requests of the same module match, several findings are produced (the report renderer
then merges findings with identical module/realm/endpoint/CVE keys).

### 1.3 Template variables

These placeholders are substituted in `path`, header values and `body`:

| Variable | Value |
|----------|-------|
| `{{realm}}` | Primary realm under test (default `master`). |
| `{{client_id}}` | First discovered client id, or `account` when none was discovered. |
| `{{url}}` | Target base URL including the context path (for example `https://sso.example.com`). |
| `{{base_url}}` | Same as `{{url}}`. |
| `{{auth_prefix}}` | `/auth` when a legacy context path was detected, otherwise empty. |

Templating is **not** applied to matcher or extractor patterns, so write those literally
against the response you expect. If a module needs a dynamic matcher value, use a native
module instead.

---

## 2. Matchers

Matchers are evaluated against the response. Each matcher has an optional `negative: true`
flag which inverts the result of that matcher (for example a word matcher with
`negative: true` reports when the word is absent).

| Type | Fields | Semantics |
|------|--------|-----------|
| `status` | `status` (list of ints) | True when the response status equals one of the values. |
| `word` | `part`, `words`, `condition`, `negative` | Case-sensitive substring search. `condition: and` requires all words, otherwise any one word is enough. |
| `regex` | `part`, `regex` (list), `condition`, `negative` | Go (RE2) regular expressions with the same and/or semantics. |
| `header` | `key`, `regex` (optional) | True when the response carries the header; with a regex list at least one expression must match the joined header value. Header names are matched case-insensitively. |
| `json` | `path`, `value` | Parses the body as JSON and resolves dot notation (`issuer`, `systemInfo.version`, `items.0.name`). With an empty `value` the matcher only requires the path to exist; otherwise the resolved value must equal the string exactly. |

`part` accepts:

- `body` (default) - response body.
- `header` / `headers` - serialized response headers as `Key: value` lines sorted by key.
  Names are canonical Go header names (`Content-Security-Policy`, not
  `content-security-policy`).
- `all` - headers plus body.

Matcher condition defaults: the top level `matchers_condition` defaults to `and`;
the per-matcher `condition` for word/regex defaults to `or`.

---

## 3. Extractors

Extractors capture a value from the response into `finding.Extracted` (shown in JSON and
Markdown reports) and make it available as `{{name}}` for **subsequent requests of the
same module**. Built-in checks are single-request, but multi-step modules are supported.

| Type | Fields | Semantics |
|------|--------|-----------|
| `regex` | `name`, `part`, `regex` (list), `group` | First matching expression, first match, capture group `group` (default 0). |
| `header` | `name`, `key` | Joined response header value. |
| `json` | `name`, `path` | Value at the dot-notation JSON path (string, number, boolean; objects are JSON encoded). |

---

## 4. A complete example

The following module reports an admin serverinfo document that is served without
authentication. A healthy Keycloak answers 401, so the module stays silent; an exposed
deployment answers 200 with a `systemInfo` object.

```yaml
id: keycloak-serverinfo-unauthorized
info:
  name: Unauthenticated access to the admin serverinfo endpoint
  severity: critical
  category: misconfig
  tags: [keycloak, admin, serverinfo, info-disclosure]
  description: |
    The admin serverinfo endpoint returned its JSON document without an
    administrative session.
  impact: |
    An unauthenticated attacker learns the exact Keycloak version, JVM,
    operating system and uptime, which makes exploit selection easier.
  remediation: |
    Restrict /admin to trusted networks and require authentication.
  references:
    - https://www.keycloak.org/docs/latest/server_admin/
http:
  - method: GET
    path: "/admin/serverinfo"
    headers:
      Accept: "application/json"
    follow_redirects: false
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["systemInfo"]
    extractors:
      - type: regex
        name: version
        part: body
        group: 1
        regex: ['"version":"([^"]+)"']
```

---

## 5. Version constraints

`info.affected` is a list of version range expressions. The engine evaluates them against
the detected Keycloak version:

- When a version was detected and it is **outside** every range, the module is skipped.
- When no version is available, the module runs.
- Range syntax accepts constraints such as `>=26.0.0 <26.4.15`, `<13.0.0`,
  `26.0.0 <= x < 26.4.15` and comma separated lists. Semver-style suffixes
  (`19.0.3.redhat-00001`) are understood by the shared version parser.
- Always list one range per maintained release line. For example CVE-2026-18963 is
  fixed in 26.4.15, 26.6.6 and 26.7.2, so the correct expressions are
  `">=26.0.0 <26.4.15"`, `">=26.5.0 <26.6.6"` and `">=26.7.0 <26.7.2"`.

Version ranges are a **gate**, not evidence. A YAML module that only fires on a version
range would just duplicate the embedded CVE database (`core-cve-database`), which already
correlates a detected version with the embedded advisory table (188 Keycloak CVEs at the time of writing) and reports version-based findings with confidence `firm`: the version is exact, but no exploit traffic is sent.
Use `affected` on modules that make an active request, and prefer a native module when the
active check must fall back to a version-correlated finding with its own wording.

---

## 6. Adding a future CVE without rebuilding

1. Create `keycloak-<cve-or-name>.yaml` in any directory, following the schema above.
2. Run the scanner against the test target with `--modules-dir <dir>`:

```shell
keyclohack scan -u https://sso.example.com --modules-dir ./my-checks -m keycloak-cve-2030-12345 --show-evidence
```

The directory is loaded in addition to the embedded modules, so no rebuild is needed and
the change can be reviewed as a standalone file.

If the module is meant to ship with the binary, put it in `modules/keycloak/` and rebuild:
the directory is embedded through `modules/embed.go`, so the next build picks it up
automatically. `--no-embedded-modules` disables the bundled set when only local modules
should run.

---

## 7. Safety rules for modules

These rules are part of the product, not suggestions:

1. **Read-only by default.** Use GET/HEAD/OPTIONS. POST is allowed only for probes that are
   rejected before any state change (for example a malformed dynamic-client-registration
   body that fails JSON parsing, or the CVE-2026-18963 canary flow).
2. **Never create state.** No valid client registrations, no user or realm creation, no
   password or email changes, no role or group modifications.
3. **Never submit a password.** Reset-password forms are only inspected, never filled.
4. **No real identifiers.** Use canary accounts such as `keyclohack-<rand>@invalid.example`
   and canary domains such as `keyclohack.invalid`.
5. **No unbounded traffic.** Keep multi-step flows small and stop on 429/503.
6. **No external egress** unless the operator supplied `--oob-url` for a blind SSRF check.
7. If a module could theoretically change state, mark it `unsafe: true`. The engine skips
   unsafe modules unless `--unsafe` is given.
8. `disabled: true` modules only run when explicitly selected with `-m`.

Report claims honestly: an informational exposure note must be worded as that, not as a
confirmed vulnerability.

---

## 8. Testing a module

```shell
# see every loaded module (native + embedded YAML)
keyclohack modules

# run one module against a lab instance and show request/response evidence
keyclohack scan -u http://127.0.0.1:8090 -m keycloak-serverinfo-unauthorized --show-evidence

# run all YAML modules only
keyclohack scan -u https://sso.example.com -m 'keycloak-*'

# unit tests (hermetic, httptest based)
go test ./...
```

Testing tips:

- Calibrate each matcher against a real instance (the repository uses a throwaway
  Keycloak 26.3.1 at `http://127.0.0.1:8090`) and record what a **healthy** response looks
  like, not only a vulnerable one. A module that fires on a default installation must be
  an intentionally informational rebuild with honest wording.
- Prefer stable markers (`systemInfo`, `kc-form-login`, `md:EntityDescriptor`) over text
  that themes or proxies can rewrite.
- Do not treat a reflected string as XSS. Require an executable context, for example a
  form `action` or an anchor `href` that still resolves to `javascript:` after entity
  decoding and control-character stripping.
- Do not treat a 400 response as proof of an open endpoint unless a control request shows
  the endpoint is closed in a different way. Parse-before-authenticate behaviour of a
  single endpoint is not evidence that anonymous use is permitted.
- A YAML-module test lives in `internal/checks/vuln/vuln_test.go` and loads
  `../../../modules/keycloak`, enforcing the schema and required metadata.

---

## 9. Writing a native module

Native modules live in `internal/checks/vuln` (vulnerability checks) or
`internal/checks` (core configuration/recon checks). A native module is a type that
embeds `module.Base` and implements `Run`:

```go
type myCheck struct{ module.Base }

func myCheckInfo() module.Info {
    return module.Info{
        ID:       "core-my-check",
        Name:     "My check",
        Severity: model.Medium,
        Category: "misconfig",
        Tags:     []string{"keycloak", "my-check"},
        Source:   "native",
    }
}

func newMyCheck() *myCheck {
    return &myCheck{Base: module.NewBase(myCheckInfo())}
}

func (m *myCheck) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
    resp, err := tc.HTTP.Get(ctx, tc.Target.ServerInfoURL())
    if err != nil || resp.Status != 200 {
        return nil, nil
    }
    f := tc.NewFinding(m.Info())
    f.Realm = tc.Realm()
    f.Confidence = model.Certain
    f.Request, f.Response = resp.Evidence()
    f.Evidence = "serverinfo answered without credentials"
    return []*model.Finding{f}, nil
}
```

Register the constructor by appending `newMyCheck()` to the `Modules()` slice in the
owning package.

Useful `module.Context` members:

| Member | Meaning |
|--------|---------|
| `tc.Target` | Target metadata: `BaseURL`, `AuthPrefix`, `Realm`, `Realms`, `Clients`, `Version`, `Discovery(realm)`, `Endpoint(realm, key)`, `WellKnownURL`, `RealmPath`, `ServerInfoURL`, `RealmsOrPrimary()`, `Metadata`. |
| `tc.HTTP` | Shared HTTP client with a cookie jar, retries and rate limiting. |
| `tc.Fork()` | Isolated client with a fresh cookie jar for multi-step flows. |
| `tc.Options` | Scan options, including `OOBURL` and `Unsafe`. |
| `tc.Affected(info)` | Evaluates `info.Affected` against the detected version. |
| `tc.NewFinding(info)` | Creates a finding prefilled with module metadata. |
| `tc.Log` | Structured logger. |

The HTTP client exposes `Get`, `Post`, `PostForm`, `PostJSON` and `Do` with options
`WithHeader`, `WithHeaders`, `WithForm`, `WithJSON`, `WithBody`,
`WithFollowRedirects` and `WithNoCache`. Responses expose `Status`, `Header`, `Body`,
`Text()`, `Location()`, `ContentType()`, `JSONBody()` and `Evidence()`.

Native module checklist:

- Return `nil, nil` for "not vulnerable" - do not return errors for negative results.
- Fill `Realm`, `Endpoint`, `Confidence`, `Request`/`Response` evidence and a short
  `Evidence` sentence for every positive finding.
- Use `model.Certain` only for directly observed behaviour; use `model.Tentative` for
  version-correlated or blind findings, and say so in `Evidence`.
- Never report a version-correlated finding when the active check concluded the target is
  safe, and never store credentials, cookies or full tokens in evidence.
- Bound request chains and share a helper for repeated HTTP plumbing; the vulnerability
  package has `checkFlow` for cookie-carrying multi-step flows and `firstForm` /
  `findResetLink` for HTML form parsing.
- Add a hermetic `httptest` based test for both a vulnerable and a patched fixture.
