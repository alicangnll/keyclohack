# kcwarden client auditors — implementation spec for keyclohack (Go)

Task: task-12 ("kcwarden research: client auditors"). Scope: **kcwarden/auditors/client/** and the subchecks it uses
(`kcwarden/auditors/subchecks/{access_tokens,session_timeouts,realm}.py`), plus the framework/config/data-model needed to
reimplement the rules faithfully. 30 client auditors exist at the reviewed commit.

Companion machine-readable spec: [clients.json](./clients.json) (array of 30 rule objects with
`id / severity / category / config / logic` plus messages, evidence keys, references, edge cases and test cases).

No keyclohack code was modified by this research. Everything under `research/kcwarden/` is documentation.

---

## 0. Provenance and method

| Item | Value |
|---|---|
| Repository | https://github.com/iteratec/kcwarden (remote `origin` of the clone) |
| Reviewed commit | `d6ee9cfaa765c80f7ff3a88bfee6361c1a2b1ced` ("Add auditors for user and admin events stored without expiration", 2026-11-23) |
| Local clone | `/tmp/kcwarden` (HEAD as above; history is a shallow snapshot: `git log` shows only this commit) |
| Python | `>=3.11,<4` (pyproject); uses `urllib.parse` semantics for all URL logic |
| Auditors reviewed | 30 files in `kcwarden/auditors/client/` (confirmed programmatically via the project's own `collect_auditors` machinery; 0 are abstract, 0 declare custom config) |
| Tests reviewed | 30 files in `tests/auditors/client/` (+ `tests/api/test_client_auditor_should_consider_client.py`, `tests/conftest.py`) |
| Docs reviewed | `docs/auditors/clients.md`, `docs/auditors/index.md`, `docs/usage.md`, `docs/advanced_usage.md` |
| Framework | `kcwarden/api/auditor.py` (Auditor/ClientAuditor), `kcwarden/custom_types/result.py`, `kcwarden/custom_types/keycloak_object.py`, `kcwarden/database/*`, `kcwarden/configuration/*`, `kcwarden/subcommands/audit.py`, `kcwarden/cli.py` |

Method: read all 30 auditor sources and all 30 test files end-to-end, extracted constants/filters/evidence keys, ran the
project's auditor-collection code to enumerate classes/severities/REFERENCES exactly, and probed
`urllib.parse` vs Go `net/url` behaviour for every URL predicate used (and compared against keyclohack's existing
`core-authenticated-config-audit` implementations).

---

## 1. License and reuse constraints

**Verified: kcwarden is Apache-2.0.** Evidence:

- `LICENSE` is the standard Apache License 2.0 text (201 lines), no additional terms.
- `pyproject.toml`: `license = "Apache-2.0"` and classifier `License :: OSI Approved :: Apache Software License`.
- No `NOTICE` file, no per-file SPDX/copyright headers in the audited sources.
- No GPL/AGPL code or submodule is present in the audited tree.

Practical constraints for keyclohack (Apache-2.0 obligations if material is reused):

1. **Attribution**: retain copyright/license notices. If we copy source code, headers, or long verbatim prose, include
   the Apache-2.0 license text and a NOTICE/CREDITS entry naming "kcwarden contributors (iteratec)".
2. **State changes**: mark modified files if we copy files and modify them. A clean-room Go reimplementation of the
   *logic* is not a derivative file of theirs, but documentation that quotes text must still attribute.
3. **Short quoted messages**: the Go implementation may reproduce kcwarden's short finding titles verbatim (they are
   factual/short); the JSON spec quotes them with attribution here. If keyclohack wants maximum cleanliness, rephrase
   messages — tests should then not assert on exact English text, only on IDs/severity/evidence.
4. **Patent grant / no copyleft**: Apache-2.0 grants a patent license and imposes no copyleft on keyclohack as a whole.
5. kcwarden is explicitly a *scanner of configuration*, not an attack tool; rules are read-only config inspections.

> Note: the task brief said "Do not copy GPL code". Confirmed there is no GPL code to copy; the repository is
> Apache-2.0. We still should not vendor large verbatim chunks into keyclohack when a spec suffices.

---

## 2. How kcwarden executes client auditors

### 2.1 Audit flow

```text
kcwarden audit [-c config.yaml] [-s MIN] [-f txt|csv|json] [--auditors C1 C2 ...]
               [--ignore-disabled-clients] [--fail-on-findings] realm-export.json
  -> collect_auditors(): all concrete Auditor subclasses from the built-in packages (sorted by class name)
  -> generate_config(): YAML config merged over an empty template + CLI flags
  -> load_realm_dump(): one realm export JSON -> InMemoryDatabase
  -> for each auditor: for each client in DB (insertion order = export order)
       if auditor.should_consider_client(client): yield from auditor.audit_client(client)
  -> filter findings by --min-severity; render txt/csv/json; optional exit code 42
```

Facts that matter for parity:

- **One realm per run.** The DB is keyed by names only (`get_all_clients()` is a dict keyed by `clientId`), so multi-realm
  exports would collide. keyclohack must run the client rules once per realm / per realm representation.
- Auditors run in **alphabetical class-name order** within the client package (`sorted(..., key=get_classname)`).
  Findings are ordered: auditor (alphabetical) -> client (export order) -> per-URI/ per-mapper order.
- Every rule is a `ClientAuditor` subclass: the framework loops clients, the subclass only implements
  `should_consider_client(client) -> bool` (usually `super()... and <features>`) and `audit_client(client) -> Generator[Result]`.
- A rule may emit **multiple findings for the same client** (one per redirect URI / web origin / protocol mapper).
- No client auditor sets custom config (`HAS_CUSTOM_CONFIG = False` for all 30), so
  `generate-config-template` emits only `{auditor: <ClassName>, allowed: []}` for each of them.
- No client auditor uses `override_severity`; every finding uses `DEFAULT_SEVERITY`.
- `Result` entity is the `Client` dataclass: `entity_type = "Client"`, `entity = clientId`, `realm = realm name`.

### 2.2 Severity model

```python
class Severity(IntEnum):
    Info = 0      # "None" in CVSS terms
    Low = 2
    Medium = 5
    High = 7
    Critical = 9
```

Findings compare/sort by this numeric value; `--min-severity` parses the name (`INFO|LOW|MEDIUM|HIGH|CRITICAL`,
case-insensitive via `get_severity_by_name`) and keeps `finding.severity >= min`. Output uses `.name` ("High", ...).
Mapping to keyclohack `model.Severity`: compare by name only (the numeric encodings differ). **No client auditor uses
Low** — the 30 rules use Critical/High/Medium/Info only.

### 2.3 Output / report fields (for evidence parity)

JSON/CSV result headers (`custom_types/result_headers.py`): `fingerprint, severity, realm, entity, entity_type,
reporting_auditor, short_description, long_description, reference, additional_details`.

- `reporting_auditor` = auditor class name, e.g. `PublicClientsMustEnforcePKCE`.
- `fingerprint` = `sha256(json.dumps({realm, entityname, entitytype, auditor, details}, sort_keys=True))`; stable across
  runs, ignores severity/description. Useful if keyclohack wants suppression-by-fingerprint.
- `additional_details` are the evidence keys documented per rule (exact keys, including the odd `"used-attribute"`).

### 2.4 CLI/exit-code facts

| Flag | Behaviour |
|---|---|
| `-s/--min-severity` | filters *output and the fail count*; default Info (everything). |
| `--auditors C1 ..` | exact, case-sensitive class-name allowlist of auditors to run; unknown names are silently ignored. |
| `--ignore-disabled-clients` | global switch consumed by the base client filter (see 3.3). |
| `--fail-on-findings` | exit **42** if the *filtered* finding count > 0, else 0. |
| `-f/--format` | `txt` (rich table), `csv`, `json`. |
| `-c/--config` | YAML config, format in 3.4; shape mismatches hard-fail (see 3.4). |
| `-p/--plugin-dir` | extra Python packages with custom auditors; not relevant to the Go port. |

---

## 3. Common client filters, config and allowlist semantics

All 30 rules inherit this framework behaviour; the JSON spec repeats the resulting effective filter per rule.

### 3.1 Base filter — `ClientAuditor.should_consider_client`

```text
consider(C) = is_not_ignored(C) and not C.is_keycloak_internal_client()

is_not_ignored(C) = not allowlisted(C.clientId) and not is_ignored_disabled_client(C)
is_ignored_disabled_client(C) = config.ignore_disabled_clients and not C.enabled   # applies to ANY client protocol
is_keycloak_internal_client(C) = C.clientId in {"_system", "admin-permissions"}    # always skipped
```

Special client classes (defined in `custom_types/keycloak_object.py`):

- **internal / system clients**: exactly `_system` and `admin-permissions`. Always skipped by every client rule.
- **realm-specific clients**: `realm name == "master" AND clientId.endswith("-realm") AND "protocol" not in raw client JSON`.
  These are the per-realm management clients Keycloak creates in master. Excluded by most (not all) rules; see per rule.
- **default Keycloak clients** (`account, account-console, admin-cli, broker, realm-management, security-admin-console`):
  used only by `ClientHasNoRedirectUris` as an exclusion list. Most rules *do* consider default clients.
- `broker` and `realm-management` are additionally excluded by name in exactly two rules:
  `ClientAuthenticationViaMTLSOrJWTRecommended` and `ConfidentialClientShouldEnforcePKCE` (kcwarden issue #27: they show
  Standard Flow enabled in the export but do not actually have it and lack redirect URIs). No other rule excludes them.

### 3.2 Allowlist ("allowed") matching semantics — reproduce exactly for config compatibility

Config key: `auditors -> <AuditorClassName> -> allowed` (list of strings). Match target: **`clientId`** (`Client.get_name()`).
The matching helper is `database/helper.py:matches_as_string_or_regex` and it has non-obvious behaviour:

1. **Exact string equality** is checked first (`input == pattern`); a hit means ignored.
2. Else the pattern is treated as a **regular expression only if it contains at least one of** `?`, `!`, `+`, `*`.
   - If not, there is no regex attempt (so `^app`, `foo|bar`, `app[0-9]`, `(ios|android)` match only literally).
   - If yes, `re.match(pattern, input)` is used: anchored at **start only**, not full match (`re.match` semantics,
     so `app_.*` matches `app_ios`, and `.+foo` matches `anythingfoo`; append `$` to require full match).
   - Case-sensitive (Python `re` default).
3. Invalid regex raises `re.error`, which is caught: a message is printed to stderr and the pattern counts as **no match**.
4. Patterns are not trimmed; empty string matches only empty clientId.

This is the documented "silence findings" mechanism (docs/auditors/index.md): per-finding silence = add clientId (or regex)
to that auditor's `allowed` list; whole-auditor silence = `.*`.

### 3.3 Disabled clients ("--ignore-disabled-clients")

- Implemented in `Auditor.is_ignored_disabled_client`: if the object is a `Client`, enabled clients are always considered;
  disabled clients are considered unless `config.ignore_disabled_clients` is truthy. It applies to **any** client protocol
  (despite the CLI help saying "disabled OIDC clients"). SAML client auditors obey it too.
- Allowlist always wins over "enabled": a disabled+allowlisted client is skipped either way.
- **The flag is CLI-only in practice.** `subcommands/audit.py:generate_config()` unconditionally overwrites
  `config[ignore_disabled_clients] = args.ignore_disabled_clients`, and a YAML top-level `ignore_disabled_clients` key is
  never merged (only the `auditors:`/`monitors:` sections are read). So a YAML config cannot enable it.
- If the export lacks `enabled` for a client, `Client.is_enabled()` raises `KeyError` (crash). Go should default missing
  `enabled` to true (Keycloak always exports it).

### 3.4 Config file format (kcwarden YAML)

`generate-config-template` output shape (client auditors only contribute the first kind):

```yaml
auditors:
- auditor: ClientWithOptionalOfflineAccessScope
  allowed:
  - mobile_app
  - app_.*
- auditor: PublicClientsMustEnforcePKCE
  allowed: []
monitors:
- monitor: ClientWithSensitiveRole
  config: [...]
```

Internal conversion (`subcommands/audit.py`):

- The YAML **must** be a list of mappings under `auditors`; the loader iterates `auditor_config in template[AUDITOR_CONFIG]`
  and asserts each item is a dict. A mapping (`auditors: {ClassName: [...]}`) causes an `AssertionError` crash.
- Merged over the template (all auditors present, `allowed: []`) with a dict overwrite keyed by class name; if the YAML
  lists the same auditor twice, the last entry wins; unknown auditor names are silently stored and never used.
- Literal examples from upstream docs: `allowed: [mobile_app]`, `allowed: [app_.*]`, `allowed: [.*]`.

### 3.5 Thresholds / constants (no per-auditor config)

There is no per-auditor threshold configuration for client auditors; the only tunables are the allowlist, the global
disabled-client flag, `--min-severity`, and `--auditors`. Constants are hardcoded:

| Constant | Value | Used by |
|---|---|---|
| `MAX_ACCESS_TOKEN_LIFESPAN_SECONDS` | 600 s | ClientAccessTokenLifespanTooLong |
| `MAX_SSO_SESSION_IDLE_TIMEOUT_SECONDS` | 3600 s | ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong (and realm counterpart) |
| `STRONG_AUTH_METHODS` | `federated-jwt, client-jwt, client-secret-jwt, client-x509` | ClientAuthenticationViaMTLSOrJWTRecommended |
| `WEAK_ALGORITHMS` | `RSA_SHA1, DSA_SHA1` (exact, case-sensitive) | SamlClientWithWeakSignatureAlgorithm |
| loopback hosts (http allowed) | `localhost, 127.0.0.1, ::1` | ClientMustNotUseUnencryptedNonlocalRedirectUri |
| PKCE secure method | exact string `S256` | PublicClientsMustEnforcePKCE, ConfidentialClientShouldEnforcePKCE |
| user-profile safe policies | `DISABLED, ADMIN_EDIT, ADMIN_VIEW` | UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous |
| default user attributes (18) | see rule 6.30 | same rule |

### 3.6 `get_protocol()` crash and tolerance recommendations

`Client.get_protocol()` reads `protocol`; if absent it returns `"openid-connect"` for realm-specific/internal clients but
otherwise raises `RuntimeError` (crashes the whole audit). SAML/OIDC classification therefore assumes a well-formed export.
**Go recommendation:** treat missing `protocol` as `openid-connect` (Keycloak always exports it), log at debug, never abort
the scan for one malformed client. Likewise avoid direct-index crashes on missing optional fields (`redirectUris`,
`attributes`, `clientAuthenticatorType`, `webOrigins`, `enabled`).

---

## 4. Input data model (Keycloak realm export)

### 4.1 Where the data comes from

kcwarden's `download` subcommand does:

```text
POST {base_url}/realms/{auth_realm}/protocol/openid-connect/token      (password or client_credentials)
POST {base_url}/admin/realms/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true
     Authorization: Bearer <token>
```

and writes the JSON response to a file (`kcwarden/subcommands/download.py`). Every client audit rule only needs the
**realm representation** (top-level realm fields + `clients[]` + user-profile components). Equivalent live sources:

- Realm fields + clients array: `GET /admin/realms/{realm}` (realm fields) and `GET /admin/realms/{realm}/clients`
  (ClientRepresentation array). Same JSON field names as the partial export.
- Protocol mappers (rule 6.30) are present in exported clients as `clients[].protocolMappers[]`; if reading live,
  fetch `GET /admin/realms/{realm}/clients/{id}/protocol-mappers/models` per client (the list endpoint may omit them).
- keyclohack's authenticated admin audit already fetches realm + clients via the Admin REST API; an offline mode can
  accept a realm-export JSON file and reuse the same structs.

### 4.2 Realm fields read by client rules

| JSON field | Accessor | Type / default | Used by |
|---|---|---|---|
| `realm` | Realm.get_name() | string (required) | everything (entity realm, realm-specific detection) |
| `accessTokenLifespan` | get_access_token_lifespan() | int, required | rule 6.1 evidence |
| `ssoSessionIdleTimeout` | get_sso_session_idle_timeout() | int, required (KeyError if absent) | rule 6.9 |
| `clientSessionIdleTimeout` | get_client_session_idle_timeout() | int, `.get(..., 0)`, 0 = unset | rule 6.9 |
| `attributes.userProfileEnabled` | has_declarative_user_profiles_enabled_legacy_option() | string "true"/"false", default false | rule 6.30 |
| `components["org.keycloak.userprofile.UserProfileProvider"][0].config["kc.user.profile.config"][0]` | get_unmanaged_attribute_policy() | JSON string; parsed dict; `unmanagedAttributePolicy` default `"DISABLED"` | rule 6.30 |

`get_unmanaged_attribute_policy()` details worth preserving: only `TypeError` is caught (provider missing); a missing
`components` key, empty provider list, or missing `config`/first element keys can raise `KeyError`/`IndexError` and crash
the audit. Go should parse defensively: components missing -> null policy; provider missing -> null; policy missing ->
`"DISABLED"`; malformed JSON -> null policy.

### 4.3 Client fields read by client rules (from one `clients[]` object)

| JSON field | Accessor | Access / default | Meaning |
|---|---|---|---|
| `clientId` | get_client_id()/get_name() | required | entity name, allowlist target |
| `enabled` | is_enabled() | required | disabled-client filter |
| `protocol` | get_protocol(), is_oidc_client(), is_saml_client() | required (fallback per 3.6) | `openid-connect` / `saml` |
| `publicClient` | is_public() | required | public vs confidential |
| `standardFlowEnabled` | has_standard_flow_enabled() | required | auth code flow |
| `implicitFlowEnabled` | has_implicit_flow_enabled() | required | implicit flow |
| `directAccessGrantsEnabled` | has_direct_access_grants_enabled() | required | ROPC / password grant |
| `serviceAccountsEnabled` | has_service_account_enabled() | required | service account (client_credentials) |
| `fullScopeAllowed` | has_full_scope_allowed() | required | full-scope token |
| `redirectUris` | get_redirect_uris() | required array (KeyError if absent) | redirect URIs / SAML ACS URLs |
| `rootUrl` | get_root_url() | optional, default `""` | prefix for relative redirect URIs |
| `webOrigins` | get_web_origins() | optional array, default `[]` | CORS origins |
| `defaultClientScopes` | get_default_client_scopes() | required array | offline_access / full scope evidence |
| `optionalClientScopes` | get_optional_client_scopes() | required array | offline_access evidence |
| `attributes` | get_attributes() | required object (usually `{}`) | all boolean/int/PKCE/SAML settings |
| `clientAuthenticatorType` | get_client_authenticator_type() | direct read, **only** when non-public & non-internal; KeyError if absent | rule 6.2 |
| `protocolMappers` | get_protocol_mappers() | optional array, default `[]` | rule 6.30 |
| `attributes["pkce.code.challenge.method"]` | via get_attributes() | default missing | PKCE rules |
| `attributes["post.logout.redirect.uris"]` | get_post_logout_redirect_uris() | default missing/"" | rule 6.6 |
| `attributes["access.token.lifespan"]` | get_access_token_lifespan_override() | default missing -> None; non-int -> None | rule 6.1 |
| `attributes["client.session.idle.timeout"]` | get_client_session_idle_timeout_override() | default 0; non-int -> 0 | rule 6.9 |
| `attributes["use.refresh.tokens"]` | use_refresh_tokens() | default `"true"` if absent | offline_access rules |
| `attributes["oauth2.device.authorization.grant.enabled"]` | has_device_authorization_grant_flow_enabled() | absent -> false; enabled iff exactly string `"true"` | flow aggregations |
| SAML attrs | get_saml_assertion_signature(), get_saml_signature_algorithm(), is_saml_encryption_enabled(), is_saml_onetimeuse_condition_enabled(), is_saml_client_signature_required() | default `"false"` / `""`; enabled iff exactly `"true"` (algorithm: raw string) | rules 6.25-6.29 |
| `scopeMappings`, `clientScopeMappings` | Client.__init__ | required only for role mappings (not needed by client rules) | — |

### 4.4 Derived values (must be replicated exactly)

```text
resolved_redirect_uris(client):
    if redirectUris == []: return []
    root = client.rootUrl or ""
    return [root + uri if uri.startswith("/") else uri for uri in redirectUris]

resolved_post_logout_redirect_uris(client):
    raw = client.attributes.get("post.logout.redirect.uris", "")
    if not raw: return []
    uris = raw.split("##")
    root = client.rootUrl or ""
    return [root + uri if uri.startswith("/") else uri for uri in uris]

allows_user_authentication(client) =
    has_device_authorization_grant_flow_enabled() or has_direct_access_grants_enabled()
    or has_standard_flow_enabled() or has_implicit_flow_enabled()

use_refresh_tokens(client) = client.attributes.get("use.refresh.tokens", "true") == "true"

is_public(client) = client.publicClient
is_oidc_client / is_saml_client = protocol == "openid-connect" / "saml"
```

Important consequences / traps:

- A redirect URI is only root-prefixed when it **starts with `/`**. `"callback"` (no slash) stays relative and is
  flagged by the undefined-scheme rule, even with a valid `rootUrl`.
- If `redirectUris` is empty the root URL is irrelevant (early return `[]`).
- `post.logout.redirect.uris` is a **single attribute string**, entries separated by `##`; `"+"` is the Keycloak sentinel
  meaning "inherit the redirect URIs list". Note the raw attribute value itself is not URL-decoded by kcwarden.
- All SAML/device booleans are **exact, case-sensitive string comparisons against `"true"`**; `"True"` does not count.
- Missing `rootUrl` behaves as `""`, so `"/callback"` resolves to `"/callback"` (scheme empty -> Info finding in rule 6.5).

### 4.5 Loader hard requirements (why Go should be more tolerant)

`database/importer.py:load_realm_dump()` requires top-level `data["clients"]`, `data["roles"]["realm"]`,
`data["roles"]["client"]`, `data["identityProviderMappers"]`; `Client.__init__` requires `clientId`, and many accessors
directly index required fields (see 4.3). A single missing key aborts the entire audit with a traceback. For the Go port:
parse into structs with zero-value defaults, skip unparseable clients with a warning finding/log, and never let one bad
client kill the whole config audit.

---

## 5. URL parsing parity: Python `urllib.parse` vs Go `net/url`

Every redirect/web-origin rule uses `urllib.parse.urlparse`. Go's `net/url` differs in ways that change findings; a small
shared helper package should be used by all rules. Probed behaviour (python3.12 `urlparse`, go1.2x `net/url.Parse`):

| Input | Python `urlparse` | Go `url.Parse` | Parity note |
|---|---|---|---|
| `*` | scheme="", netloc="", path="*" | scheme="", host="", path="*" | same |
| `https://*` | scheme=https, netloc=* | scheme=https, host=* | same |
| `//*` | scheme="", netloc="*" | scheme="", host="*" | same (why global-wildcard rule also flags `//*`) |
| `https://*/path` | netloc=*, path=/path | host=*, path=/path | same; not wildcard (last char not `*`) |
| `https://example.com*` | netloc=`example.com*` | host=`example.com*` | same; domain-wildcard finding |
| `example.com*` | scheme="", netloc="", path=`example.com*` | same | same; domain-wildcard branch 2 (scheme-less) |
| `example.com/login` | scheme="", path=`example.com/login` | same | same; undefined-scheme finding |
| `//example.com/login` | scheme="", netloc=example.com | scheme="", host=example.com | same; undefined-scheme finding |
| `/logout` | scheme="", path=/logout | same | same; undefined-scheme finding when rootUrl empty |
| `myapp://example.com/cb` | scheme=myapp | scheme=myapp | same; custom-scheme finding |
| `localhost:8080` | scheme=`localhost`, path=`8080` | scheme=`localhost` | same scheme (surprising but same verdict: custom scheme) |
| `example.com:8080` | scheme=`example.com` (dots allowed in scheme) | scheme=`example.com` | same verdict |
| `mailto:someone@example.com` | scheme=mailto | scheme=mailto | same |
| `tel://*` | scheme=tel, netloc=* | scheme=tel, host=* | same; global-wildcard finding |
| `http:example.com` | scheme=http, hostname=None | scheme=http, hostname="" | HTTP rule: `None`/"" not in loopback list -> flagged by both |
| `http:///example.com` | hostname=None | hostname="" | same |
| `HTTPS://EXAMPLE.COM` | scheme=https (lowercased), hostname=example.com (lowercased) | scheme=https (lowercased), **Hostname()=EXAMPLE.COM (not lowercased)** | **Go must `strings.ToLower(u.Hostname())`** before localhost/loopback/HTTP checks |
| `http://[0:0:0:0:0:0:0:1]/x` | hostname=`0:0:0:0:0:0:0:1` | same | same verdict (not equal to `::1` -> flagged; false positive in both) |
| `https://user@example.com*` | netloc=`user@example.com*` endswith `*` | host=`example.com*` endswith `*` | same verdict; Go Host excludes userinfo |
| `http://localhost:3000/x` | hostname=localhost | hostname=localhost | same |
| `http://[::1` | **ValueError: Invalid IPv6 URL** (uncaught -> kcwarden audit crash) | parse error | Go must not crash; treat malformed safely |
| `https://ex[mple.com/x` | **ValueError** | parses host `ex[mple.com` | divergent |
| `https://example.com ` (trailing space/control) | netloc=`example.com ` (accepted) | parse error | divergent |
| ` https://example.com` (leading space) | accepted (space stripped) | parse error | divergent |
| `https://example.com:badport` | parsed fine; hostname=example.com; **web-origin validator says VALID** | parse error (`invalid port`) | divergent; see below |
| `` (empty) | scheme="", path="" | scheme="", path="" | same; undefined-scheme finding |

Go implementation guidance:

1. Use one shared `parseURL` wrapper; on `url.Parse` error, never crash: return `(nil, err)` and let each rule decide.
   Suggested: for the wildcard rules the deciding predicates are string-suffix based (`strings.HasSuffix(raw, "*")`) and
   need no parser; for scheme predicates use a manual RFC-3986-ish prefix scan as a fallback (`scheme = raw[:i]` when
   `raw[i]==':' and scheme matches ^[A-Za-z][A-Za-z0-9+.-]*$`) so `example.com:8080` keeps Python's "scheme" verdict.
2. `strings.ToLower(u.Scheme)` is already done by Go; `u.Hostname()` must be lowercased before loopback comparisons.
3. For web-origin validity, Python's acceptance of invalid ports is an accident. Recommend treating parse errors as
   **invalid origin** (report) — a strictness deviation that surfaces real misconfig; document in the rule description.
4. Python treats `parsed.path == ""` as "no path"; Go sets `u.Path = ""` for `https://host` and `"/"` for
   `https://host/`. Note that a bare `https://host` has `Path==""` in Go too, so origin validation ports directly.
5. Python's `parsed.hostname` strips brackets from IPv6 and returns `None` on failure; Go returns `""`. Treat both
   `None`/empty as "no hostname".
6. Empty string is a valid input to both parsers; rules that say `parsed.scheme == ""` will flag `""`.

---

## 6. Rule catalogue (30 rules)

Order below = kcwarden runtime order (alphabetical by class name) = order in `clients.json`. For every rule:

- **Consider** expands the base filter from §3.1 (`allowlist + disabled-client flag + internal-client skip`).
- **Evidence** lists the exact `additional_details` keys emitted (empty means "no additional details").
- **Config** is always the generic allowlist entry plus the global disabled-client flag; only constants differ (see §3.5).
- **Module ID** is the keyclohack module ID. The in-progress integration registers each auditor as
  `kcw-<kebab-case-class>` (see `internal/kcwarden/registry.go` and section 11); the earlier research proposal used
  `core-client-*` names, retained in each JSON rule's `integration_note`. The JSON also records `kcwarden_class` for
  round-tripping to kcwarden configs.
- **Overlap** compares with keyclohack's existing `core-authenticated-config-audit` finding IDs (admin_audit.go) so the
  lead can decide between reusing the existing ID, deduping, or adding the new one.

### 6.1 ClientAccessTokenLifespanTooLong — module `kcw-client-access-token-lifespan-too-long`

- Severity **High** (kcwarden value 7); profile **client/oidc**; reference: none (long description only).
- Consider: base **and** `is_oidc_client()`.
- Trigger: read `attributes["access.token.lifespan"]`; absent -> no finding. Present but non-integer -> `None` -> no finding.
  Finding iff `v <= 0 OR v > 600` (0/negative means "unlimited/disabled override"; exactly 600 is allowed).
- Evidence: `{client_access_token_lifespan: <int>, realm_access_token_lifespan: realm.accessTokenLifespan}`.
- Tricky: only the **client override** is compared; the realm value is evidence only and never the trigger. `0` is flagged.
  Compare with realm auditor `AccessTokenLifespanTooLong` (threshold 600 too, but realm value > 600 = finding; here override
  0 is flagged even if realm value is sane). Non-integer strings silently pass.
- Tests (kcwarden): override None/300/600 -> no finding; 601/900/1800/3600/86400/0 -> finding; non-OIDC ignored; mixed list.
- Overlap: none in admin_audit.go (realm-level `core-authenticated-config-audit-jwt-long-access-token` uses 3600 s and
  `accessTokenLifespan`, different concept).

### 6.2 ClientAuthenticationViaMTLSOrJWTRecommended — module `kcw-client-authentication-via-mtlsor-jwtrecommended`

- Severity **Info** (0); profile **client/oidc**; reference RFC 9700 §2.5; docs anchor same name.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and `not is_public()` and
  `clientId not in {"broker","realm-management"} (hardcoded)`.
- Trigger: `clientAuthenticatorType NOT IN {federated-jwt, client-jwt, client-secret-jwt, client-x509}` -> finding
  (i.e. `client-secret`, unknown/missing values are flagged; default-deny).
- Evidence: `{client_authenticator_type: <string|null>}`.
- Tricky: exclusion of exactly `broker`/`realm-management` (kcwarden issue #27). `get_client_authenticator_type()` returns
  `None` for public/internal clients, but public is already excluded and internal is skipped by the base filter; if the
  export omits `clientAuthenticatorType` on a non-public client, Python raises KeyError (audit crash) — Go should treat
  missing as unknown and flag. Only clientId-based allowlisting can silence it (upstream docs show `allowed: [.*]` for
  legacy deployments).
- Tests: client-secret/unknown -> flag; federated-jwt/client-jwt/client-secret-jwt/client-x509 -> no flag; OIDC-only,
  confidential-only.
- Overlap: none.

### 6.3 ClientHasErroneouslyConfiguredWildcardURI — module `kcw-client-has-erroneously-configured-wildcard-uri`

- Severity **Critical** (9); profile **client/oidc**; no external reference.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and
  (`has_standard_flow_enabled() or has_implicit_flow_enabled()`).
- Trigger: one finding **per resolved redirect URI** where:
  ```text
  skip if global_wildcard(uri)   # delegated to rule 6.7 (uri == "*" or (netloc=="*" and uri endswith "*"))
  p = urlparse(uri)
  A) p.scheme in {"http","https"} AND p.netloc.endswith("*") AND uri.endswith("*")
  B) p.scheme == "" AND p.netloc == "" AND "/" not in p.path AND uri != "*" AND p.path.endswith("*")
  ```
- Evidence: `{redirect_uri: <string>, public_client: <bool>}`.
- Tricky: condition A's trailing-`*` requirement is essential (Keycloak only treats a trailing `*` as wildcard):
  `https://example.com*/path` is NOT flagged. Condition B catches scheme-less `example.com*` (parsed entirely as path).
  Global wildcards are excluded here (they are Critical under rule 6.7), but domain wildcards are **also** flagged as Info by
  rule 6.11 (duplicate finding by design; don't dedupe silently unless the port chooses to merge evidence).
  `https://example.com**` and userinfo forms flag; whitespace-padded values do not.
- Tests: `https://example.com*` flag; `https://example.com*/path` no; `https://example.com/*` no; `https://example.com/subpath*`
  no; `https://example.com/subpath/login?*` no; `http://example.com*` flag; `""` no; `https://*` no (global);
  `*` no (global); `example.com*` flag (SAML variant tests add this).
- Overlap: admin_audit.go `...-redirect-wildcard-all` matches `*` and strings containing `://*`, and
  `...-redirect-wildcard-host` matches host exactly `*` / prefix `*.`; **neither catches suffix wildcards like
  `https://example.com*`** — this rule fills a real gap. Note also `//*` is only caught by kcwarden's global rule.

### 6.4 ClientHasNoRedirectUris — module `kcw-client-has-no-redirect-uris`

- Severity **Medium** (5); profile **client/oidc**; no external reference.
- Consider: base and `not is_default_keycloak_client()` and `not is_realm_specific_client()` and `is_oidc_client()` and
  (standard OR implicit flow).
- Trigger: `len(resolved_redirect_uris(client)) == 0` -> one finding, no details.
- Tricky: also excludes the six stock clients (account, account-console, admin-cli, broker, realm-management,
  security-admin-console) — this is the only rule with that exclusion. Missing `redirectUris` key raises KeyError in Python
  (crash); Go should treat missing as empty array. Keycloak Admin UI cannot produce an empty list (API-only state), hence
  Medium not High. Empty list with or without rootUrl both trigger (early return before root URL use).
- Tests: standard-flow/empty -> 1; implicit-flow/empty -> 1; non-OIDC/no-flow/default-client -> excluded.
- Overlap: admin_audit.go has `redirect-missing` (Low, standard-flow only, all clients incl. built-ins, no implicit flow)
  and severity differs. Consider suppressing one when adding the other.

### 6.5 ClientHasUndefinedBaseDomainAndSchema — module `kcw-client-has-undefined-base-domain-and-schema`

- Severity **Info** (0); profile **client/oidc**; reference RFC 9700 §2.6.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and (standard OR implicit flow).
- Trigger: one finding per resolved redirect URI with `urlparse(uri).scheme == ""`.
- Evidence: `{redirect_uri: <string>}`.
- Tricky: scheme-relative `//example.com/path` is flagged (scheme empty); root-relative `/login` is flagged when rootUrl is
  missing/empty (otherwise it resolves against rootUrl and is not flagged); no-slash relative `login` is flagged even with a
  rootUrl because only `/`-prefixed URIs are resolved; empty string `""` is flagged. A URI with a non-http custom scheme
  (`myapp:`) is NOT flagged here (rule 6.12 covers it). Deliberately informational because it cannot be evaluated.
- Tests: `https://...`/`http://...` no; `//example.com/path` yes; `example.com/login` yes; two bad URIs -> two findings.
- Overlap: none.

### 6.6 ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri — module `kcw-client-has-undefined-base-domain-and-schema-in-post-logout-redirect-uri`

- Severity **Info** (0); profile **client/oidc**; reference OIDC RP-Initiated Logout 1.0 (`#RedirectionAfterLogout`).
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` — **no flow condition** (unlike redirect rules).
- Trigger: iterate `resolved_post_logout_redirect_uris()`; skip the exact sentinel `"+"` (means "inherit redirect URIs");
  one finding per remaining URI with `urlparse(uri).scheme == ""`.
- Evidence: `{post_logout_redirect_uri: <string>}`.
- Tricky: source is the single attribute `attributes["post.logout.redirect.uris"]` split on `##`; absent/empty -> no
  findings (Keycloak default behaves like "+" and is not evaluated). Only `/`-prefixed entries are resolved against
  `rootUrl`; `/logout` without rootUrl -> finding, `logout` -> finding. Mixed `["+", "//bad"]` -> one finding.
  This rule is newer than much of the upstream docs; it is documented under the same class name in docs/auditors/clients.md.
- Tests: valid https/http no; `//example.com/logout` yes; `example.com/logout` yes; `/logout` yes (empty rootUrl);
  `+` no; per-URI findings; `##` parsing via data model.
- Overlap: none (admin audit only checks post-logout *wildcards*).

### 6.7 ClientMustNotUseGlobalWildcardURI — module `kcw-client-must-not-use-global-wildcard-uri`

- Severity **Critical** (9); profile **client/oidc**; no external reference.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and (standard OR implicit flow).
- Trigger: per resolved redirect URI: `uri == "*"` OR (`urlparse(uri).netloc == "*"` AND `uri.endswith("*")`).
- Evidence: `{redirect_uri: <string>, public_client: <bool>}`.
- Tricky: flags `*`, `https://*`, `http://*`, `tel://*`, and `//*` (scheme-relative); does NOT flag
  `https://*/path` (Keycloak only expands a trailing `*`). Case: ` * ` (spaces) not flagged (netloc empty / not exact).
  A wildcard host that is also path-wildcard is still just this one Critical finding from this rule.
- Tests: all cases above.
- Overlap: admin_audit.go `redirect-wildcard-all` (`*` or contains `://*`, Critical, downgraded by client-policy coverage)
  covers most but **not `//*`**; kcwarden has no client-policy downgrade.

### 6.8 ClientMustNotUseUnencryptedNonlocalRedirectUri — module `kcw-client-must-not-use-unencrypted-nonlocal-redirect-uri`

- Severity **Medium** (5); profile **client/oidc**; reference RFC 9700 §2.6.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and (standard OR implicit flow).
- Trigger: per resolved redirect URI: `urlparse(uri).scheme == "http"` AND
  `hostname NOT IN {"localhost", "127.0.0.1", "::1"}` (Python hostname is lowercased and `None` when absent; `None` is not
  in the set -> flagged).
- Evidence: `{redirect_uri: <string>}`.
- Tricky: loopback **port is ignored** and allowed (`http://localhost:3000`); only those three exact hosts are exempt:
  `127.0.0.2`, `127.000.000.001`, `http://[0:0:0:0:0:0:0:1]`, `localhost.evil.com`, `[::1]` variants that do not
  normalize to `::1` are flagged. Scheme must be literally `http` — relative/scheme-less URIs are not flagged here
  (they get Info rules 6.5/6.12 instead). HTTPS always passes.
- Tests: http non-local yes; https no; http localhost/127.0.0.1/[::1] with and without ports no; `example.com` no.
- Overlap: admin_audit.go `redirect-http` (High for non-built-in clients / Low for built-in, downgraded by client-policy
  coverage) with the same loopback logic (`isLoopbackURL` lowercases Hostname, accepts localhost/127.0.0.1/::1/[::1]);
  severity and coverage-downgrade differ.

### 6.9 ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong — module `kcw-client-session-idle-timeout-not-set-while-sso-session-idle-timeout-too-long`

- Severity **Medium** (5); profile **client/oidc**; reference Keycloak server_admin `#_timeouts`.
- Consider: base and `is_oidc_client()` only (**no** realm-specific exclusion, no flow condition).
- Trigger (exact):
  ```text
  sso      = realm.ssoSessionIdleTimeout                      # required key
  realmCap = realm.clientSessionIdleTimeout (default 0)       # 0 = unset
  override = int(client.attributes["client.session.idle.timeout"] or 0)  # non-int -> 0
  if override == 0 and realmCap > 0: return                   # realm-level cap applies; other realm auditor covers it
  if sso > 3600 and (override == 0 or override >= sso): finding
  ```
- Evidence: `{realm_sso_session_idle_timeout, realm_client_session_idle_timeout, client_session_idle_timeout_override}`
  (all ints).
- Tricky: strict `> 3600` (3600 exactly no finding). A realm cap > 0 suppresses this rule **only** when the client has no
  override; a client override that is 0 but realm cap > 0 never falls through to the "long SSO" check. A client override
  `>= sso` triggers even when realmCap > 0 (the client override defeats the realm cap). Negative override is not flagged
  (Python `override == 0` false, `override >= sso` false) — odd but replicate or document deviation. The realm-side
  companion rule `SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout` is out of scope (task-13).
- Tests: full matrix in kcwarden tests: (3600,0,0) no; (1800,0,0) no; (1800,0,900) no; (1800,0,1800) no; (1800,0,3600) no;
  (7200,1800,0) no; (7200,9000,0) no; (7200,1800,7200) yes; (7200,0,1800) no; (7200,0,7200) yes; (7200,0,9000) yes;
  (3601,0,0) yes; (7200,0,0) yes; non-OIDC ignored.
- Overlap: none in admin_audit.go (it looks at `ssoSessionMaxLifespan`, not idle; no client session idle handling).

### 6.10 ClientShouldDisableImplicitGrantFlow — module `kcw-client-should-disable-implicit-grant-flow`

- Severity **Medium** (5); profile **client/oidc**; reference RFC 9700 §2.1.2.
- Consider: base and `is_oidc_client()` and `not is_realm_specific_client()`.
- Trigger: `client.implicitFlowEnabled` -> one finding, no details.
- Tricky: no standard-flow precondition; no default-client exclusion (stock clients have implicit disabled, so no noise);
  SAML clients excluded by OIDC filter. kcwarden knowingly ignores Keycloak client policies (e.g.
  `reject-implicit-grant`) that would mitigate this; it always reports Medium.
- Tests: OIDC + implicit yes/no; non-OIDC no; multiple clients.
- Overlap: admin_audit.go `flow-implicit` (High, downgraded to Low when the realm's client policies contain
  `reject-implicit-grant`) — behavioral difference (severity + policy awareness) to reconcile.

### 6.11 ClientShouldNotUseWildcardRedirectURI — module `kcw-client-should-not-use-wildcard-redirect-uri`

- Severity **Info** (0); profile **client/oidc**; no external reference.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and (standard OR implicit flow).
- Trigger: per resolved redirect URI: first skip **global** wildcards (same helper as rule 6.7), then flag if
  `uri.endswith("*")`.
- Evidence: `{redirect_uri: <string>, public_client: <bool>}`.
- Tricky: any trailing `*` counts, including query wildcards (`https://example.com/auth?*`) and suffix wildcards
  (`https://example.com/callback*`, `https://example.com/*`, `http://localhost/callback/*`). Global `*` /
  `https://*` / `//*` are excluded here (Critical rule owns them). **Domain wildcards `https://example.com*` produce both
  this Info finding and the Critical finding from rule 6.3** — expected kcwarden behaviour; decide whether keyclohack should
  emit both or fold. Empty string not flagged (`""[-1:]` != `"*"`).
- Tests: `callback*` yes; no-star no; `call*back` no; `localhost/callback/*` yes; `/*` yes; `?*` yes;
  `http://::1/auth?*` yes; `*` no (global); multiple per client.
- Overlap: admin_audit.go `redirect-wildcard-path` only matches `Path == "*"` or `strings.HasSuffix(path,"/*")` and
  **misses `callback*` / `?*` suffix forms**, and treats `*` separately (redirect-wildcard-all); gap to fill.

### 6.12 ClientUsesCustomRedirectUriScheme — module `kcw-client-uses-custom-redirect-uri-scheme`

- Severity **Info** (0); profile **client/oidc**; no external reference (long description warns about custom mobile app schemes).
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and (standard OR implicit flow).
- Trigger: per resolved redirect URI: `urlparse(uri).scheme NOT IN {"http", "https", ""}` -> finding.
- Evidence: `{redirect_uri: <string>}`.
- Tricky: flags `myapp://`, `ftp://`, `mailto:`, `javascript:`, `data:`, `tel:`, `urn:`, and — Python quirk —
  host:port-only values like `localhost:8080` / `example.com:8080` (parsed as scheme + opaque path). Relative
  (`/path`) and scheme-relative (`//host/path`) URIs are not flagged here (Info rule 6.5 covers scheme-relative).
  Empty string not flagged (scheme ""). Informational only; native apps legitimately use custom schemes.
- Tests: myapp yes; https no; http localhost no; ftp yes; mailto yes; `/relative/path/callback` no.
- Overlap: none.

### 6.13 ClientWebOriginsMustBeValid — module `kcw-client-web-origins-must-be-valid`

- Severity **Info** (0); profile **client/oidc**; reference RFC 6454 §3.2.
- Consider: base and `is_oidc_client()` (no realm-specific exclusion, no flow precondition).
- Trigger: for each entry of `webOrigins` (default `[]`): valid iff
  `entry in {"+", "*", ""}` OR (`urlparse(entry)` has non-empty scheme AND non-empty netloc AND `path == ""` AND no query
  AND no fragment). One finding per invalid entry.
- Evidence: `{web_origin: <string>}`.
- Tricky: trailing slash is invalid (`https://example.com/` has path `/`); any path/query/fragment invalid;
  `not-a-url` invalid; `https://` (no host) invalid; `/*` invalid; special values `+` and `*` are accepted here
  (wildcard is handled by rule 6.14); empty-string entries accepted. Scheme is not restricted — `ftp://host` passes.
  Userinfo/port values pass. Python accepts invalid ports as valid (Go parse error); recommended deviation: treat malformed
  entries as invalid and report (see §5).
- Tests: valid list: https host, host:port, http localhost, 127.0.0.1, +, *, "". Invalid: trailing slash, path, query,
  fragment, not-a-url, `https://`, `/*`; one finding per invalid; no findings when list empty.
- Overlap: admin_audit.go only checks `*`, `+`, and non-loopback `http://` origins; **no structural origin validation** — gap.

### 6.14 ClientWebOriginsMustNotUseWildcard — module `kcw-client-web-origins-must-not-use-wildcard`

- Severity **Medium** (5); profile **client/oidc**; reference RFC 6454 §3.2.
- Consider: base and `is_oidc_client()` (no realm-specific exclusion, no flow precondition).
- Trigger: `"*" in webOrigins` -> exactly one finding per client, no details (even with multiple `*` entries).
- Tricky: `+` (inherit redirect origins) is **not** flagged; invalid entries are not this rule; SAML clients excluded.
  A client with both `*` and invalid entries produces one finding from this rule plus rule 6.13 findings.
- Tests: empty no; valid no; `+` no; `*` yes Medium; `["https://example.com","*"]` one finding; two clients -> two.
- Overlap: admin_audit.go `web-origin-wildcard` (Medium normally, High for public clients, downgraded by client-policy
  coverage `secure-redirect-uris-enforcer`); kcwarden is flat Medium and public-agnostic — reconcile severity.

### 6.15 ClientWithDefaultOfflineAccessScope — module `kcw-client-with-default-offline-access-scope`

- Severity **Medium** (5); profile **client (any protocol)**; no external reference.
- Consider: base and `not is_realm_specific_client()` — **no `is_oidc_client()` filter**.
- Trigger: `"offline_access" in defaultClientScopes` AND `allows_user_authentication()` (device OR direct OR standard OR
  implicit flow) AND `use_refresh_tokens()` (attribute `use.refresh.tokens`, default `"true"`).
- Evidence: `{default_scopes, optional_scopes, client_public, standard_flow_enabled, implicit_flow_enabled,
  direct_access_grant_enabled, device_flow_enabled}` (scopes are string arrays; booleans as listed).
- Tricky: because there is no OIDC filter, a **SAML** client whose export carries `offline_access` and standard/implicit
  flags set can fire (SAML exports often show `standardFlowEnabled: true`); call this out in the finding text or filter.
  `offline_access` exact lowercase match on the scope name. If refresh tokens are disabled the finding is suppressed even
  with the flow enabled. Device flow is read from `attributes["oauth2.device.authorization.grant.enabled"] == "true"`.
  Stock-realm noise: `offline_access` is Keycloak's default *optional* scope (rule 6.17), not default; default-scope hits
  are less common.
- Tests: default scope + any user flow + refresh yes -> finding; no scope -> no; no flows -> no; refresh off -> no;
  mixed clients.
- Overlap: admin_audit.go `scopes-offline-default` (Medium, downgraded to Low when `consentRequired`,
  **no flow/refresh-token checks**); kcwarden lacks consent awareness. Reconcile.

### 6.16 ClientWithFullScopeAllowed — module `kcw-client-with-full-scope-allowed`

- Severity **Info** (0); profile **client (any protocol)**; no external reference.
- Consider: base and `not is_realm_specific_client()` — no OIDC filter.
- Trigger: `client.fullScopeAllowed == true` -> finding.
- Evidence: `{default_scopes, optional_scopes}`.
- Tricky: applies to SAML clients too if the flag is set; default Keycloak clients have it off, so little stock noise.
  kcwarden rates this mostly-hygiene issue as Info; keyclohack's admin audit rates `scopes-full-scope` Medium — a conscious
  severity decision is needed (recommend kcwarden Info for parity or Medium if keeping admin behaviour).
- Tests: true -> finding with scopes evidence; false -> no; multiple clients.
- Overlap: admin_audit.go `scopes-full-scope` (Medium, excludes built-in clients) — same concept, different severity and
  built-in handling.

### 6.17 ClientWithOptionalOfflineAccessScope — module `kcw-client-with-optional-offline-access-scope`

- Severity **Medium** (5); profile **client (any protocol)**; no external reference.
- Consider: same as 6.15.
- Trigger: `"offline_access" in optionalClientScopes` AND `allows_user_authentication()` AND `use_refresh_tokens()`.
- Evidence: identical keys to 6.15 (the **optional** scopes list appears under `optional_scopes`).
- Tricky: **high expected volume**: Keycloak's default realm assigns `offline_access` as an optional client scope to every
  client (fixture confirms `defaultOptionalClientScopes = [offline_access, address, phone, microprofile-jwt]`), so a stock
  realm flags every client that has a user flow and refresh tokens (account, broker, realm-management,
  security-admin-console, admin-cli, user clients...). Upstream recommends the allowlist / wildcard regex as the intended
  silencing mechanism. Same SAML caveat as 6.15.
- Tests: same structure as 6.15 with optional list.
- Overlap: admin_audit.go has **no optional-scope check** — this fills a gap, but expect noise and document it.

### 6.18 ClientWithServiceAccountAndOtherFlowEnabled — module `kcw-client-with-service-account-and-other-flow-enabled`

- Severity **Info** (0); profile **client/oidc**; no external reference.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and `not is_public()` and
  `has_service_account_enabled()`.
- Trigger: `allows_user_authentication()` (any of device/direct/standard/implicit) -> finding.
- Evidence: `{client_public: false, service_account_enabled, standard_flow_enabled, implicit_flow_enabled,
  direct_access_grant_enabled, device_flow_enabled}`.
- Tricky: service-account-only clients should only have `serviceAccountsEnabled`; any interactive flow triggers. No default
  client of a stock realm has service accounts enabled, so low noise. If a client also has direct grants, rule 6.19 fires
  too (confidential) — duplicates across rules are intentional (review-driven).
- Tests: confidential+SA+flow yes; public SA excluded; non-OIDC excluded; no SA excluded.
- Overlap: admin_audit.go `flow-service-account-mixed` (Low, requires confidential + SA + standard flow + non-built-in,
  only looks at standard flow, not direct/implicit/device) — kcwarden broader, severity differs (Info vs Low).

### 6.19 ConfidentialClientShouldDisableDirectAccessGrants — module `kcw-confidential-client-should-disable-direct-access-grants`

- Severity **Medium** (5); profile **client/oidc**; reference RFC 9700 §2.4.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and `not is_public()`.
- Trigger: `directAccessGrantsEnabled == true` -> one finding, no details.
- Tricky: ROPC is always discouraged, but this rule keeps the confidential variant at Medium (public is High, rule 6.21).
  No default-client exclusion and no broker/realm-management exclusion: if a realm enables direct grants on `broker`/
  `realm-management` they will fire. Combined with rule 6.18 (Info) on SA-enabled confidential clients.
- Tests: confidential OIDC + DAG -> finding; public excluded; non-OIDC excluded; multiple clients.
- Overlap: admin_audit.go `flow-direct-access` (High for all non-built-in clients, public and confidential alike) — split
  severity model differs; consider mapping kcwarden's confidential case to Medium and reusing the public one.

### 6.20 ConfidentialClientShouldEnforcePKCE — module `kcw-confidential-client-should-enforce-pkce`

- Severity **Medium** (5); profile **client/oidc**; reference RFC 9700 §2.1.1.
- Consider: base and `is_oidc_client()` and `not is_realm_specific_client()` and `not is_public()` and
  `has_standard_flow_enabled()` and `clientId not in {"broker","realm-management"}` (hardcoded exclusion, issue #27).
- Trigger: `attributes.get("pkce.code.challenge.method") != "S256"` -> one finding, no details. Missing attribute and
  `plain`/anything else all trigger.
- Tricky: exact, case-sensitive `S256` compare (Keycloak stores `S256`; a lowercase value triggers). Only the
  authorization-code flow matters (standardFlow only). The two hardcoded default-client exclusions exist because those
  clients present as standard-flow enabled without actually having it per the Keycloak UI.
- Tests: S256 no; absent/plain/None yes; non-confidential excluded; non-OIDC excluded; no standard flow excluded.
- Overlap: admin_audit.go `auth-no-pkce` covers **public** clients only (High) and `auth-pkce-plain` covers public+plain
  (Medium); the confidential variant is a gap (fill it) but note kcwarden's single finding covers plain as well.

### 6.21 PublicClientShouldDisableDirectAccessGrants — module `kcw-public-client-should-disable-direct-access-grants`

- Severity **High** (7); profile **client/oidc**; reference RFC 9700 §2.4.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and `is_public()`.
- Trigger: `directAccessGrantsEnabled == true` -> one finding, no details.
- Tricky: no default-client exclusion, so **stock `admin-cli`** (public + direct grants enabled by Keycloak default) is
  flagged High in every stock realm. Decide whether to exempt default clients (keyclohack's admin audit has a built-in
  exclusion) or keep parity and document. No PKCE/standard-flow precondition.
- Tests: public OIDC + DAG -> finding; confidential/non-OIDC excluded; multiple clients.
- Overlap: admin_audit.go `flow-direct-access` (High, non-built-in only) — direct overlap for non-built-in public clients.

### 6.22 PublicClientsMustEnforcePKCE — module `kcw-public-clients-must-enforce-pkce`

- Severity **High** (7); profile **client/oidc**; reference RFC 9700 §2.1.1.
- Consider: base and `not is_realm_specific_client()` and `is_oidc_client()` and `is_public()` and
  `has_standard_flow_enabled()`.
- Trigger: `attributes.get("pkce.code.challenge.method") != "S256"` -> one finding, no details.
- Tricky: no default-client exclusion; `account` is a stock public client with standard flow and (in several Keycloak
  versions) no PKCE attribute -> flagged High in a stock realm. `plain` is treated identically to absent (one finding).
  Exact, case-sensitive `S256`.
- Tests: S256 no; absent/plain/None yes; non-public/non-OIDC/no-standard-flow excluded; multiple clients.
- Overlap: admin_audit.go `auth-no-pkce` (public+standard+non-built-in, High, downgraded by client-policy
  `pkce-enforcer`) and `auth-pkce-plain` (public+plain, Medium) — near-total overlap for the missing case; reconcile IDs
  and severity/downgrade logic instead of double-reporting.

### 6.23 SamlClientHasErroneouslyConfiguredWildcardURI — module `kcw-saml-client-has-erroneously-configured-wildcard-uri`

- Severity **Critical** (9); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()` (no realm-specific/clientId exclusions).
- Trigger: identical predicate to rule 6.3 (reuses its static helper) over `resolved_redirect_uris()` — for SAML clients
  these are the Assertion Consumer Service (ACS) URLs. One finding per bad URI.
- Evidence: `{redirect_uri: <string>}` (no `public_client` key here, unlike the OIDC rule).
- Tricky: Keycloak validates SAML ACS URLs with the same wildcard rules as OIDC redirect URIs; kcwarden assumes identical
  logic. `https://example.com*` -> Critical; `https://example.com*/callback` -> not flagged (trailing-`*` rule);
  scheme-less `example.com*` -> flagged; `*`/global forms are **not** flagged by any SAML rule (gap, see §9).
  Only `/`-prefixed ACS entries are root-prefixed; SAML exports often carry absolute ACS URLs.
- Tests: safe `https://example.com/*`, `/path*`, plain URL no; global `*` no; `https://example.com*` yes;
  `https://example.com*/callback` no; scheme-less `example.com*` yes; mixed clients / multiple bad URIs.
- Overlap: none in admin_audit.go (SAML checks there are signature/encryption/ACS-http/ECP; no wildcard validation).

### 6.24 SamlClientShouldNotUseWildcardRedirectURI — module `kcw-saml-client-should-not-use-wildcard-redirect-uri`

- Severity **Medium** (5); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()`.
- Trigger: one finding per resolved redirect URI ending in `*`; **global `*` is not skipped** here (unlike the OIDC Info
  rule): `["*"] -> ["*"]` is flagged Medium.
- Evidence: `{redirect_uri: <string>}`.
- Tricky: a SAML client with `https://example.com*` gets **both** rule 6.23 Critical and this Medium. A SAML client with
  the single global `*` gets only Medium here — there is no SAML counterpart to the Critical global-wildcard rule
  (upstream gap worth closing in the Go port by reusing the OIDC global check for SAML too, if desired).
  Empty list or `None` -> []; empty string -> no; whitespace-padded `" * "` -> no; trailing text after `*` -> no.
- Tests: [], None -> no; valid no; `/*` yes; `path*` yes; `*` yes; `" * "` no; `""` no;
  `https://domain.com/*?query=1` no; mixed clients / multiple bad URIs.
- Overlap: none.

### 6.25 SamlClientWithAssertionSignatureDisabled — module `kcw-saml-client-with-assertion-signature-disabled`

- Severity **High** (7); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()`.
- Trigger: `attributes.get("saml.assertion.signature", "false") == "true"` is false -> finding (i.e. missing attribute counts
  as disabled). One finding, no details.
- Tricky: exact string comparison; `"True"`/whitespace do not count. Keycloak's default for this client option is disabled,
  so expect this on every SAML client that has not explicitly enabled assertion signing. Keycloak's separate
  "Sign documents" option is `saml.server.signature` and is **not** considered here (rules are independent; the Go admin
  audit has a combined `saml-unsigned` Critical for both false).
- Tests: attribute true -> no; false/missing -> finding; non-SAML ignored; mixed clients.
- Overlap: admin_audit.go `saml-assertion-unsigned` (Low) and `saml-unsigned` (Critical when both response+assertion
  unsigned) — severity model differs; kcwarden High for the assertion alone.

### 6.26 SamlClientWithClientSignatureDisabled — module `kcw-saml-client-with-client-signature-disabled`

- Severity **High** (7); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()`.
- Trigger: `attributes.get("saml.client.signature", "false") == "true"` is false -> finding (missing = disabled).
- Tricky: Keycloak default is off unless the SP requests signing; kcwarden treats lack of AuthnRequest signature validation
  as High (AuthnRequest spoofing / login CSRF). Exact-string compare.
- Tests: true no; false/missing yes; non-SAML ignored; mixed.
- Overlap: admin_audit.go `saml-client-signature-off` (Medium) — same condition, different severity.

### 6.27 SamlClientWithEncryptionDisabled — module `kcw-saml-client-with-encryption-disabled`

- Severity **Medium** (5); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()`.
- Trigger: `attributes.get("saml.encrypt", "false") == "true"` is false -> finding (missing = disabled).
- Tricky: encryption requires a client certificate/key configured on the SP side; default is disabled, so this fires for
  nearly all SAML clients. Exact-string compare.
- Tests: true no; false/missing yes; non-SAML ignored; mixed.
- Overlap: admin_audit.go `saml-not-encrypted` (Low) — same condition, higher severity here.

### 6.28 SamlClientWithWeakSignatureAlgorithm — module `kcw-saml-client-with-weak-signature-algorithm`

- Severity **Medium** (5); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()`.
- Trigger: `attributes.get("saml.signature.algorithm", "")` exactly equal to `"RSA_SHA1"` or `"DSA_SHA1"` ->
  finding with `{detected_algorithm: <string>}`.
- Tricky: exact, case-sensitive membership; missing attribute -> `""` -> no finding (even though Keycloak may default to a
  specific algorithm). Lowercase/alias values and other weak algorithms (`HMAC_SHA1`, `ECDSA_SHA1`) are **not** flagged
  (upstream gap; keyclohack's existing lowercase contains-"sha1" check is broader).
- Tests: RSA_SHA1/DSA_SHA1 -> finding; RSA_SHA256/RSA_SHA512/None/garbage -> no; evidence carries detected algorithm.
- Overlap: admin_audit.go `saml-sha1` (Medium; lowercased attribute, contains "sha1" or "rsa-sha1") — broader than
  kcwarden; prefer the broader Go check or a union.

### 6.29 SamlClientWithoutOneTimeUseCondition — module `kcw-saml-client-without-one-time-use-condition`

- Severity **Medium** (5); profile **client/saml**; no external reference.
- Consider: base and `is_saml_client()`.
- Trigger: `attributes.get("saml.onetimeuse.condition", "false") == "true"` is false -> finding (missing = disabled).
- Tricky: default off -> nearly all SAML clients flagged. The Keycloak attribute name is `saml.onetimeuse.condition`
  (lowercase, no hyphen). No other client rule covers this; the SP replay protection is the primary defense.
- Tests: true no; false/missing yes; non-SAML ignored; mixed.
- Overlap: none (gap to fill).

### 6.30 UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous — module `kcw-using-non-default-user-attributes-in-clients-without-user-profiles-feature-is-dangerous`

- Severity **High** (7); profile **client (OIDC mappers)**; reference Keycloak server_admin `#user-profile`.
- Consider: base and `users_can_edit_attributes(realm)` (see below). No OIDC filter, but the triggering mapper type is
  OIDC-specific so only OIDC-ish clients can match.
- Trigger: for each client-level `protocolMappers[]` mapper: `get_protocol_mapper() == "oidc-usermodel-attribute-mapper"`
  AND `mapper.get_config()["user.attribute"] NOT IN DEFAULT_ATTRIBUTES` -> finding with
  `{"used-attribute": <attribute>}` (note the **hyphen** in the key). One finding per matching mapper.
- `users_can_edit_attributes(realm)`:
  ```text
  policy = realm.components["org.keycloak.userprofile.UserProfileProvider"][0]
                 .config["kc.user.profile.config"][0] parsed as JSON -> .get("unmanagedAttributePolicy", "DISABLED")
           (if the provider/component is missing -> None; only TypeError is caught upstream)
  if policy is None:
      return not (realm.attributes["userProfileEnabled"] == "true")
  return policy not in {"DISABLED", "ADMIN_EDIT", "ADMIN_VIEW"}
  ```
- DEFAULT_ATTRIBUTES (18, exact, case-sensitive): `firstName, nickname, zoneinfo, lastName, username, middleName, picture,
  birthdate, locale, website, gender, updatedAt, profile, phoneNumber, phoneNumberVerified, mobile_number, email,
  emailVerified` (note: includes `profile`/`mobile_number`; does **not** include `name`).
- Tricky: only **client-level** mappers are checked; mappers attached via client scopes are covered by the separate *scope*
  auditor (task-13). Legacy realms without the declarative user-profile feature are the dangerous ones (users can edit their
  own attributes); Keycloak >=24 enables profiles for newly created realms. The unmanagedAttributePolicy default handling
  assumes Keycloak 26 semantics (DISABLED) — on older versions where the default was ENABLED this can be a false negative.
  LDAP-federated read-only attributes can cause false positives (upstream docs note this). A mapper of the right type without
  `user.attribute` in config raises KeyError upstream (crash) — Go should skip it.
- Tests: mapper type oidc-usermodel-attribute-mapper + custom attribute -> finding; default attribute -> no; other mapper
  type -> no; realm with policy DISABLED/ADMIN_EDIT -> no; legacy realm without profiles -> finding; evidence key
  `used-attribute`.
- Overlap: admin_audit.go does **not** analyse protocol mappers — gap to fill (needs mapper data: realm export
  `clients[].protocolMappers` or per-client mapper REST sub-resource).

---

## 7. Proposed integration into keyclohack

### 7.1 Carrier module (original recommendation - superseded by section 11)

Original proposal: implement the 30 rules as one read-only module, e.g. `core-client-config-audit` (sibling of
`core-authenticated-config-audit`), invoked once per realm, with two input modes:

1. **Authenticated/live** (consistent with existing admin audit): Admin REST GET realm + clients (+ per-client
   protocol-mappers when rule 6.30 is enabled). Reuse/persist the existing admin-token plumbing.
2. **Offline realm-export file** (kcwarden parity): a config option pointing at a partial-export JSON file; parse it into
   the same in-memory structs. This makes the module usable in CI pipelines exactly like kcwarden (download -> audit) and
   aids testing (the kcwarden fixtures can be used as golden inputs — they are Apache-2.0 test data; do not vendor them
   without attribution; generate our own equivalents).

Finding IDs: the integration uses one `kcw-<kebab-case-class>` module per auditor (see section 11), with
`entity = clientId`, `realm = realm`, `confidence = certain`, `evidence` containing the rule's additional_details
rendered as `key=value`. Add provenance as a tag, e.g. `tag: kcwarden` and `tag: client-audit`, so report consumers can
tell kcwarden-derived checks apart.

The in-progress integration instead chose **one module per rule** (`kcw-<kebab-case-class>`, section 11). The single-carrier
design below is kept as the considered alternative. Alternative: one YAML/native module per rule. Pros: per-module severity/tags/enable selection for free and
IDs are homogeneous with the rest of keyclohack. Cons: 30 modules each re-fetching realm/clients; kcwarden's allowlist
config maps cleanly only if the carrier knows all rules. If the lead prefers module-per-rule, keep the IDs from
`clients.json` and share one cached realm/client snapshot across the modules.

### 7.2 Config proposal

The integration already implements Option B (kcwarden-compatible YAML via `--kcwarden-config`, with a top-level
`ignore_disabled_clients` key) as noted in section 11. Option A below is an alternative design for a native config block.

Minimal kcwarden-compatible config block (new keyclohack config section, or a dedicated kcwarden.yaml):

```yaml
# Option A: native keyclohack config extension
client_config_audit:
  enabled: true
  source: admin-api            # admin-api | realm-export
  realm_export_file: ""        # used when source=realm-export
  ignore_disabled_clients: false
  allowlist:                   # per-rule, matched against clientId (exact, or regex per section 3.2)
    PublicClientsMustEnforcePKCE: []
    ClientWithOptionalOfflineAccessScope: [mobile_app, app_.*]
    ClientAuthenticationViaMTLSOrJWTRecommended: [".*"]
  disabled_rules: []           # optional: rule IDs from clients.json
```

```yaml
# Option B: accept a kcwarden config file directly (drop-in migration)
auditors:
- auditor: ClientWithOptionalOfflineAccessScope
  allowed: [mobile_app, app_.*]
```

If Option B is implemented, reproduce the matching quirks in §3.2 exactly (especially the "regex only if the pattern
contains one of ? ! + *" rule), otherwise migrated configs will silently stop suppressing findings. Also decide whether
to accept kcwarden's `--ignore-disabled-clients` semantics (CLI-only upstream) as a YAML key (safe improvement).

### 7.3 Overlap/dedup matrix vs existing core-authenticated-config-audit

| kcwarden rule | existing admin-audit finding | recommendation |
|---|---|---|
| 6.1 access-token-lifespan | none | add |
| 6.2 mtls-or-jwt-auth | none | add (Info) |
| 6.3 redirect-domain-wildcard | none (wildcard-all/host don't catch suffix) | add |
| 6.4 no-redirect-uris | `redirect-missing` (Low) | reconcile severity/exclusions; keep one ID |
| 6.5 redirect-scheme-undefined | none | add |
| 6.6 post-logout-scheme-undefined | none | add |
| 6.7 redirect-global-wildcard | `redirect-wildcard-all` | merge into existing ID; add `//*` and kcwarden's exact predicates |
| 6.8 redirect-http | `redirect-http` | merge; unify loopback logic (already matches) |
| 6.9 session-idle-timeout-inherited | none | add |
| 6.10 implicit-flow | `flow-implicit` | merge; decide severity/downgrade policy |
| 6.11 redirect-wildcard | `redirect-wildcard-path` (partial) | merge/extend existing |
| 6.12 redirect-custom-scheme | none | add |
| 6.13 web-origin-invalid | none | add |
| 6.14 web-origin-wildcard | `web-origin-wildcard` | merge; decide flat Medium vs public-High |
| 6.15 offline-scope-default | `scopes-offline-default` | merge; add flow/refresh-token guards |
| 6.16 full-scope | `scopes-full-scope` | merge; decide Info vs Medium |
| 6.17 offline-scope-optional | none | add (noisy) |
| 6.18 service-account-mixed-flows | `flow-service-account-mixed` | merge/extend |
| 6.19 direct-grant-confidential | `flow-direct-access` (High) | split existing by public/confidential severity |
| 6.20 pkce-confidential | none | add |
| 6.21 direct-grant-public | `flow-direct-access` | reuse |
| 6.22 pkce-public | `auth-no-pkce` / `auth-pkce-plain` | reuse/merge |
| 6.23 saml-redirect-domain-wildcard | none | add |
| 6.24 saml-redirect-wildcard | none | add |
| 6.25 saml-assertion-unsigned | `saml-assertion-unsigned` (Low) / `saml-unsigned` (Critical) | merge; choose severity |
| 6.26 saml-client-signature-off | `saml-client-signature-off` (Medium) | merge; choose severity |
| 6.27 saml-not-encrypted | `saml-not-encrypted` (Low) | merge; choose severity |
| 6.28 saml-weak-signature-algorithm | `saml-sha1` (broader) | merge (keep broader check + kcwarden's exact evidence) |
| 6.29 saml-no-onetimeuse | none | add |
| 6.30 user-attributes-no-profiles | none | add (needs mapper data) |

Recommendation: for overlap rows, extend the existing `core-authenticated-config-audit-*` findings (avoid duplicate reports
for the same client/config) and only add new IDs for gaps. The kcwarden severity differences are documented above so the
lead can choose one scale; keeping the existing scale and noting the kcwarden value in the finding description is a sane
compromise. kcwarden has no client-policy/profiles awareness in any rule; the existing admin audit's downgrade
logic (clientPolicies) is arguably better and can be kept.

### 7.4 Expected noise on a stock realm (calibration for tests/docs)

From the kcwarden realm fixture (`tests/fixtures/test-realm-with-client.json`, Keycloak defaults) the following would fire
before any allowlisting:

| Rule | Expected stock findings |
|---|---|
| 6.22 PKCE public (High) | `account` (public + standard flow, no `pkce.code.challenge.method` attribute in the fixture) |
| 6.21 direct-grant public (High) | `admin-cli` (public + direct access grants enabled by default) |
| 6.17 offline scope optional (Medium) | every client that has a user flow + refresh tokens: all six built-ins in the fixture |
| 6.15 offline scope default | only if a realm moved `offline_access` into default scopes (not stock) |
| 6.30 user attributes | only for realms without user profiles + mappers on custom attributes |
| SAML rules 25-29 | every SAML client (assertion/client signature, encryption, one-time-use are off by default) |

This is consistent with upstream docs: "kcwarden tends to err on the side of reporting too much instead of too little."
Any keyclohack module should surface this in docs and support allowlisting per rule.

---

## 8. Acceptance tests for the Go implementation

Framework-level tests (independent of individual rules):

1. **Allowlist**: exact match; regex mode only with `? ! + *` present; `app_.*` matches `app_ios`; `^app` does NOT
   regex-match `app_ios`; `app[0-9]` does not regex-match; invalid regex (e.g. `a(`) is logged and does not match;
   empty allowlist means nothing ignored; matching is on clientId (not client name/description).
2. **Disabled clients**: `ignore_disabled_clients=false` -> disabled client audited; true -> skipped; enabled client always
   audited; flag applies to SAML clients too; allowlist wins regardless.
3. **Internal clients**: `_system` and `admin-permissions` are never audited by any rule.
4. **Realm-specific clients**: master-realm-style clients (name ends `-realm`, no `protocol`, realm `master`) are excluded
   by the rules that declare `not is_realm_specific_client()` (see per-rule consider lines).
5. **Default clients**: only rule 6.4 excludes the six stock clientIds; all others audit them.
6. **Multiple findings per client**: per-URI rules emit one finding per matching value; per-mapper rule one per mapper;
   web-origin rules one per invalid origin (6.13) or exactly one per client (6.14).
7. **Evidence keys**: byte-for-byte key names (snake_case except 6.30's `used-attribute`); values typed as documented
   (ints for seconds, bools for flow flags, arrays for scopes).
8. **No duplicate rule IDs in one report** per client unless the same rule matched different URIs (duplicates *across*
   rules — e.g. 6.3+6.11 — are intended unless folded).
9. **Ordering/dedup keys**: findings sorted by rule ID then clientId (keyclohack convention) and `model.Finding.Key()`
   must distinguish two URIs for the same client+rule (include the evidence value in the dedup key or endpoint field).

Rule-level acceptance cases are embedded per rule in `clients.json` under `"tests"` (copied from kcwarden's test
parameterizations and the edge cases described in §6). The upstream tests can be used as a reference matrix; do not vendor
them verbatim without attribution (Apache-2.0 — see §1).

---

## 9. Gaps, risks, open questions

1. **Duplicates across rules are intentional upstream**: domain wildcard -> Critical (6.3) + Info (6.11); SAML domain
   wildcard -> Critical (6.23) + Medium (6.24); direct grants -> 6.19/6.21 exclusive by client type; SA + direct grants
   -> 6.18 Info plus 6.19 Medium. Decide whether the Go module reports both or folds into one finding with combined evidence.
2. **No client-policies/profiles awareness** in any client rule; Keycloak 26 client policies (pkce-enforcer,
   secure-redirect-uris-enforcer, reject-implicit-grant, reject-ropc-grant) can mitigate findings but kcwarden still reports.
   Existing keyclohack admin audit downgrades in that case — decide whether to port that behaviour.
3. **Python crashes on malformed input**: invalid IPv6 bracket URLs raise ValueError inside urlparse (uncaught) and
   missing required client fields raise KeyError; a single bad client can abort the whole audit. The Go port should be
   resilient (skip + debug log or Info "could not evaluate" finding).
4. **Hardcoded default-client heuristics** (`broker`/`realm-management` exclusions; six-client list in 6.4) are brittle and
   version-dependent; consider a single `isStockClient` helper plus a config switch.
5. **Stock noise**: rules 6.17/6.21/6.22 and SAML 25-29 fire on default configurations; document the allowlist workflow
   prominently and consider default severities/downgrades for built-in clients.
6. **SAML coverage inconsistency upstream**: `docs/auditors/index.md` still claims non-OIDC (SAML) clients are not covered,
   but eight SAML client auditors exist and `docs/auditors/clients.md` documents them. Treat the code as the truth.
7. **SAML gaps in kcwarden**: no Critical global-wildcard rule for SAML (a SAML client with ACS `*` gets only Medium from
   6.24); weak-algorithm check misses HMAC/ECDSA SHA1 and non-canonical casing; ACS URLs come from `redirectUris` (the
   export also duplicates them in `attributes.saml_assertion_consumer_url_post` — keyclohack's existing admin audit reads
   that attribute; prefer redirectUris for parity, consider union).
8. **User-profile policy default**: kcwarden assumes `unmanagedAttributePolicy` defaults to `DISABLED` (Keycloak 26+).
   Older versions defaulted differently, so rule 6.30 can under-report on legacy realms. Also validate that the export
   actually contains `components["org.keycloak.userprofile.UserProfileProvider"]` (the kcwarden fixture does not).
9. **Repo freshness**: reviewed commit 2026-11-23. Upstream main will gain client rules; before implementation, re-check
   `kcwarden/auditors/client/` for new files (this spec covers 30). The clone's history is shallow, so "recently added"
   rules can't be dated reliably.
10. **No severity overrides** in kcwarden config; keyclohack likely wants per-rule disable (module selection) instead.
11. **License**: keep the attribution requirements of §1 if exact finding messages/descriptions are reused.

## 10. Source index (class -> source/test/docs)

| # | Class | Source file (under kcwarden/auditors/client/) | Test file (under tests/auditors/client/) |
|---|---|---|---|
| 1 | ClientAccessTokenLifespanTooLong | `client_access_token_lifespan_too_long.py` | `test_client_access_token_lifespan_too_long.py` |
| 2 | ClientAuthenticationViaMTLSOrJWTRecommended | `client_authentication_via_mtls_or_jwt_recommended.py` | `test_client_authentication_via_mtls_or_jwt_recommended.py` |
| 3 | ClientHasErroneouslyConfiguredWildcardURI | `client_has_erroneously_configured_wildcard_uri.py` | `test_client_has_erroneously_configured_wildcard_uri.py` |
| 4 | ClientHasNoRedirectUris | `client_has_no_redirect_uris.py` | `test_client_has_no_redirect_uris.py` |
| 5 | ClientHasUndefinedBaseDomainAndSchema | `client_has_undefined_base_domain_and_schema.py` | `test_client_has_undefined_base_domain_and_schema.py` |
| 6 | ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri | `client_has_undefined_base_domain_and_schema_in_post_logout_redirect_uri.py` | same file name with test_ prefix |
| 7 | ClientMustNotUseGlobalWildcardURI | `client_must_not_use_global_wildcard_uri.py` | `test_client_must_not_use_global_wildcard_uri.py` |
| 8 | ClientMustNotUseUnencryptedNonlocalRedirectUri | `client_must_not_use_unencrypted_nonlocal_redirect_uri.py` | same file name with test_ prefix |
| 9 | ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong | `client_session_idle_timeout_not_set_while_sso_session_idle_timeout_too_long.py` | same file name with test_ prefix |
| 10 | ClientShouldDisableImplicitGrantFlow | `client_should_disable_implicit_grant_flow.py` | `test_clients_should_disable_implicit_grant_flow.py` |
| 11 | ClientShouldNotUseWildcardRedirectURI | `client_should_not_use_wildcard_redirect_uri.py` | `test_client_should_not_use_wildcard_redirect_uri.py` |
| 12 | ClientUsesCustomRedirectUriScheme | `client_uses_custom_redirect_uri_scheme.py` | `test_client_uses_custom_redirect_uri_scheme.py` |
| 13 | ClientWebOriginsMustBeValid | `client_web_origins_must_be_valid.py` | `test_client_web_origins_must_be_valid.py` |
| 14 | ClientWebOriginsMustNotUseWildcard | `client_web_origins_must_not_use_wildcard.py` | `test_client_web_origins_must_not_use_wildcard.py` |
| 15 | ClientWithDefaultOfflineAccessScope | `client_with_default_offline_access_scope.py` | `test_client_with_default_offline_access_scope.py` |
| 16 | ClientWithFullScopeAllowed | `client_with_full_scope_allowed.py` | `test_client_with_full_scope_allowed.py` |
| 17 | ClientWithOptionalOfflineAccessScope | `client_with_optional_offline_access_scope.py` | `test_client_with_optional_offline_access_scope.py` |
| 18 | ClientWithServiceAccountAndOtherFlowEnabled | `client_with_service_account_and_other_flow_enabled.py` | same file name with test_ prefix |
| 19 | ConfidentialClientShouldDisableDirectAccessGrants | `confidential_client_should_disable_direct_access_grants.py` | same file name with test_ prefix |
| 20 | ConfidentialClientShouldEnforcePKCE | `confidential_client_should_enforce_pkce.py` | `test_confidential_client_should_enforce_pkce.py` |
| 21 | PublicClientShouldDisableDirectAccessGrants | `public_client_should_disable_direct_access_grants.py` | same file name with test_ prefix |
| 22 | PublicClientsMustEnforcePKCE | `public_clients_must_enforce_pkce.py` | `test_public_client_must_enforce_pkce.py` |
| 23 | SamlClientHasErroneouslyConfiguredWildcardURI | `saml_client_erroneously_configured_wildcard_uri.py` | same file name with test_ prefix |
| 24 | SamlClientShouldNotUseWildcardRedirectURI | `saml_client_should_not_use_wildcard_redirect_uri.py` | same file name with test_ prefix |
| 25 | SamlClientWithAssertionSignatureDisabled | `saml_client_with_assertion_signature_disabled.py` | same file name with test_ prefix |
| 26 | SamlClientWithClientSignatureDisabled | `saml_client_with_client_signature_disabled.py` | same file name with test_ prefix |
| 27 | SamlClientWithEncryptionDisabled | `saml_client_with_encryption_disabled.py` | same file name with test_ prefix |
| 28 | SamlClientWithWeakSignatureAlgorithm | `saml_client_with_weak_signature_algorithm.py` | same file name with test_ prefix |
| 29 | SamlClientWithoutOneTimeUseCondition | `saml_client_without_onetimeuse_condition.py` | same file name with test_ prefix |
| 30 | UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous | `using_nondefault_user_attributes_in_clients_without_user_profiles_feature_is_dangerous.py` | same file name with test_ prefix |

Subchecks used: `auditors/subchecks/access_tokens.py` (threshold 600 + `<=0`), `auditors/subchecks/session_timeouts.py`
(threshold 3600 + cap logic), `auditors/subchecks/realm.py` (`users_can_edit_attributes`). Data helpers:
`custom_types/keycloak_object.py` (Realm/Client), `database/helper.py` (allowlist regex matching),
`custom_types/result.py` (Severity/Result/fingerprint), `configuration/auditors.py` + `configuration/template.py`
(auditor discovery/config template), `subcommands/audit.py` (config merge, filtering, output, exit codes),
`subcommands/download.py` (partial-export acquisition).




---

## 11. Integration alignment note (post-research)

While this research was being written, the keyclohack working tree gained an in-progress kcwarden integration (untracked
at review time, so it may still change):

- `internal/kcwarden/clients.go`, `helpers.go`, `registry.go`, `kcwarden.go`, `load.go`, `config.go`, `report.go` plus
  realm/idp/scope/monitors files - Go reimplementation operating on a realm export (partial-export JSON) or a live
  admin-token fetch.
- `cmd/audit.go`, `cmd/configtemplate.go`, `cmd/download.go`, `cmd/review.go`, `docs/KCWARDEN.md` - CLI parity
  (download, audit, review, generate-config-template, stdin/stdout, CSV/JSON/console, exit 42).

Adjustments made to this spec after seeing that design:

1. **IDs**: every auditor is registered as module ID `kcw-<kebab-case-class>` (see `internal/kcwarden/registry.go`).
   Rule headings and `clients.json` IDs in this deliverable now use those IDs; the earlier `core-client-*` proposal is
   kept in each JSON rule's `integration_note`. Watch the kebab implementation on acronym runs: e.g.
   `ClientAuthenticationViaMTLSOrJWTRecommended` -> `kcw-client-authentication-via-mtlsor-jwtrecommended` and
   `ClientShouldNotUseWildcardRedirectURI` -> `kcw-client-should-not-use-wildcard-redirect-uri`.
2. **Carrier**: there is no single `core-client-config-audit` module; each auditor is its own module and the realm export
   is fetched once and shared. The carrier-module recommendation in §7.1 is superseded by that design.
3. **Config**: the integration implements kcwarden-compatible YAML (`auditors: - auditor: <Class> allowed: [...]`,
   `ignore_disabled_clients`) as described in §3.2/§3.4, so the matching-quirk guidance there still applies.

Verification notes for the lead (this task changed no code):

- `docs/KCWARDEN.md` summary says "31 client, 12 realm, 9 IDP, 1 scope" but the repo contains **30 client auditors and
  13 realm auditors** (53 total is correct; the per-section lists and `internal/kcwarden/registry.go` are correct).
  Suggest fixing the split in the summary table.
- **License/attribution nuance**: kcwarden is Apache-2.0 (verified). Several `LONG_DESCRIPTION` strings in
  `internal/kcwarden/clients.go` are reproduced verbatim from upstream, while `docs/KCWARDEN.md` states "No upstream
  code is linked or copied into the binary". Strings are not code, but Apache-2.0 section 4 still asks redistributions to
  retain the copyright/license notices. Recommend an explicit attribution entry (NOTICE/THIRD_PARTY_LICENSES or a
  provenance section naming iteratec/kcwarden, Apache-2.0) or rephrasing the long descriptions. No GPL/copyleft issue
  exists for the rest of keyclohack.
- **Spot-check of the risky parity layer**: `kcClientURLSplit`/`kcClientURLHostname` in
  `internal/kcwarden/helpers.go` faithfully reimplement the Python `urlsplit` behaviours this spec relies on (C0/space
  lstrip, tab/CR/LF removal, RFC-3986 scheme charset, `//` netloc, fragment/query split, lowercase scheme+host,
  userinfo/brackets/port stripping, scoped-IPv6 zone handling). The wildcard predicates match section 6
  (global vs domain wildcard split, trailing-`*` requirement, scheme-less branch). No discrepancy found in the
  reviewed portions.
- The class names in `kcwarden_class` are the stable mapping key if IDs are ever regenerated.
