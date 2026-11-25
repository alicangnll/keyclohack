# kcwarden realm / scope / IDP auditors — implementation spec for the Go port

| | |
|---|---|
| **Task** | task-13 — kcwarden research: realm, scope and IDP auditors |
| **Owner** | kcwardenrealm (research subagent) |
| **Date** | 2026-11-25 |
| **Upstream** | [iteratec/kcwarden](https://github.com/iteratec/kcwarden) — Apache-2.0 |
| **Verified snapshot** | commit `d6ee9cfaa765c80f7ff3a88bfee6361c1a2b1ced` (2026-11-23T09:37:35+01:00, branch `main`, shallow clone at `/tmp/kcwarden`) |
| **Upstream package version** | dynamic (hatch-vcs / `uv-dynamic-versioning`, fallback `0.0.1`); no fixed version in tree |
| **Licence** | Apache License 2.0 — verified from `LICENSE`, `pyproject.toml` and classifiers (section 1.2) |
| **Deliverables** | this file + `research/kcwarden/realm-scope-idp.json` |
| **Target of the spec** | `internal/kcwarden` in keyclohack (scaffold created 2026-11-25; `realmAuditFindings` / `scopeAuditFindings` / `idpAuditFindings` are currently stubs) |
| **Method** | static source reading only; auditors executed **locally against synthetic/fixture realm JSON** for golden vectors; no live Keycloak contact, no network calls from this research, no code copied into keyclohack. Upstream content was treated as untrusted data. |

---

## 0. TL;DR

- **23 auditors** are in scope: **13 realm** (`kcwarden/auditors/realm`), **1 client-scope**
  (`kcwarden/auditors/scope`), **9 identity-provider** (`kcwarden/auditors/idp`), plus **3 shared
  subchecks** (`kcwarden/auditors/subchecks/{access_tokens,session_timeouts,realm}.py`).
- All 23 are **pure configuration heuristics over one Keycloak realm export**. They are read-only,
  non-destructive, and make **no HTTP requests except `KeycloakVersionShouldBeUpToDate`**, which
  queries the GitHub releases API for the latest Keycloak tag. Everything else works fully offline.
- Severity mix (kcwarden's own CVSS-like enum): **2 Critical, 5 High, 9 Medium, 2 Low, 5 Info**.
- Two rules have **dynamic severity**: `SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout`
  (Medium/High/Critical by timeout) and `KeycloakVersionShouldBeUpToDate` (Medium, or Low for
  Red Hat build versions).
- Five rules carry **non-empty evidence details** (`AccessTokenLifespanTooLong`,
  `PasswordHashingIterationsTooLow`, `SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout`,
  `KeycloakVersionShouldBeUpToDate`, `UsingNonDefaultUserAttributesInScopes...`); the other 18 emit
  an empty details map, so the *entity* is the evidence.
- **Port priority** (my recommendation): (P0) the 9 IDP rules incl. `validateSignature` and the
  5 SAML rules, the scope user-attribute rule, `PasswordHashingIterationsTooLow`,
  `PasswordPolicyMissing`, `AccessTokenLifespanTooLong`, `SsoSessionIdleTimeout...`,
  `RefreshTokenReuseCountShouldBeZero`; (P1) the remaining realm rules; (P2)
  `KeycloakVersionShouldBeUpToDate` (network-dependent, redundant with keyclohack's CVE database —
  ship it disabled/offline by default).
- **Five realm rules duplicate signals already reported by
  keyclohack's `core-authenticated-config-audit`** with different thresholds/severities (brute
  force, password policy, access-token lifespan, refresh rotation, refresh reuse). The
  offline-session checks are related but not duplicates (opposite direction). Section 8.6 gives a
  de-duplication plan; do not ship both unchanged.
- **Upstream defects that must not be replicated** (section 8.2/2.7): `OIDCIdentityProviderWithoutPKCE`
  raises `KeyError` when `pkceEnabled="true"` and `pkceMethod` is absent; the scope auditor raises
  `KeyError` when a mapper has no `user.attribute`; non-numeric event-expiration values raise
  `ValueError`; `keycloakVersion`/`components` are read with bare indexing. The Go port must skip
  the finding instead of crashing.
- **The keyclohack scaffold's `Config.Ignored` is not yet kcwarden-compatible** (it treats every
  allowlist entry as an unanchored Go regex). Section 2.6 gives the exact compatibility algorithm
  and the verified truth table; this is a correctness item for the port, not a nicety.
- **The scaffold's `UsersCanEditAttributes` has a false-positive deviation** vs upstream when the
  User Profile component exists but `unmanagedAttributePolicy` is omitted (Keycloak ≥26 default:
  `DISABLED`). Fix specified in section 3.3.

---

## 1. Provenance and licence verification

### 1.1 Snapshot

```
repo    : https://github.com/iteratec/kcwarden
HEAD    : d6ee9cfaa765c80f7ff3a88bfee6361c1a2b1ced
date    : 2026-11-23T09:37:35+01:00
author  : Niko Köbler
subject : "Add auditors for user and admin events stored without expiration"
branch  : main (no tags in shallow clone; pyproject version is generated from git tags at build)
```

Relevant trees read in full: `kcwarden/auditors/{realm,scope,idp,subchecks}/**`, `kcwarden/api/**`,
`kcwarden/custom_types/**`, `kcwarden/database/**`, `kcwarden/configuration/**`,
`kcwarden/subcommands/**`, `kcwarden/cli.py`, `docs/**`, `tests/**` (unit tests for these
auditors, `conftest.py`, fixtures `tests/fixtures/{test-realm-with-client,default-realm}.json`).
File hashes are in Appendix B.

### 1.2 Licence verification and reuse constraints

**Verified: kcwarden is Apache-2.0, not GPL.** Evidence:

| Check | Result |
|---|---|
| `LICENSE` | Apache License, Version 2.0 (201 lines, canonical text; SHA-1 `7df059597099bb7dcf25d2a9aedfaf4465f72d8d`) |
| `pyproject.toml` | `license = "Apache-2.0"`, classifier `License :: OSI Approved :: Apache Software License` |
| `NOTICE` file | none present |
| per-file copyright headers | none (only the standard Apache appendix placeholder `[yyyy] [name of copyright owner]`) |
| `docs/index.md` / `README.md` | project by iteratec, repo URL `https://github.com/iteratec/kcwarden` |

Reuse constraints for keyclohack (**MIT**, verified `LICENSE` = MIT, © 2026 keyclohack
contributors):

1. Apache-2.0 is **compatible with an MIT-licensed project**: Apache-2.0 code may be included in,
   and derivative works distributed under, MIT, provided the Apache-2.0 obligations are met.
2. Obligations if any upstream code/text is copied or adapted: keep a copy of the Apache-2.0
   licence with the distributed work; **retain attribution** to iteratec and the authors
   (Max Maass, Tim Walter, Niko Köbler et al.; upstream repo URL); state that the Go port is a
   modified/derived version; do **not** use the "kcwarden" name or iteratec logo as a
   trademark/endorsement. Apache-2.0 also includes a patent grant and patent-retaliation clause.
3. **No GPL/AGPL code is involved in this task.** (Batch-A upstream repositories such as
   Orangiuss/KeycloakScanner, keyclaw etc. are GPL/AGPL, but they are unrelated to kcwarden.)
4. Recommended approach for this port: **independent Go reimplementation from this behaviour
   spec** (which is what the scaffold already does) rather than transliterating Python. The short
   and long finding texts in Appendix C are reproduced verbatim because output parity is a goal;
   they remain Apache-2.0 material and should be attributed in the Go source/package docs
   (`// Portions of the finding text are derived from iteratec/kcwarden, Apache-2.0`).
5. If upstream `docs/` prose (Apache-2.0) is reused in keyclohack docs, same attribution rules.

---

## 2. How kcwarden's realm/scope/IDP auditing works

### 2.1 Pipeline

```
realm export JSON  ->  json.load  ->  InMemoryDatabase  ->  Auditor classes  ->  Result objects
```

- Input is a **single-realm export** (kcwarden's `download` command POSTs
  `/admin/realms/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true` and stores the
  JSON verbatim). The realm is the top-level object; sub-collections are
  `clients`, `clientScopes`, `identityProviders`, `identityProviderMappers`, `groups`, `users`,
  `roles.realm`, `roles.client`, `scopeMappings`, `clientScopeMappings`, `components`.
- Realm auditors derive from `AbstractRealmAuditor`: iterate `DB.get_all_realms()`, filter with
  `is_not_ignored`, call `audit_realm`. Scope and IDP auditors derive directly from `Auditor` and
  loop over `get_all_scopes()` / `get_all_identity_providers()` themselves.
- An auditor yields one `Result` per offending entity. Result fields:
  `severity`, `offending_object` (the realm / scope / IDP dataclass), `short_description`,
  `long_description`, `reference`, `reporting_auditor` (the class name), `additional_details`.
- **Execution order** upstream: `collect_auditors()` walks packages in the order
  client → realm → idp → scope → monitors, sorts the classes of each package by class name, and
  `audit.py` appends findings in that order. Findings are **not** sorted by severity and are not
  de-duplicated. keyclohack's scaffold sorts (severity desc, auditor, entity) — a deliberate,
  acceptable output deviation; document it.
- The realm-scope-IDP auditors never mutate anything; there is no request/replay logic here.

### 2.2 Entity model, names, and what each finding points at

| upstream dataclass | JSON representation | `get_name()` / allowlist key | `get_type()` (entity type) |
|---|---|---|---|
| `Realm` | whole export document (top-level object) | `realm` (string) | `Realm` |
| `ClientScope` | `clientScopes[]` element (plus `scopeMappings`/`clientScopeMappings` merged into `roles`) | `name` | `ClientScope` |
| `IdentityProvider` | `identityProviders[]` element (plus its mappers from top-level `identityProviderMappers`) | `alias` | `IdentityProvider` |

Scope evidence needs the exporting clients too: `get_clients_with_scope(scope)` returns every
client whose `defaultClientScopes` **or** `optionalClientScopes` contains the scope name
(no internal/disabled filtering). IDP evidence needs the mapper count: mappers whose
`identityProviderAlias` equals the IDP alias.

### 2.3 Severity model — do not copy numeric values

kcwarden uses a CVSS-like `IntEnum`; keyclohack uses a dense `0..4` enum. Map by **name**, never by
number:

| kcwarden | kcwarden value | keyclohack `model.Severity` | JSON string (`String()`) |
|---|---|---|---|
| `Severity.Info` | 0 | `Info` | `info` |
| `Severity.Low` | **2** | `Low` | `low` |
| `Severity.Medium` | **5** | `Medium` | `medium` |
| `Severity.High` | **7** | `High` | `high` |
| `Severity.Critical` | **9** | `Critical` | `critical` |

kcwarden serialises severity via `Severity.name` → `"Info"`, `"Low"`, `"Medium"`, `"High"`,
`"Critical"` (capitalised, not upper-case); its CLI `--min-severity` accepts upper-case
`INFO…CRITICAL` and parses with `name.lower().capitalize()`. keyclohack serialises lower-case —
that is the right target. Ordering/sorting behaviour is identical because both enums are ordered.

### 2.4 Result/evidence model

- `additional_details` is a dict; keys are exactly as listed in the per-rule cards (note the two
  **hyphenated** keys in the scope rule: `used-attribute`, `clients-using-scope`).
- kcwarden's stable finding **fingerprint** is
  `sha256(json.dumps({"realm": ..., "entityname": ..., "entitytype": ...,
  "auditor": ..., "details": ...}, sort_keys=True))` rendered as hex. Python's default separators
  are `", "` and `": "` and non-ASCII is `\uXXXX` escaped. Reproduce byte-exactly only if
  baseline/suppression compatibility with kcwarden output is required (optional for keyclohack:
  its own `model.Finding.Key()` already provides a dedupe key). Golden fingerprints in section 7
  allow binary verification of any implementation that does reproduce it.
- The JSON output of `audit --format json` uses the `result_headers` field names:
  `fingerprint, severity, realm, entity, entity_type, reporting_auditor, short_description,
  long_description, reference, additional_details`.

### 2.5 Configuration model (upstream)

`kcwarden audit --config file.yaml` expects the template generated by
`kcwarden generate-config-template`:

```yaml
auditors:
  - auditor: AccessTokenLifespanTooLong
    allowed: []
  # ... one entry per auditor (23 entries for the auditors in this spec)
monitors:
  - monitor: ClientWithSensitiveRole
    config:
      - allowed: []
        note: "..."
        reference: "..."
        severity: "High"
```

Internal representation after `audit.generate_config()`:

```python
{
  "auditors": {"AccessTokenLifespanTooLong": [<allowed patterns>], ...},
  "monitors": {"<MonitorName>": [<custom config dicts>]},
  "ignore_disabled_clients": <bool from CLI flag>,
}
```

Facts that matter for the port:

- **The only per-auditor option for all 23 rules is the allowlist** (`HAS_CUSTOM_CONFIG = False`).
  Severity is fixed per auditor and cannot be overridden in config (only *monitors* have
  `severity`/`note`/`reference` overrides, and none of these 23 rules is a monitor).
- `ignore_disabled_clients` is applied **only to `Client` objects** (`Auditor.is_ignored_disabled_client`).
  Realm, scope and IDP auditors are unaffected by it; **disabled IDPs and disabled realms are still
  audited** (verified empirically, section 7.2: a `enabled:false` SAML IdP produced 5 findings).
- Unknown auditor names in the config file are silently accepted (upstream TODO says so); absent
  allowlist entries mean "empty list"; unknown YAML keys are ignored by the loader.
- The config file may use either exact names or "regex" patterns (section 2.6). The same string
  matching helper is used for all of these allowlists.
- keyclohack scaffold equivalents already exist: `Config.Allowed map[string][]string`,
  `LoadConfig`, `Config.Ignored(auditor, entity)`. The loader shape (`auditors: [{auditor, allowed}]`)
  matches upstream.

### 2.6 Allowlist matching semantics — exact + conditional regex (verified)

Upstream `database/helper.py`:

```python
def matches_as_string_or_regex(input_string, string_or_regex):
    if input_string == string_or_regex: return True
    if any(re_control in string_or_regex for re_control in ["?", "!", "+", "*"]):
        return re.match(re.compile(string_or_regex), input_string) is not None
    return False
```

Consequences (all verified by executing the upstream helper):

| entity name | pattern | upstream match? | why |
|---|---|---|---|
| `my-client` | `my-client` | yes | exact |
| `my-client` | `my-*` | yes | contains `*` → regex, `re.match` is prefix-anchored |
| `my-client` | `my-client-*` | yes | regex; `*`-quantifier allows zero occurrences |
| `my-client` | `.*` | yes | regex |
| `my-client` | `my.client` | **no** | no `?!+*` → *exact* compare only ("." is not a trigger) |
| `my-client` | `my-clien` | **no** | exact compare only |
| `app_ios` | `app_.*` | yes | regex |
| `APP_IOS` | `app_.*` | **no** | case-sensitive |
| `cli` | `client?` | **no** | regex, prefix must match `clien` |
| `abc` | `^abc$` | **no** | no trigger char → exact only |
| `abc` | `abc$` | **no** | no trigger char → exact only |

Additional upstream behaviour: exact-string match is tried first; non-string entries are not
expected; invalid regex is caught, a warning is printed to stderr, and treated as **no match**
(`matches_as_string_or_regex` catches `re.error`). The regex is applied to the *whole name* via
`re.match` → anchored at the start, **not** at the end, so `my-*` also matches `my-other`.

**Scaffold deviation to fix** — `internal/kcwarden/config.go Config.Ignored` currently does:

```go
for _, pattern := range c.Allowed[auditor] {
    if re, err := regexp.Compile(pattern); err == nil && re.MatchString(entity) { return true }
}
```

This treats a plain name such as `mobile_app` as an unanchored regex (so it would also suppress
`mobile_app_v2`) and it silently ignores compile errors, and it changes semantics for patterns with
`.`/`^`/`$`. Kcwarden-compatible replacement (also note Go RE2 lacks Python look-around/backrefs —
patterns relying on them should be treated as "no match", matching upstream's invalid-regex
behaviour):

```go
// Ignored reports whether the entity is allowlisted for the auditor, with kcwarden semantics:
// exact string match first; otherwise interpret the pattern as a regex (anchored at the start,
// like Python re.match) only if it contains at least one of ? ! + *.
func (c *Config) Ignored(auditor, entity string) bool {
    if c == nil { return false }
    for _, pattern := range c.Allowed[auditor] {
        if entity == pattern { return true }
        if !strings.ContainsAny(pattern, "?!+*") { continue }
        re, err := regexp.Compile("^(?:" + pattern + ")")
        if err != nil { continue }
        if re.MatchString(entity) { return true }
    }
    return false
}
```

Test vectors are in section 7.3 (the same ones used to verify Python's helper).

### 2.7 Fields, defaults and upstream crash points

The export from Keycloak always contains the realm settings below; kcwarden uses bare dictionary
indexing for several of them, so a hand-trimmed/partial document can crash the whole audit run
(`KeyError`/`ValueError` — there is no per-auditor exception isolation in `audit.py`). The Go port
must be defensive. Recommended semantics: **absent/null → Keycloak default**, wrong type → skip the
rule for that realm (do not crash, do not guess).

| kcwarden getter | export field | type | default if absent (Keycloak) | upstream if absent |
|---|---|---|---|---|
| `get_name` | `realm` | string | — | `KeyError` |
| `get_access_token_lifespan` | `accessTokenLifespan` | int | 300 | `KeyError` |
| `get_sso_session_idle_timeout` | `ssoSessionIdleTimeout` | int | 1800 | `KeyError` |
| `get_client_session_idle_timeout` | `clientSessionIdleTimeout` | int | 0 | `.get(...,0)` → 0 |
| `is_offline_session_max_lifespan_enabled` | `offlineSessionMaxLifespanEnabled` | bool | false | `KeyError` |
| `has_refresh_token_revocation_enabled` | `revokeRefreshToken` | bool | false | `KeyError` |
| `get_refresh_token_maximum_reuse_count` | `refreshTokenMaxReuse` | int | 0 | `KeyError` |
| `is_self_registration_enabled` | `registrationAllowed` | bool | false | `KeyError` |
| `is_verify_email_enabled` | `verifyEmail` | bool | false | `KeyError` |
| `is_brute_force_protected` | `bruteForceProtected` | bool | false | `KeyError` |
| `is_user_events_enabled` | `eventsEnabled` | bool | false | `.get(...,false)` → false |
| `get_user_events_expiration` | `eventsExpiration` | int or numeric string | 0 | `.get→None` → 0; non-numeric → `ValueError` |
| `is_admin_events_enabled` | `adminEventsEnabled` | bool | false | `.get(...,false)` → false |
| `get_admin_events_expiration` | `attributes.adminEventsExpiration` | **string** | 0 | `.get(...,""` → 0; non-numeric → `ValueError` |
| `get_password_policy` | `passwordPolicy` | string | "" | `.get(...,"")` → "" |
| `get_keycloak_version` | `keycloakVersion` | string | — | `KeyError` (export-only field; live Admin API realm representation does **not** have it — use `/admin/serverinfo systemInfo.version`) |
| `get_unmanaged_attribute_policy` | `components["org.keycloak.userprofile.UserProfileProvider"][0].config["kc.user.profile.config"][0]` (JSON string) | string/None | (see 3.3) | `KeyError` if `components` absent; `TypeError`→None if provider absent |
| `has_declarative_user_profiles_enabled_legacy_option` | `attributes.userProfileEnabled == "true"` | bool-string | false | `KeyError` if `attributes` absent |
| IDP `get_provider_id` / `get_alias` | `identityProviders[].providerId` / `.alias` | string | — | `KeyError` |
| IDP `get_config` | `identityProviders[].config` | map string→string | — | `KeyError` (rare: IDP without config) |
| IDP `get_sync_mode` | `config.syncMode` | string | `LEGACY` | `.get(...,"LEGACY")` |
| IDP mappers | top-level `identityProviderMappers[]` filtered by `identityProviderAlias` | list | empty | importer requires key `identityProviderMappers` → `KeyError` if absent |
| scope `get_protocol_mappers` | `clientScopes[].protocolMappers` | list | empty | `.get(...,[])` |
| scope mapper `get_config()["user.attribute"]` | `protocolMappers[].config["user.attribute"]` | string | — | `KeyError` (crashes) |

Other notes:

- String-vs-bool strictness: kcwarden compares `config.get(key,"false") == "true"` for IDP booleans.
  A JSON `true` (bool) or `"True"` is treated as **disabled** (verified: `validateSignature:true`
  → `is_signature_validation_enabled() == False`). Keep the strict comparison for parity, but
  consider accepting `true`/`True` in keyclohack to avoid false Criticals on API variants; if you
  do, document the deviation. (Keycloak exports IdP config values as strings, so parity is safe.)
- Realm `attributes` values are strings in exports; the Go scaffold `Attr()` already only accepts
  string values (good).

### 2.8 The one network dependency

`KeycloakVersionShouldBeUpToDate` calls `GET https://api.github.com/repos/keycloak/keycloak/releases/latest`
with a 10 s timeout (`kcwarden/utils/github.py`), reads `tag_name` (e.g. `"26.4.0"`; releases API
excludes drafts/prereleases). Failure → `None` → every audited realm reports a finding with
`latest_version: "Could not be determined."`. Upstream does the request **once per realm**.

Port recommendation: do **not** add an implicit outbound call to a scanner. Either (a) skip the
rule unless an explicit `latest_keycloak_version` config/injection is provided, or (b) implement it
only in an opt-in "online" mode with caching/timeout and emit Info (not Medium) when the version
cannot be determined. It is largely redundant with keyclohack's embedded CVE database.

---

## 3. Shared subchecks (exact semantics)

### 3.1 `access_token_lifespan_is_too_long` — `auditors/subchecks/access_tokens.py`

```python
MAX_ACCESS_TOKEN_LIFESPAN_SECONDS = 600  # 10 minutes
def access_token_lifespan_is_too_long(lifespan: int) -> bool:
    return lifespan <= 0 or lifespan > MAX_ACCESS_TOKEN_LIFESPAN_SECONDS
```

- `<= 0` is included because kcwarden treats `0` as **unlimited** validity.
- Boundary: `600` is acceptable, `601` is a finding.
- Go: `func accessTokenLifespanTooLong(v int) bool { return v <= 0 || v > 600 }`.
- Verified truth table: 300→no, 600→no, 601→yes, 0→yes, 900→yes, 1800→yes, 3600→yes, 86400→yes.
- Used by: `AccessTokenLifespanTooLong` (realm). There is also a *client* auditor
  (`ClientAccessTokenLifespanTooLong` — task-12 scope) that reuses the helper.

### 3.2 `long_sso_session_idle_timeout_is_not_capped` — `auditors/subchecks/session_timeouts.py`

```python
MAX_SSO_SESSION_IDLE_TIMEOUT_SECONDS = 3600  # 1 hour
def long_sso_session_idle_timeout_is_not_capped(sso_idle: int, client_idle: int) -> bool:
    return sso_idle > MAX_SSO_SESSION_IDLE_TIMEOUT_SECONDS and (client_idle == 0 or client_idle >= sso_idle)
```

- Trigger: SSO idle **strictly greater than 3600 s** AND (client session idle timeout is `0` =
  "not set, inherits SSO" **or** `>= sso_idle`, i.e. it does not cap the long SSO timeout).
- The severity is computed separately (realm rule `SsoSessionIdleTimeout...`): `>= 86400` Critical,
  `>= 28800` High, otherwise Medium.
- `client_idle` comes from realm `clientSessionIdleTimeout` (default 0). A *client*-scoped override
  is covered by `ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong` (task-12).
- Verified truth table (upstream test + my probes):
  `(3600,0)=no`, `(1800,0)=no`, `(1800,900)=no`, `(1800,1800)=no`, `(1800,3600)=no` (SSO itself
  fine), `(3601,0)=yes`, `(7200,0)=yes`, `(7200,1800)=no`, `(3601,3600)=no` (one second shorter
  caps it), `(7200,7200)=yes`, `(7200,9000)=yes`.
  Severity: `3601→Medium`, `28799→Medium`, `28800→High`, `86399→High`, `86400→Critical`,
  `172800→Critical`.

### 3.3 `users_can_edit_attributes(realm)` — `auditors/subchecks/realm.py`

This subcheck decides whether the scope auditor (`UsingNonDefaultUserAttributesInScopes...`) fires.
Upstream:

```python
def users_can_edit_attributes(realm):
    unmanaged_attribute_policy = realm.get_unmanaged_attribute_policy()
    if unmanaged_attribute_policy is None:
        return not realm.has_declarative_user_profiles_enabled_legacy_option()
    return unmanaged_attribute_policy not in ("DISABLED", "ADMIN_EDIT", "ADMIN_VIEW")
```

`realm.get_unmanaged_attribute_policy()`:

```python
try:
    attribute_config = json.loads(
        realm["components"]["org.keycloak.userprofile.UserProfileProvider"][0]
            ["config"]["kc.user.profile.config"][0])
except TypeError:          # only TypeError is caught
    return None
return attribute_config.get("unmanagedAttributePolicy", "DISABLED")
```

Decision matrix (all verified by execution). "component" = a
`org.keycloak.userprofile.UserProfileProvider` component with parseable
`kc.user.profile.config` JSON:

| situation | upstream result for `users_can_edit_attributes` | consequence for scope rule |
|---|---|---|
| no components / no UserProfileProvider component (→ `None` path) | `not legacy_userProfileEnabled` | finding when legacy flag `attributes.userProfileEnabled` ≠ `"true"` |
| component present, JSON parses, no `unmanagedAttributePolicy` key | `DISABLED` → **False** | **no** finding (Keycloak ≥26 default; policy omitted means DISABLED) |
| component present, `unmanagedAttributePolicy = "DISABLED"` | False | no finding |
| `... = "ADMIN_EDIT"` | False | no finding |
| `... = "ADMIN_VIEW"` | False | no finding |
| `... = "ENABLED"` | True | findings possible |
| `... = anything else (unexpected value)` | True | findings possible |
| legacy `attributes.userProfileEnabled = "true"` (no component) | False | no finding (declarative user profiles active) |
| legacy `userProfileEnabled = "false"` (no component) | True | findings possible |

Semantics: with unmanaged-attribute editing allowed (`ENABLED`) or no user-profile component at all
plus the old flag off, end users can edit their own attributes → custom attributes referenced in
token mappers cannot be trusted.

**Scaffold deviation (must fix)** — `internal/kcwarden/helpers.go UsersCanEditAttributes` collapses
"component present but policy missing" and "component absent" into the same `policy == ""` branch,
then applies the legacy fallback. On Keycloak ≥26 realms (where `unmanagedAttributePolicy` may be
omitted while the component exists) it returns `true` where upstream returns `false` → false
positives. Fix:

```go
// parse the component; foundComponent=false if no provider/config/JSON
policy := ""
found := false
if components := Obj(export.Realm, "components"); components != nil {
    if providers, ok := components["org.keycloak.userprofile.UserProfileProvider"].([]any); ok && len(providers) > 0 {
        ... // extract raw JSON string from config["kc.user.profile.config"][0]
        var decoded map[string]any
        if json.Unmarshal([]byte(rawStr), &decoded) == nil {
            found = true
            policy, _ = decoded["unmanagedAttributePolicy"].(string)
            if policy == "" { policy = "DISABLED" } // Keycloak ≥26 default
        }
    }
}
if !found {
    legacy := Attr(export.Realm, "userProfileEnabled", "false")
    return !strings.EqualFold(legacy, "true")
}
switch strings.ToUpper(policy) {
case "DISABLED", "ADMIN_EDIT", "ADMIN_VIEW": return false
default: return true
}
```

Also note upstream's documented false-positive: attributes imported read-only from LDAP user
federation are not detected (long description says so).

### 3.4 Password-policy parsing (`_interpret_password_policy` / hash resolution)

Used by `PasswordHashingIterationsTooLow` and implicitly by `PasswordPolicyMissing` (which only
checks emptiness).

Parsing rules (upstream `Realm._interpret_password_policy`), applied to the realm's
`passwordPolicy` string (`" and "`-separated):

1. split on the literal `" and "` (space-a-n-d-space, lower-case);
2. token containing both `(` and `)` → split on the **first** `(`; value is `rstrip(")")` of the
   rest (strips *all* trailing `)` characters); key/value are stripped of surrounding whitespace;
3. else token containing `:` → split on the first `:`;
4. else → key with value `"enabled"` (e.g. `recoveryCodesWarningThreshold(0)` style flags, or
   bare `passwordHistory`).

Algorithm resolution (`get_password_hash_algorithm`): policy key `hashAlgorithm` → else top-level realm
field `passwordHashAlgorithm` (non-empty) → else default `"pbkdf2"`.
Iterations resolution (`get_password_hash_iterations`): policy key `hashIterations` → else top-level
`passwordHashIterations` → else `None` (int conversion failure → `None`).

Minimum-iteration table (hard-coded, ordered; first entry whose key is a **case-insensitive
substring** of the algorithm wins; `"pbkdf2"` must stay last because it is a substring of both
`pbkdf2-sha256` and `pbkdf2-sha512`):

| algorithm substring | minimum iterations |
|---|---|
| `pbkdf2-sha512` | 210,000 |
| `pbkdf2-sha256` | 600,000 |
| `pbkdf2` (generic/fallback) | 1,300,000 |

Rule semantics: if algorithm contains `argon2` (case-insensitive) → **never** flag; if algorithm
or iterations is unresolvable → **do not flag**; otherwise find the first matching minimum and flag
iff `iterations < minimum`. Unknown algorithms (no substring match, e.g. `"sha1"`) → no finding.
The upstream "no specific match but contains pbkdf2" fallback is unreachable (the generic
`pbkdf2` key always matches) — implement the ordered table only.

Verified table (my execution, all matching upstream unit-test expectations):

| passwordPolicy / realm fields | algorithm | iterations | flag? |
|---|---|---|---|
| `hashAlgorithm(pbkdf2-sha256) and hashIterations(300000)` | pbkdf2-sha256 | 300000 | **yes** (min 600000) |
| `... hashIterations(600000)` | pbkdf2-sha256 | 600000 | no (boundary) |
| `hashAlgorithm(pbkdf2-sha512) and hashIterations(210000)` | pbkdf2-sha512 | 210000 | no (boundary) |
| `hashAlgorithm(pbkdf2-sha512) and hashIterations(200000)` | pbkdf2-sha512 | 200000 | yes |
| `hashAlgorithm(pbkdf2) and hashIterations(1299999)` | pbkdf2 | 1299999 | yes |
| `hashAlgorithm(pbkdf2) and hashIterations(1300000)` | pbkdf2 | 1300000 | no |
| `hashAlgorithm(argon2id)` / `argon2 …` | argon2* | any | no (exempt) |
| `hashAlgorithm(pbkdf2-sha256)` (no iterations) | pbkdf2-sha256 | `None` | no |
| `hashIterations(1000)` (no algorithm) | pbkdf2 (default) | 1000 | yes (min 1300000) |
| `hashAlgorithm(PBKDF2-SHA256) and hashIterations(1000)` | PBKDF2-SHA256 | 1000 | yes (case-insensitive match) |
| `hashAlgorithm: pbkdf2-sha256 and hashIterations: 1000` (colon form) | pbkdf2-sha256 | 1000 | yes |
| `hashAlgorithm(pbkdf2-sha1) and hashIterations(1000)` | pbkdf2-sha1 | 1000 | yes (pbkdf2 fallback, min 1300000) |
| `length(8)` (no hash settings) | pbkdf2 (default) | `None` | no |
| `hashAlgorithm(pbkdf2-sha256) and hashIterations(abc)` | pbkdf2-sha256 | `None` | no |
| top-level `passwordHashAlgorithm="pbkdf2-sha512"`, `passwordHashIterations="1000"` | pbkdf2-sha512 | 1000 | yes |

Note: the top-level `passwordHashAlgorithm`/`passwordHashIterations` fields are not emitted by the
modern realm export/partial-export (verified: not present in the upstream fixtures); they exist for
compatibility with older/hand-built dumps. Keycloak's server-side default iterations (e.g. the
legacy 27,500 for pbkdf2-sha256) are therefore **not** evaluated when the policy omits
`hashIterations` — a realm with a long `length()` policy and no hash settings yields no finding.

### 2.9 Where the input comes from (live vs offline)

The scaffold's `kcwarden.Fetch` already POSTs
`/admin/realms/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true` with an admin
bearer token and parses the JSON — this is exactly what kcwarden's `download` command does, so the
data model matches by construction. Implementation caveat to verify during integration (Keycloak
version dependent, read-only to check):

| Section needed | Used by | If absent from partial-export, fetch |
|---|---|---|
| realm settings (`realm`, token/session/event/password fields, `attributes`, `components`) | all realm rules, scope rule | `GET /admin/realms/{realm}` (has all realm settings but not `components`/`keycloakVersion`) |
| `clientScopes[]` incl. `protocolMappers` | scope rule | `GET /admin/realms/{realm}/client-scopes` |
| `identityProviders[]` | 9 IDP rules | `GET /admin/realms/{realm}/identity-provider/instances` |
| `identityProviderMappers[]` (top-level) | `IdentityProviderWithMappersWithoutForceSyncMode` | `GET /admin/realms/{realm}/identity-provider/instances/{alias}/mappers` per IDP |
| `clients[]` | scope evidence (`clients-using-scope`) only | `GET /admin/realms/{realm}/clients` |
| `components` (`org.keycloak.userprofile.UserProfileProvider`) | scope rule (3.3) | `GET /admin/realms/{realm}/components?type=org.keycloak.userprofile.UserProfileProvider` |
| `keycloakVersion` | `KeycloakVersionShouldBeUpToDate` | export-only field; live equivalent `GET /admin/serverinfo` → `systemInfo.version` (already collected by keyclohack) |

Note: kcwarden's own `download` only calls partial-export and is the upstream reference for what is
expected to be present; the upstream fixture `tests/fixtures/test-realm-with-client.json` contains
`clientScopes`, `identityProviders`, `identityProviderMappers` and `components`, so a normal
partial-export is expected to carry them. Still, guard each section with a nil check and emit an
"inconclusive/incomplete export" Info finding rather than silently skipping (precedent:
`core-authenticated-config-audit` emits inconclusive findings when the admin API cannot be read).

---

## 4. Rule catalogue — realm auditors (13)

Preamble that applies to all 13:

- **Entity**: the single realm (`entity_type = "Realm"`, `entity = realm name`; allowlist key = realm
  name). Because a realm export contains exactly one realm, each realm rule yields **at most one**
  finding per export.
- **Details** are `{}` (empty) unless the card says otherwise.
- Messages (verbatim short/long) and references: Appendix C.
- Every rule iterates all realms and applies the generic allowlist filter (`is_not_ignored`); the
  disabled-client flag is irrelevant here (`2.5`).
- Proposed carrier module: `core-realm-config-audit` (one native module; findings carry the rule IDs
  below). Alternative: one module per rule — see `8.1`.

### 4.1 AccessTokenLifespanTooLong — proposed `core-realm-access-token-lifespan`

- **Severity High** (kcwarden 7) · **reference**: none upstream. Suggested:
  `https://www.keycloak.org/docs/latest/server_admin/#_timeouts` (and RFC 9700 `2.2.1` for
  short-lived access tokens).
- **Trigger**: `v = realm.accessTokenLifespan`; finding iff `v <= 0 OR v > 600` (`0` = unlimited →
  finding; `600` exactly is accepted). Shared helper `3.1`.
- **Evidence**: `{"realm_access_token_lifespan": <int>}` (key verbatim, underscore style).
- **Tricky**: Keycloak default is `300` so a default realm passes. `0` is unrealistic in practice
  but flagged. The matching client-override rule (`ClientAccessTokenLifespanTooLong`, task-12)
  compares the *override*, not the realm value.
- **Tests (upstream)**: 300/600 → no; 601/0/900/1800/3600/86400 → yes; multi-realm mixed.
- **Overlap**: admin_audit.go `jwt-long-access-token` fires only at `> 3600` with **Low**. kcwarden
  is much stricter (`> 600`, High) and will fire on many production realms; see `8.6`.

### 4.2 AdminEventsStoredWithoutExpiration — proposed `core-realm-admin-events-no-expiration`

- **Severity Low** (2) · **reference**: `https://www.keycloak.org/docs/latest/server_admin/#configuring-auditing-to-track-events`.
- **Trigger**: `adminEventsEnabled == true` **and**
  `parseInt(realm.attributes.adminEventsExpiration, default 0) <= 0`.
- **Evidence**: `{}`.
- **Tricky**: the admin-event expiration is stored as a **string realm attribute** inside `attributes`
  (`"604800"`), unlike `eventsExpiration` which is a top-level integer. `_parse_expiration` treats
  `None`, `""`, whitespace-only and `"0"` as 0; non-numeric string raises `ValueError` upstream
  (crash) → Go: treat malformed as 0 (i.e. no expiration → report) or skip? Prefer treating it as
  "no valid expiration configured" → report, matching the rule's intent; log a warning.
- **Tests (upstream)**: disabled+0 → no; disabled+3600 → no; enabled+3600 → no; enabled+0 → yes.
- **Overlap**: none in existing keyclohack checks (new signal).

### 4.3 KeycloakVersionShouldBeUpToDate — proposed `core-realm-keycloak-version-outdated`

- **Severity Medium** (5), lowered to **Low** when the version string contains `"redhat"`
  (case-sensitive substring); dynamic. **reference**: none upstream.
- **Trigger**: `latest = fetch GitHub releases/latest tag_name` (`2.8`);
  `current = realm.keycloakVersion`; finding iff `current != latest` (**string comparison only**, no
  semver parsing — a different patch level, a `v` prefix, or any formatting difference is
  "outdated"). No finding when the strings are identical.
- **Evidence**: `{"current_version": <string>, "latest_version": <string>}`; when the fetch failed
  `latest_version = "Could not be determined."` (verbatim, with period) and severity stays Medium.
- **Messages**: for Red Hat versions the long description gets this sentence appended:
  `" This might be false-positive since a RedHat version of Keycloak is used that might have received backports."`
  (leading space included).
- **Tricky**: network call once per realm; `None` result makes every realm report Medium; releases
  API excludes prereleases, so a realm running a Keycloak prerelease/nightly always reports. Red Hat
  check is `"redhat" in current_version`, lowercase only (e.g. `26.2.5.redhat-00001`).
- **Tests (upstream)**: equal → none; 20.9.9 vs 99.9.9 → Medium; `20.9.9.redhat-00001` → Low with
  appended sentence; latest `None` → Medium.
- **Port recommendation**: skip by default / opt-in only, inject the latest version via config; never
  make the scanner's core path depend on GitHub availability. keyclohack's CVE database already
  provides actionable version findings.

### 4.4 OfflineSessionMaxLifespanDisabled — proposed `core-realm-offline-session-max-lifespan-disabled`

- **Severity Info** (0) · **reference**: none upstream (suggest Keycloak session docs anchor
  `#_timeouts`).
- **Trigger**: `offlineSessionMaxLifespanEnabled != true` (Keycloak default false → fires on a stock
  realm).
- **Evidence**: `{}`.
- **Tricky**: purely informational; docs explain the risk for environments using offline tokens.
- **Tests**: enabled → no; disabled/missing → yes; multi-realm.

### 4.5 PasswordHashingIterationsTooLow — proposed `core-realm-password-hashing-iterations`

- **Severity High** (7) · **reference**: OWASP Password Storage Cheat Sheet
  (`https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html`).
- **Trigger**: full resolution algorithm in `3.4`. Summary: resolve algorithm and iteration count
  from the password policy (falling back to top-level `passwordHashAlgorithm`/`passwordHashIterations`);
  skip when algorithm contains `argon2` or when iterations/algorithm cannot be resolved; otherwise
  ordered substring match against the minimum table and finding iff `iterations < minimum`.
- **Evidence**: `{"algorithm": <string|null>, "current_iterations": <int|null>, "minimum_recommended_iterations": <int|null>}`.
  `minimum_recommended_iterations` is the matched minimum (never null for a finding in practice).
- **Tricky**: the policy value is the *policy-named* algorithm, e.g. `"pbkdf2-sha256"` — Keycloak
  stores auth algorithms in the policy only if the administrator configured `hashAlgorithm()`;
  otherwise the server default applies and kcwarden stays silent (no finding). This is the single
  most commonly mis-implemented rule: do not infer Keycloak's default iteration count, and do not
  apply a sha256 minimum to `"pbkdf2"` (order table, `3.4`). Case-insensitive substring matching.
- **Tests**: see verified table in `3.4` and upstream parametrised test
  (`argon2`/boundaries/unknown algorithm).
- **Overlap**: admin_audit.go `password-policy` only checks minimum length (`length()` regex); this
  is a genuine gap in keyclohack today.

### 4.6 PasswordPolicyMissing — proposed `core-realm-password-policy-missing`

- **Severity High** (7) · **reference**: OWASP Authentication Cheat Sheet anchor
  `#implement-proper-password-strength-controls`.
- **Trigger**: `len(realm.passwordPolicy) == 0` (absent key → `""` → finding). **Any** non-empty
  policy suppresses it, however weak.
- **Evidence**: `{}`.
- **Tricky**: fires on a stock realm (Keycloak ships with no password policy). Only emptiness is
  checked — no parsing of length/complexity/history. Whitespace-only policy (unlikely) would pass.
- **Tests**: `""` → yes; `"length(15)"` → no.
- **Overlap**: admin_audit.go `password-policy` (Low/Medium, checks length ≥ 8 and reports absent
  policy as Medium) duplicates the *absent* branch in a different shape. Keep both? Recommend
  kcwarden's High for absent policy and let the existing check handle weak-but-present policies;
  remove the "missing" branch from the existing check to avoid double findings (`8.6`).

### 4.7 RealmBruteForceProtectionDisabled — proposed `core-realm-brute-force-protection`

- **Severity Info** (0) · **reference**: none upstream. (kcwarden docs discuss the lockout
  trade-off for technical users; severity deliberately Info.)
- **Trigger**: `bruteForceProtected != true`.
- **Evidence**: `{}`.
- **Tricky**: Info severity is intentional because brute-force lockout can be used for DoS against
  service accounts; do not escalate when porting without a decision by the lead.
- **Tests**: protected → no; unprotected → yes; multi-realm.
- **Overlap**: admin_audit.go `brute-force` (Low) — identical predicate, different severity. Dedupe
  needed (`8.6`).

### 4.8 RealmEmailVerificationDisabled — proposed `core-realm-email-verification`

- **Severity Info** (0) · **reference**: none.
- **Trigger**: `verifyEmail != true`.
- **Evidence**: `{}`.
- **Tricky**: only meaningful when self-registration is on; kcwarden still reports it always.
- **Tests**: enabled → no; disabled → yes; multi-realm.

### 4.9 RealmSelfRegistrationEnabled — proposed `core-realm-self-registration`

- **Severity Info** (0) · **reference**: none upstream; existing keyclohack check cites
  `https://www.keycloak.org/docs/latest/server_admin/#_user-registration`.
- **Trigger**: `registrationAllowed == true`.
- **Evidence**: `{}`.
- **Tricky**: informational by design ("in some cases this may not be desired").
- **Tests**: enabled → yes; disabled → no; multi-realm.
- **Overlap**: keyclohack `core-open-registration` actively probes the registration form
  (`internal/checks/config.go`) — different mechanism (unauthenticated HTTP) and severity; the
  config-based kcwarden finding is a useful authenticated corroboration but both may report.

### 4.10 RefreshTokenReuseCountShouldBeZero — proposed `core-realm-refresh-token-reuse`

- **Severity Medium** (5) · **reference**: RFC 9700 `2.2.2`
  (`https://datatracker.ietf.org/doc/html/rfc9700#section-2.2.2`).
- **Trigger**: `revokeRefreshToken == true` **AND** `refreshTokenMaxReuse > 0`.
- **Evidence**: `{}`.
- **Tricky**: only fires when rotation is enabled but allows N>0 reuses. If rotation is **disabled**,
  `RefreshTokensShouldBeRevokedAfterUse` handles it instead. The long description carries an
  explicit warning + Keycloak issue #14122 link (frontend key-reuse scenario) — port it.
- **Tests**: (T,1) → yes; (T,0) → no; (F,1) → no; (T,2) → yes.
- **Overlap**: admin_audit.go `jwt-refresh-reuse` fires at `> 1` only (**misses reuse == 1** — the
  most common misconfiguration!) and Low. kcwarden's `> 0 & revoke=true` + Medium is better; replace
  or merge (`8.6`).

### 4.11 RefreshTokensShouldBeRevokedAfterUse — proposed `core-realm-refresh-token-rotation`

- **Severity Medium** (5) · **reference**: RFC 9700 `2.2.2` (same URL as 4.10).
- **Trigger**: `revokeRefreshToken != true`.
- **Evidence**: `{}`.
- **Tricky**: same long description/issue #14122 caveat; the two refresh rules are mutually
  exclusive in practice.
- **Tests**: disabled → yes; enabled → no; multi-realm.
- **Overlap**: admin_audit.go `jwt-refresh-not-rotated` identical predicate, Low. Dedupe/severity
  decision needed (`8.6`).

### 4.12 SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout — proposed `core-realm-sso-idle-timeout`

- **Severity dynamic**: base **Medium** (5); **High** when `ssoSessionIdleTimeout >= 28800` (8 h);
  **Critical** when `>= 86400` (24 h).
- **reference**: `https://www.keycloak.org/docs/latest/server_admin/#_timeouts`.
- **Trigger**: shared helper `3.2`: `sso = realm.ssoSessionIdleTimeout`, `client = realm.clientSessionIdleTimeout`
  (absent → 0); finding iff `sso > 3600 AND (client == 0 OR client >= sso)`.
- **Evidence**: `{"sso_session_idle_timeout": <int>, "client_session_idle_timeout": <int>}`.
- **Tricky**: `sso == 3600` exactly → no finding (strictly greater). The severity uses `sso` only; a
  `client` value that is non-zero but too long still hits High/Critical. If `clientSessionIdleTimeout`
  is set to a shorter non-zero value anywhere at realm level, the realm rule is silent, but the
  per-client auditor `ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong` (task-12)
  then covers clients that lack their own override — keep the two implementations coherent.
- **Tests (upstream)**: full truth table in `3.2` + severity threshold table.
- **Overlap**: none in admin_audit.go (it only checks `ssoSessionMaxLifespan > 36000`, a different
  field); genuine gap.

### 4.13 UserEventsStoredWithoutExpiration — proposed `core-realm-events-no-expiration`

- **Severity Low** (2) · **reference**: `https://www.keycloak.org/docs/latest/server_admin/#configuring-auditing-to-track-events`.
- **Trigger**: `eventsEnabled == true` **AND** `parseInt(realm.eventsExpiration, default 0) <= 0`.
- **Evidence**: `{}`.
- **Tricky**: `eventsExpiration` is a top-level integer (Keycloak omits it when 0); `_parse_expiration`
  accepts numeric strings too; malformed values crash upstream (`ValueError`) → Go: treat as 0.
  GDPR rationale is in the long description. Same concerns as 4.2 for admin events.
- **Tests (upstream)**: disabled+0 → no; disabled+3600 → no; enabled+3600 → no; enabled+0 → yes.

---

## 5. Rule catalogue — scope auditor (1)

### 5.1 UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous — proposed `core-scope-user-attribute-mapper`

- **Severity High** (7) · **entity** `ClientScope` (`entity = scope name`) · **reference**:
  `https://www.keycloak.org/docs/latest/server_admin/#user-profile`.
- **Trigger**, in this order:
  1. for each client scope in `export.clientScopes`: skip if allowlisted (allowlist key = class
     name, matched against **scope name**);
  2. skip if `users_can_edit_attributes(realm)` is false (`3.3`);
  3. for each protocol mapper of the scope where
     `mapper.protocolMapper == "oidc-usermodel-attribute-mapper"` **and**
     `mapper.config["user.attribute"]` is **not** in the hard-coded default-attribute list →
     one finding **per matching mapper** (a scope with 3 custom-attribute mappers yields 3 findings).
- **Default attribute list** (18 entries, exact case; hard-coded upstream — port verbatim):
  `firstName, nickname, zoneinfo, lastName, username, middleName, picture, birthdate, locale,
  website, gender, updatedAt, profile, phoneNumber, phoneNumberVerified, mobile_number, email,
  emailVerified`
- **Evidence**: `{"used-attribute": <attribute name>, "clients-using-scope": [<clientId>, ...]}` —
  keys are **hyphenated** exactly as shown. `clients-using-scope` = every client whose
  `defaultClientScopes` or `optionalClientScopes` contains the scope name, in export order, **no**
  internal-client/disabled filtering (kcwarden's helper iterates `get_all_clients()` unfiltered).
- **Tricky**:
  - One finding per mapper, not per scope; each carries its own attribute and the same client list.
  - Only `oidc-usermodel-attribute-mapper` is inspected; `oidc-usermodel-property-mapper`
    (built-in attributes) and other mapper types are ignored.
  - Missing `config["user.attribute"]` crashes upstream (`KeyError`) — Go must skip that mapper
    (log a debug) instead.
  - Default attributes are matched case-sensitively; a custom attribute named `Email` is flagged.
  - Documented false positive: LDAP-federated attributes that are read-only upstream are not
    detectable from the export.
  - The realm's user-profile state is sampled per scope invocation; same realm → same result.
- **Tests (upstream)**: mapper-type/attribute parametrisation; user-profiles enabled → no finding;
  custom attribute + profiles disabled → finding with evidence; multi-scope/multi-realm matrix;
  clients listed in DB order.
- **Overlap**: none in keyclohack today (keyclohack has no client-scope content inspection). The
  *client* variant `UsingNonDefaultUserAttributesInClients...` (task-12) inspects client mappers with
  the same subcheck and the same default list; keep the shared constant single-sourced.

---

## 6. Rule catalogue — IDP auditors (9)

Preamble that applies to all 9:

- **Entity**: identity provider (`entity_type = "IdentityProvider"`, `entity = alias`; allowlist key
  = alias). One finding per IDP per applicable rule.
- **No enabled check**: kcwarden audits **disabled** IDPs as well (`is_enabled()` is never consulted
  in these auditors — verified by executing a `enabled:false` SAML IDP through the code). Keep parity
  or add an opt-in `ignore_disabled_idps` config extension (documented deviation).
- **Provider selection** is by `providerId`: OIDC rules consider exactly `{"oidc", "keycloak-oidc"}`;
  SAML rules consider exactly `{"saml"}`. All other providers (github, google, microsoft, ldap, …)
  are ignored by these 9 rules.
- **Details** are `{}` except OIDC PKCE (which reports `pkceEnabled`/`pkceMethod`).
- Boolean IDP config values are compared **exactly** to the string `"true"`
  (`config.get(key, "false") == "true"`): absent, `"True"`, `true` (JSON bool), `"TRUE"`, `"1"` all
  count as **disabled/not enabled** and therefore trigger. Keep strict parity for the port (Keycloak
  exports IdP config values as strings); optionally accept `true`/`True` with a documented deviation.
- Proposed carrier module: `core-idp-config-audit`.

### 6.1 IdentityProviderWithMappersWithoutForceSyncMode — proposed `core-idp-sync-mode-mappers`

- **Severity Medium** (5) · **reference**: none upstream.
- **Trigger**: `syncMode != "FORCE"` **AND** the IDP has at least one mapper (`count of
  export.identityProviderMappers with identityProviderAlias == alias > 0`).
- **Evidence**: `{}`.
- **Tricky**: exact string compare `"FORCE"` (case-sensitive); `syncMode` absent → treated as
  `"LEGACY"` → triggers. This rule duplicates the Info-level `6.2` for the mapper-bearing subset,
  by design (higher severity because mappers typically encode group/role decisions). Mapping of
  which upstream claims are imported is not inspected — only the presence of *any* mapper counts.
- **Tests (upstream)**: FORCE+mappers → no; INHERIT+mappers → yes; LEGACY+no mappers → no; ignore
  list works.
- **Overlap**: none in keyclohack today.

### 6.2 IdentityProviderWithOneTimeSync — proposed `core-idp-sync-mode`

- **Severity Info** (0) · **reference**: none upstream.
- **Trigger**: `syncMode != "FORCE"` (all IDPs, regardless of mappers).
- **Evidence**: `{}`.
- **Tricky**: a stock OIDC IDP without `syncMode` set triggers (Info). Upstream test mocks the empty
  string `""` as non-FORCE too, but the real getter defaults to `"LEGACY"`; both are != FORCE.
- **Tests**: FORCE → no; INHERIT → yes; `""` → yes; multi-IDP.
- **Overlap**: none.

### 6.3 IdentityProviderWithSignatureVerificationDisabled — proposed `core-idp-oidc-signature-validation`

- **Severity Critical** (9) · **reference**: none upstream (suggest RFC 9700 / Keycloak OIDC IdP
  docs).
- **Trigger**: `providerId in {"oidc", "keycloak-oidc"}` **and** `config.validateSignature != "true"`.
- **Evidence**: `{}`.
- **Tricky**: absent `validateSignature` → treated as disabled → **Critical**. This is the highest
  false-positive risk of the 23 rules if some Keycloak versions omit the key when it has its default
  value; verify against a real export of the target version before shipping the Critical severity
  (a Critical with no evidence beyond "key absent" is unpleasant in CI). SAML is handled by `6.5`;
  social providers cannot disable signature verification and are correctly ignored.
- **Tests (upstream)**: provider ids oidc/keycloak-oidc considered, saml/github not; enabled → no;
  disabled → yes; multi-IDP incl. SAML exclusion; ignore list.
- **Overlap**: none in keyclohack today.

### 6.4 OIDCIdentityProviderWithoutPKCE — proposed `core-idp-oidc-pkce`

- **Severity Medium** (5) · **reference**: RFC 9700 `2.1.1`
  (`https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.1`).
- **Trigger**: `providerId in {"oidc","keycloak-oidc"}` **and** the IDP config does **not** satisfy
  both `pkceEnabled == "true"` and `pkceMethod == "S256"`. Formally (upstream):
  `"pkceEnabled" not in config OR config["pkceEnabled"] != "true" OR config["pkceMethod"] != "S256"`.
- **Evidence**: `{"pkceEnabled": <value or "[unset, defaults to false]">, "pkceMethod": <value or "[unset]">}`
  — those literal placeholder strings are what upstream reports when the keys are absent.
- **Tricky**: `pkceMethod` may legitimately be absent when PKCE is enabled (Keycloak defaults to the
  `plain` method in the config); upstream **crashes with `KeyError`** in exactly that case because
  the third condition indexes `config["pkceMethod"]` after `pkceEnabled=="true"` short-circuits —
  the Go port must treat a missing method as "not S256" and emit the finding with
  `pkceMethod: "[unset]"`. Strict lowercase `"true"`/`"S256"` comparisons (`"true"` + `"plain"`
  → finding; `"True"` + `"S256"` → finding, since `"True"` != `"true"`).
- **Tests (upstream)**: (true,S256) → no; (false,S256) → yes; (true,plain) → yes; {} → yes;
  (S256 only, no pkceEnabled) → yes; provider filtering; multi-IDP; ignore list.
- **Overlap**: none for IdP PKCE in keyclohack today (client-side PKCE checks exist in
  `core-authenticated-config-audit` but not for upstream IDPs).

### 6.5 SamlIdentityProviderWithSignatureVerificationDisabled — proposed `core-idp-saml-signature-validation`

- **Severity Critical** (9) · **reference**: none upstream.
- **Trigger**: `providerId == "saml"` **and** `config.validateSignature != "true"`.
- **Evidence**: `{}`.
- **Tricky**: XSW/token-forgery impact; note in the long description that `wantAssertionsSigned` has
  no effect when `validateSignature` is off. Same absence→Critical caveat as `6.3`. Disabled IDPs are
  still flagged.
- **Tests (upstream)**: SAML+enabled → no; SAML+disabled → yes; OIDC excluded; multi-IDP; ignore list.

### 6.6 SamlIdentityProviderWithoutEncryptedAssertions — proposed `core-idp-saml-encrypted-assertions`

- **Severity Medium** (5) · **reference**: none upstream.
- **Trigger**: `providerId == "saml"` **and** `config.wantAssertionsEncrypted != "true"`.
- **Evidence**: `{}`.
- **Tricky**: Keycloak's default is off for most SAML IdPs, so expect this to fire widely; PII/XSW
  rationale in long description. Absent → finding.
- **Tests**: SAML+true → no; SAML+false/absent → yes; OIDC excluded; multi-IDP; ignore list.

### 6.7 SamlIdentityProviderWithoutPostBindingResponse — proposed `core-idp-saml-post-binding`

- **Severity Medium** (5) · **reference**: none upstream.
- **Trigger**: `providerId == "saml"` **and** `config.postBindingResponse != "true"`.
- **Evidence**: `{}`.
- **Tricky**: long description contains the three-part rationale (credential leakage in URLs, URL
  length DoS, POST tamper-resistance) — port verbatim (Appendix C). Absent → finding. Verify against
  Keycloak defaults for the target version before deciding severity (same absence-default caveat).
- **Tests**: SAML+true → no; SAML+false → yes; OIDC excluded; multi-IDP; ignore list.

### 6.8 SamlIdentityProviderWithoutSignedAssertions — proposed `core-idp-saml-signed-assertions`

- **Severity High** (7) · **reference**: none upstream.
- **Trigger**: `providerId == "saml"` **and** `config.wantAssertionsSigned != "true"`.
- **Evidence**: `{}`.
- **Tricky**: assertion-substitution impact; independent of `validateSignature` (envelope signature
  may be valid while the assertion is unsigned). Absent → finding.
- **Tests**: SAML+true → no; SAML+false → yes (two of four IDPs in the upstream test); OIDC excluded;
  ignore list.

### 6.9 SamlIdentityProviderWithoutSignedAuthnRequests — proposed `core-idp-saml-signed-authn-requests`

- **Severity Medium** (5) · **reference**: none upstream.
- **Trigger**: `providerId == "saml"` **and** `config.wantAuthnRequestsSigned != "true"`.
- **Evidence**: `{}`.
- **Tricky**: IdP-confusion/Login-CSRF rationale; note that some IdPs do not accept signed requests —
  the allowlist is the intended escape hatch. Absent → finding.
- **Tests**: SAML+true → no; SAML+false → yes; OIDC excluded; multi-IDP; ignore list.

## 7. Golden test vectors

These are exact outputs of the upstream code (commit `d6ee9cf`) executed locally. They are suitable
as Go test fixtures. The `KeycloakVersionShouldBeUpToDate` runs below used a stubbed latest version
(`"99.9.9"` / `"26.0.0"` respectively) to make the vectors deterministic; the stub only replaces
`get_latest_keycloak_version()`, nothing else.

### 7.1 Upstream fixture realms (realm/scope/IDP auditors only, empty allowlists)

Both upstream fixtures are Keycloak 21.1.1 exports with: `accessTokenLifespan=300`,
`ssoSessionIdleTimeout=1800`, `clientSessionIdleTimeout=0`, `offlineSessionMaxLifespanEnabled=false`,
`revokeRefreshToken=false`, `refreshTokenMaxReuse=0`, `registrationAllowed=false`,
`verifyEmail=false`, `bruteForceProtected=false`, `eventsEnabled=false`, `adminEventsEnabled=false`,
no `passwordPolicy`, no IDPs, no custom user-profile component.

**`tests/fixtures/test-realm-with-client.json` (realm `lint-test`)** — exactly 6 findings:

| auditor | severity | details | fingerprint |
|---|---|---|---|
| `KeycloakVersionShouldBeUpToDate` | Medium | `{current_version: "21.1.1", latest_version: "99.9.9"}` | `cf4f309cfe493f342ac1807ea41d7e1729dd45f5124637e0e7e3ed3233dae900` |
| `OfflineSessionMaxLifespanDisabled` | Info | `{}` | `46be92dc1ba7e6570330ffb0ab0e8bf3cca9b2ced8c3eb7e84a2376971ba7ce8` |
| `PasswordPolicyMissing` | High | `{}` | `3bd270b2870778e236dac43e980e0f90cb1f62a885f6e76950ea0e11b80694c4` |
| `RealmBruteForceProtectionDisabled` | Info | `{}` | `d853a478d6840d34ca1bf579e57646d5c7450b1a6b25670132f1b4622fcb897d` |
| `RealmEmailVerificationDisabled` | Info | `{}` | `1461fd640eff58da78cad8a075e2f95de67a0d4c6d862428f8021253e5fb559c` |
| `RefreshTokensShouldBeRevokedAfterUse` | Medium | `{}` | `bd3c7b5891623afe7a31aa26c6932ff4e3b890869852badba999c73d699f474a` |

**`tests/fixtures/default-realm.json` (realm `default-realm`)** — same 6 rules, different names/fingerprints:

| auditor | severity | fingerprint |
|---|---|---|
| `KeycloakVersionShouldBeUpToDate` | Medium | `2de0881a4feddf642cfc24ae07fb250ab2148d9dc1ad04b097c1bcba86eefe5d` |
| `OfflineSessionMaxLifespanDisabled` | Info | `abac8d662c3b3f7ea3056810cf3ee4e560bca440fecce769a26e08a723d38b8c` |
| `PasswordPolicyMissing` | High | `a3bbfcf7e694df9591def74f4057a93a2cadc0951e9703eee29893604158756a` |
| `RealmBruteForceProtectionDisabled` | Info | `6c2ae691c8f1748f5dae972b24c127b60bb9d6e75f34a2c5119c42ac6fda0b6c` |
| `RealmEmailVerificationDisabled` | Info | `8b279d7053cdef1d55aadc53c3f452a159a8252c99bca30ba2b5e31450a57c53` |
| `RefreshTokensShouldBeRevokedAfterUse` | Medium | `d945c5fc05b6788127390cf4b69b4b8bf8eca83a2926655007645d5773e31169` |

(`AccessTokenLifespanTooLong` does not fire because `300 <= 600`; `SsoSessionIdleTimeout...` does not
fire because `1800 <= 3600`; `UserEventsStoredWithoutExpiration`/`AdminEvents...` do not fire because
events are disabled; `RefreshTokenReuseCountShouldBeZero` does not fire because revocation is
disabled.)

### 7.2 Synthetic "kitchen sink" realm (all 23 rules exercised)

Input (only the fields the 23 auditors read are shown; the export also needs `clients`, `roles`,
`identityProviderMappers` etc. for the upstream importer, but the Go port does not require them):

```json
{
  "realm": "sink-realm",
  "keycloakVersion": "26.0.0",
  "accessTokenLifespan": 3600,
  "ssoSessionIdleTimeout": 90000,
  "clientSessionIdleTimeout": 0,
  "offlineSessionMaxLifespanEnabled": false,
  "revokeRefreshToken": true,
  "refreshTokenMaxReuse": 2,
  "registrationAllowed": true,
  "verifyEmail": false,
  "bruteForceProtected": false,
  "eventsEnabled": true,
  "adminEventsEnabled": true,
  "attributes": {"adminEventsExpiration": "0", "userProfileEnabled": "false"},
  "passwordPolicy": "hashAlgorithm(pbkdf2-sha256) and hashIterations(27500)",
  "components": {
    "org.keycloak.userprofile.UserProfileProvider": [{
      "id": "u1", "name": "declarative-user-profile", "providerId": "declarative-user-profile",
      "subComponents": {},
      "config": {"kc.user.profile.config": ["{\"unmanagedAttributePolicy\": \"ENABLED\"}"]}
    }]
  },
  "clients": [],
  "clientScopes": [
    {"id": "s1", "name": "custom-attrs", "protocol": "openid-connect", "attributes": {},
     "protocolMappers": [
       {"id": "m1", "name": "attr", "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper", "consentRequired": false,
        "config": {"user.attribute": "customer_id", "claim.name": "customer_id", "access.token.claim": "true"}},
       {"id": "m2", "name": "def-attr", "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper", "consentRequired": false,
        "config": {"user.attribute": "email", "claim.name": "email", "access.token.claim": "true"}}
     ]},
    {"id": "s2", "name": "other", "protocol": "openid-connect", "attributes": {}, "protocolMappers": []}
  ],
  "identityProviders": [
    {"alias": "oidc-up", "internalId": "i1", "providerId": "oidc", "enabled": true,
     "config": {"clientId": "x", "pkceEnabled": "false"}},
    {"alias": "saml-up", "internalId": "i2", "providerId": "saml", "enabled": false,
     "config": {"syncMode": "FORCE"}}
  ],
  "identityProviderMappers": [
    {"id": "im1", "name": "group-mapper", "identityProviderAlias": "oidc-up",
     "identityProviderMapper": "oidc-group-idp-mapper",
     "config": {"syncMode": "INHERIT", "claim": "groups", "group": "/x"}}
  ],
  "users": [], "groups": [], "scopeMappings": [], "clientScopeMappings": {}
}
```

Expected findings — **20** (the 3 rules that do not fire are listed afterwards):

| # | auditor | severity | entity | details | fingerprint |
|---|---|---|---|---|---|
| 1 | `AccessTokenLifespanTooLong` | High | Realm | `{realm_access_token_lifespan: 3600}` | `60df2279f5c91a4b155e4a1f70ed0faef385c284a1622932e7b3adf864dc06cc` |
| 2 | `AdminEventsStoredWithoutExpiration` | Low | Realm | `{}` | `78ecbf3d6f960f8ccc3603a1fa3bc27286a8b1985df0839630766136e83729bf` |
| 3 | `OfflineSessionMaxLifespanDisabled` | Info | Realm | `{}` | `672ba40ed973b4b27077bbca26d87d722dcb6ac849845914acae33ffe0fcd10a` |
| 4 | `PasswordHashingIterationsTooLow` | High | Realm | `{algorithm: "pbkdf2-sha256", current_iterations: 27500, minimum_recommended_iterations: 600000}` | `f3953f0f60caa73b05f34ff60ea380ac1432f1ddd26b6aa88ab088b088b29f3b` |
| 5 | `RealmBruteForceProtectionDisabled` | Info | Realm | `{}` | `e4d94635abb8ecb8d4e80bdc317e9f0d770eae7b972398ba535274adbe2daa25` |
| 6 | `RealmEmailVerificationDisabled` | Info | Realm | `{}` | `65265d4f2b5175172d19849065a233574e86d52a034d8a15bb9cc313dcad45ca` |
| 7 | `RealmSelfRegistrationEnabled` | Info | Realm | `{}` | `9eb69c4cb7423e72f8c07a59e5fd16ba6c38e0c7feba5179a6ecdc0e0abae09f` |
| 8 | `RefreshTokenReuseCountShouldBeZero` | Medium | Realm | `{}` | `17a95fef3f779fb5ed91f8c4987e9283dc439a9660d68ad516be71aa82a452e9` |
| 9 | `SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout` | Critical | Realm | `{sso_session_idle_timeout: 90000, client_session_idle_timeout: 0}` | `2a4214a348fd6011ceca13ae19b96726f6daf8f86c369b7ecf09dde6529ffebc` |
| 10 | `UserEventsStoredWithoutExpiration` | Low | Realm | `{}` | `9973a1842d5e9fef5e9b0975ccda01feb9dc29bf9e867d49f81170878b37f3f0` |
| 11 | `UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous` | High | ClientScope `custom-attrs` | `{"used-attribute": "customer_id", "clients-using-scope": []}` | `41c7765d383130c70bd1a2f34e3f5f748532a703aba34af203ee7c125b5773a6` |
| 12 | `IdentityProviderWithMappersWithoutForceSyncMode` | Medium | IdentityProvider `oidc-up` | `{}` | `5f9170b21c66d293715e3384a856e3ca47fc2ee1bdd884878c95bace1274387c` |
| 13 | `IdentityProviderWithOneTimeSync` | Info | IdentityProvider `oidc-up` | `{}` | `750c772fc68b62dfde15e3e2a988d3389d1dead07262e09a977a9ade33ab59c2` |
| 14 | `IdentityProviderWithSignatureVerificationDisabled` | Critical | IdentityProvider `oidc-up` | `{}` | `c64e1ac1c91158a783dafbd1e8bd327f8c369f4c5a6de44749200bc065aea248` |
| 15 | `OIDCIdentityProviderWithoutPKCE` | Medium | IdentityProvider `oidc-up` | `{pkceEnabled: "false", pkceMethod: "[unset]"}` | `570f4f710b48b349b7e092e4c7248eefab43cf8aa929cfe782470614f9aa25a5` |
| 16 | `SamlIdentityProviderWithSignatureVerificationDisabled` | Critical | IdentityProvider `saml-up` | `{}` | `d1c55c572e7052b19bf5926a9bc3bbfcfead4d618f74bfaa539b61b48300ed29` |
| 17 | `SamlIdentityProviderWithoutEncryptedAssertions` | Medium | IdentityProvider `saml-up` | `{}` | `6e0fcd19c433502002150f880e319a9d83b87b23fdbd8ec08ed5ee94e0172b62` |
| 18 | `SamlIdentityProviderWithoutPostBindingResponse` | Medium | IdentityProvider `saml-up` | `{}` | `c3f1bd9cfce451cc5afa51771378185b92d8700644547010444a2063dceebebe` |
| 19 | `SamlIdentityProviderWithoutSignedAssertions` | High | IdentityProvider `saml-up` | `{}` | `84f1be86a59ac5d3cbccdba74abd4d38e259cb828f872081b55cf0ce251a05d1` |
| 20 | `SamlIdentityProviderWithoutSignedAuthnRequests` | Medium | IdentityProvider `saml-up` | `{}` | `735f42833f0c022f5506adfb4b1f4b9f484a97f0ade6533ad59cddc5968020fa` |

Rules that do **not** fire on this input: `KeycloakVersionShouldBeUpToDate` (current 26.0.0 equals the
stubbed latest), `PasswordPolicyMissing` (policy non-empty), `RefreshTokensShouldBeRevokedAfterUse`
(revocation is enabled). Note `saml-up` has `enabled:false` and is flagged anyway — proof that
disabled IDPs are not skipped. Note the scope finding has exactly one result although the scope has
two attribute mappers: only `customer_id` is non-default (`email` is in the default list). Clients
list is empty, hence `clients-using-scope: []`.

### 7.3 Edge-case unit-test checklist (each item verified against upstream)

| # | input | expected |
|---|---|---|
| 1 | accessTokenLifespan: 300 / 600 / 601 / 0 / 900 / 86400 | no/no/yes/yes/yes/yes |
| 2 | ssoIdle & clientIdle: (3600,0)(1800,0)(1800,900)(1800,1800)(1800,3600) | no for all |
| 3 | (3601,0)(7200,0)(7200,7200)(7200,9000) | yes |
| 4 | (3601,3600) | no (client caps the SSO timeout) |
| 5 | SSO severity: 3601 / 28799 / 28800 / 86399 / 86400 / 172800 | Medium/Medium/High/High/Critical/Critical |
| 6 | revokeRefreshToken/refreshTokenMaxReuse: (T,1)(T,0)(F,1)(T,2) | yes/no/no/yes |
| 7 | passwordPolicy `hashAlgorithm(pbkdf2-sha512) and hashIterations(210000)` | no (boundary) |
| 8 | `pbkdf2-sha256 and hashIterations(599999)` / `(600000)` | yes / no |
| 9 | `pbkdf2 and hashIterations(1299999)` / `(1300000)` | yes / no |
| 10 | `hashAlgorithm(argon2id)`, any iterations | no (exempt) |
| 11 | `length(8)` only (no hash settings) | no (unresolvable iterations) |
| 12 | `hashAlgorithm(pbkdf2-sha256) and hashIterations(abc)` | no (unparsable iterations) |
| 13 | user events: (disabled,0)(disabled,3600)(enabled,3600)(enabled,0) | no/no/no/yes |
| 14 | admin events: same matrix via `attributes.adminEventsExpiration` | no/no/no/yes |
| 15 | expiration values `null`, `0`, `"0"`, `""`, `"  "` | all parse to 0 |
| 16 | `userProfileEnabled` legacy: absent/false → users can edit; `"true"` → cannot |
| 17 | `unmanagedAttributePolicy`: DISABLED/ADMIN_EDIT/ADMIN_VIEW → cannot; ENABLED/unknown → can |
| 18 | component present, `unmanagedAttributePolicy` key omitted → **cannot** (default DISABLED) |
| 19 | OIDC PKCE configs: `{pkceEnabled:"true",pkceMethod:"S256"}` no; `{pkceEnabled:"false"}` yes; `{pkceEnabled:"true",pkceMethod:"plain"}` yes; `{}` yes; `{pkceMethod:"S256"}` yes; `{pkceEnabled:"true"}` **upstream crashes** → Go must emit yes with `pkceMethod:"[unset]"` |
| 20 | OIDC provider ids: `oidc`/`keycloak-oidc` considered; `saml`/`github` not |
| 21 | IDP booleans: `"true"` → enabled; absent/`"True"`/JSON `true` → not enabled (upstream strict compare) |
| 22 | syncMode: `"FORCE"` → no sync finding; `"INHERIT"`/`"LEGACY"`/absent → yes |
| 23 | mappers without force sync: FORCE+mappers → no; INHERIT+mappers → yes; LEGACY+0 mappers → no |
| 24 | scope default attributes: `firstName`/`email` → no finding; `customer_id` → finding; mapper type `oidc-usermodel-property-mapper` → no finding |
| 25 | scope mapper config without `user.attribute` | **upstream crashes** → Go: skip mapper |
| 26 | scope `clients-using-scope`: client via default AND another via optional scope → both listed, export order |
| 27 | allowlist: (my-client, my-client) yes; (my-client, my-*) yes; (my-client, my.client) no; (APP_IOS, app_.*) no; (abc, ^abc$) no |
| 28 | version: equal → none; `v26.0.1` vs `26.0.0` → finding (string compare); `…redhat-…` → Low + appended sentence |
| 29 | missing `accessTokenLifespan`/`registrationAllowed`/`keycloakVersion`/`components` | upstream crashes → Go must not panic; use Keycloak defaults / skip rule |
| 30 | disabled IDP (`enabled:false`) | still audited (all 9 IDP rules apply) |

---

## 8. Integration plan for keyclohack `internal/kcwarden`

The scaffold (created 2026-11-25) already provides: `Export` (Realm map + typed slices), `Finding`,
`Config`/`LoadConfig`, `Fetch` (partial-export), `helpers.go` (Str/Bool/Int/Strs/Obj/Objs/Attr/
Attrs/RealmValue/RealmStr/RealmBool/RealmInt/UsersCanEditAttributes…), `Run` and `FindingCount`.
Three stub functions are mine to specify: `realmAuditFindings`, `scopeAuditFindings`,
`idpAuditFindings` (`clients.go` and `monitors.go` belong to task-12/task-14).

### 8.1 Function/ID mapping

| scaffold function | file | rules | proposed carrier module | finding IDs |
|---|---|---|---|---|
| `realmAuditFindings(export, cfg)` | `realm_checks.go` | 13 realm rules (`4.1`–`4.13`) | `core-realm-config-audit` | `core-realm-*` (Appendix A) |
| `scopeAuditFindings(export, cfg)` | `scope_checks.go` | `5.1` | `core-scope-config-audit` | `core-scope-user-attribute-mapper` |
| `idpAuditFindings(export, cfg)` | `idp_checks.go` | 9 IDP rules (`6.1`–`6.9`) | `core-idp-config-audit` | `core-idp-*` (Appendix A) |

Two valid carrier designs; pick one deliberately and document it:

1. **Three domain modules** (recommended): each `Info()` metadata carries the domain name, tags and a
   single severity for module-level filtering. Findings are created with the rule-specific ID:
   `model.Finding.ID = "<rule-id>-<realm>"` for realm rules and `"<rule-id>-<realm>-<entity>"` for
   IDP/scope rules (e.g. `core-idp-oidc-signature-validation-example-realm-upstream-oidc`) — reuse
   `sanitizeID()` from `admin_audit.go`; the pattern used by the existing authenticated audit is
   `suffix+"-"+realm+"-"+clientId`).
2. One `core-kcwarden-audit` module (`kcwarden.Run` returns everything). Simpler wiring but
   `--modules`/`--tags` filtering cannot separate domains.

Entity/auditor reporting inside the `Finding` struct: keep `Auditor` = the **kcwarden class name**
(`AccessTokenLifespanTooLong`, …), `EntityType` = `Realm`/`ClientScope`/`IdentityProvider`,
`EntityName` = realm name / scope name / IDP alias. That is the upstream-compatible identity used for
allowlists and for round-tripping kcwarden configs.

### 8.2 Helper fixes/additions before wiring the rules

1. **`Config.Ignored`** — replace with the kcwarden-compatible version from `2.6` (exact match first;
   prefix-anchored RE2 only when the pattern contains one of `? ! + *`; invalid regex → no match;
   case-sensitive). Add the `7.3` item 27 cases as a unit test.
2. **`UsersCanEditAttributes`** — fix the "component present, policy omitted" case per `3.3` (default
   to `DISABLED` when the policy JSON parsed successfully).
3. Add small helpers (unexported is fine):
   - `parseExpiration(any) int` — nil/empty/whitespace → 0; numeric string/int/float64 → int; other →
     logged warning, 0.
   - `passwordPolicyMap(string) map[string]string` — port of `_interpret_password_policy` (`3.4`).
   - `passwordHashAlgorithm/hashIterations` — the two-level resolution (`3.4`) with ordered minimum
     table as a slice of {substring, min} pairs.
   - `idpSyncMode(idp) string` — `Attr(idpConfig, "syncMode", "LEGACY")` but note `Attr` works on the
     IDP object's own `attributes`, **not** on the nested `config` map: use `Str(Obj(idp,"config"),
     "syncMode")` and default `"LEGACY"`.
   - `idpConfigBool(idp, key) bool` — `strings.EqualFold`? NO: strict `Str(config,key) == "true"` for
     parity (see `6` preamble); name it `idpConfigTrue` to make the strictness explicit.
   - `idpMapperCount(export, alias) int` — count `export.IdentityProviderMappers` entries whose
     `identityProviderAlias` equals the alias.
   - `clientsUsingScope(export, scopeName) []string` — clientIds in export order.
   - const `defaultUserAttributes` set (18 names, `5.1`).
4. Severity constants: use `model.Info/Low/Medium/High/Critical` mapped by name from Appendix A —
   **never** copy the kcwarden numeric values 0/2/5/7/9 (`2.3`).
5. `Run` already sorts findings; do not change it. Note that `Finding.Details` must be a non-nil
   empty map for rules that emit `{}` (keeps JSON/markdown output and any future fingerprint code
   consistent).

### 8.3 Skeleton for `realm_checks.go` (pattern for all three files)

```go
func realmAuditFindings(export *Export, cfg *Config) []Finding {
    if export == nil || export.Realm == nil {
        return nil
    }
    realm := RealmName(export)
    var out []Finding
    add := func(auditor string, sev model.Severity, short, long, ref string, details map[string]any) {
        if details == nil {
            details = map[string]any{}
        }
        out = append(out, newFinding(auditor, sev, "Realm", realm, short, long, ref, details))
    }
    if cfg.Ignored("AccessTokenLifespanTooLong", realm) {
        // per-rule allowlist check, or factor into a helper
    } else if v := RealmInt(export, "accessTokenLifespan"); accessTokenLifespanTooLong(v) {
        add("AccessTokenLifespanTooLong", model.High, shortAccessTokenLifespanTooLong,
            longAccessTokenLifespanTooLong, "", map[string]any{"realm_access_token_lifespan": v})
    }
    // ... 12 more rules
    return out
}
```

Rules are independent: do **not** return early on a missing field; each rule decides for itself
(`2.7` defaults table). The only rule that needs external state is the version rule; it must be
injected (see `4.3`) or skipped.

### 8.4 Converting `kcwarden.Finding` to `model.Finding`

```go
m := &model.Finding{
    ID:          ruleID + "-" + sanitizeID(f.Realm) [+ "-" + sanitizeID(f.EntityName) for non-realm],
    Name:        f.Short,
    Severity:    f.Severity,                 // already model.Severity
    Module:      "core-realm-config-audit",  // or core-scope-/core-idp-config-audit
    Category:    "misconfig",
    Confidence:  model.Certain,              // model.Firm for heuristic rules, see below
    Description: f.Long,
    Reference:   f.Reference (see per-rule note; empty upstream -> add Keycloak doc URL),
    Realm:       f.Realm,
    Endpoint:    "",                         // offline export: empty; live partial-export URL if preferred
    Evidence:    formatDetails(f.Details),   // stable "k=v; k=v", sorted keys; "<none>" for empty
    Tags:        []string{"keycloak","kcwarden","realm"},   // + "idp"/"scope"
}
```

`Confidence` guidance: `Certain` for deterministic boolean/threshold checks; `Firm` for checks whose
signal depends on absent config keys (version rule, IDP sync mode, offline-session enablement, events
retention) and for the scope user-attribute rule (LDAP read-only false-positive documented upstream).

### 8.5 Wiring into the scan

- The module needs **either** an admin token (fetch partial-export via `kcwarden.Fetch`) **or** a
  realm-export file path. CLI flags (`--kcwarden-config`, `--realm-export`) are task-14's scope; the
  contract from this spec: nothing runs without one of the two inputs.
- If the export cannot be fetched/parsed, emit one `Info` "inconclusive" finding per attempted realm
  (same pattern as `core-authenticated-config-audit` at `internal/checks/admin_audit.go:100`) —
  never leave "no findings" ambiguous.
- The module is read-only: partial-export is a POST but performs no state change; no other requests.
- Module `Info().Severity`: recommend `model.Info` and `Category: "misconfig"`, tags
  `["keycloak","kcwarden","config","offline"]`. Caveat: the engine filters *modules* by
  `Info().Severity` when `--severities` is set (`internal/engine/engine.go:369–383`), so an Info
  module is dropped by `--severities high`; that is an existing limitation for all multi-severity
  modules and should be documented rather than worked around.
- Local `testdata`: ship the two upstream fixture exports (or trimmed copies) + the `7.2` synthetic
  export as Go testdata; assert auditor IDs/severities/details/fingerprints (if implemented).

### 8.6 Overlap / de-duplication with `core-authenticated-config-audit`

Existing realm-level findings in `internal/checks/admin_audit.go` (`Run`, lines ~115–170):

| kcwarden rule | existing finding suffix | existing predicate / severity | relationship | recommendation |
|---|---|---|---|---|
| `RealmBruteForceProtectionDisabled` Info | `brute-force` | `!bruteForceProtected` / Low | same predicate, different severity | keep one; kcwarden parity says Info, existing says Low. Recommend: drop the duplicate from admin_audit (kcwarden port keeps Info) **or** keep existing Low and mark the kcwarden rule "covered" — decide once, not both |
| `PasswordPolicyMissing` High | `password-policy` | absent policy → Medium; weak length → Low | partial overlap (absent case) | keep kcwarden High for absent; change existing to only report weak-but-present policy, or drop its absent branch |
| `AccessTokenLifespanTooLong` High (>600) | `jwt-long-access-token` | `>3600` / Low | same field, very different threshold/severity | dedupe: remove existing ID (kcwarden High at >600 is stricter). Expect more findings; document |
| `RefreshTokensShouldBeRevokedAfterUse` Medium | `jwt-refresh-not-rotated` | same predicate / Low | same predicate | remove existing; keep kcwarden Medium |
| `RefreshTokenReuseCountShouldBeZero` Medium | `jwt-refresh-reuse` | `>1` / Low | existing misses `==1` and ignores the revoke=true guard | remove existing; kcwarden rule is strictly better |
| `OfflineSessionMaxLifespanDisabled` Info | `jwt-long-offline` | enabled && >30 days / Low | **different** (opposite direction) | keep both |
| `RealmSelfRegistrationEnabled` Info | `core-open-registration` (`config.go`) | active HTTP probe of the registration form / Info | different mechanism | keep both; note CI duplicate |
| — | `jwt-long-sso-session`, `jwt-symmetric-signing`, `ssl`, world-readable secrets etc. | — | no kcwarden counterpart | unchanged |

Two implementation strategies: (a) implement the port fully and **remove the five duplicated realm
findings from admin_audit.go** (recommended: single source of truth, kcwarden-compatible severities);
(b) keep admin_audit unchanged and suppress the kcwarden duplicates when the authenticated audit ran
in the same scan (needs cross-module state — more complex, not recommended). Whichever is chosen,
update `docs/COVERAGE.md` and the module inventory so reports do not double-count.

### 8.7 Suggested implementation order + tests

1. Fix `Config.Ignored` + `UsersCanEditAttributes` (unit tests from `7.3` items 16–18 and 27) — tiny,
   unblocks everything.
2. `realm_checks.go`: the 13 rules (most are one-liners), ordered as in `4`; table-driven tests using
   `7.1` and `7.2`.
3. `idp_checks.go`: 9 rules (high value, low complexity).
4. `scope_checks.go`: 1 rule + shared `defaultUserAttributes` const.
5. Golden tests: fixture exports → expected `[]Finding` (auditor, severity, entity, details);
   optional fingerprint parity test using `7.1/7.2` fingerprints (requires the Python-style
   serialisation; skip if not implementing fingerprints).
6. Crash-regression tests: inputs from `7.3` items 19/25/29 must not panic.
7. `go test ./internal/kcwarden/...` and `go vet`; then wire the module + CLI (task-14), then update
   `docs/COVERAGE.md`.

### 8.8 Upstream documentation drift (FYI, do not copy the docs' claims)

`docs/auditors/index.md` still says "Non-OIDC IDPs (LDAP / SAML)" have no coverage and "IDPs (only some
sanity checks on OIDC IDPs)", while 9 IDP auditors (5 of them SAML) exist at this commit and
`docs/auditors/idp.md` documents them. Likewise it lists "Non-OIDC clients (e.g., SAML)" as uncovered
while the client package contains 8 SAML auditors (task-12 scope). Coverage claims in the upstream
docs are stale relative to the code; trust the code (as this spec does).

---

## 9. Suggested keyclohack configuration extensions (vs upstream)

Upstream config file (kcwarden-compatible, loadable by the existing `LoadConfig`) has only the
allowlists for these rules:

```yaml
# kcwarden-compatible auditor configuration: the exact 23 entries generated by
# `kcwarden generate-config-template` for these rules (upstream order: realm, idp, scope)
auditors:
  - auditor: AccessTokenLifespanTooLong
    allowed: []
  - auditor: AdminEventsStoredWithoutExpiration
    allowed: []
  - auditor: KeycloakVersionShouldBeUpToDate
    allowed: []
  - auditor: OfflineSessionMaxLifespanDisabled
    allowed: []
  - auditor: PasswordHashingIterationsTooLow
    allowed: []
  - auditor: PasswordPolicyMissing
    allowed: []
  - auditor: RealmBruteForceProtectionDisabled
    allowed: []
  - auditor: RealmEmailVerificationDisabled
    allowed: []
  - auditor: RealmSelfRegistrationEnabled
    allowed: []
  - auditor: RefreshTokenReuseCountShouldBeZero
    allowed: []
  - auditor: RefreshTokensShouldBeRevokedAfterUse
    allowed: []
  - auditor: SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout
    allowed: []
  - auditor: UserEventsStoredWithoutExpiration
    allowed: []
  - auditor: IdentityProviderWithMappersWithoutForceSyncMode
    allowed: []
  - auditor: IdentityProviderWithOneTimeSync
    allowed: []
  - auditor: IdentityProviderWithSignatureVerificationDisabled
    allowed: []
  - auditor: OIDCIdentityProviderWithoutPKCE
    allowed: []
  - auditor: SamlIdentityProviderWithSignatureVerificationDisabled
    allowed: []
  - auditor: SamlIdentityProviderWithoutEncryptedAssertions
    allowed: []
  - auditor: SamlIdentityProviderWithoutPostBindingResponse
    allowed: []
  - auditor: SamlIdentityProviderWithoutSignedAssertions
    allowed: []
  - auditor: SamlIdentityProviderWithoutSignedAuthnRequests
    allowed: []
  - auditor: UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous
    allowed: []

# example: silence/suppress by exact name or "regex" pattern (see section 2.6)
#  - auditor: IdentityProviderWithOneTimeSync
#    allowed: ["legacy-broker", "test-.*"]
```

Proposed keyclohack-only additions (all optional, default = upstream behaviour; keep them in a
separate `kcwarden:` block of keyclohack's config so upstream files remain portable):

```yaml
kcwarden:
  realm_export: ""            # path to a realm export JSON; empty + admin token => partial-export fetch
  config: ""                  # path to the kcwarden-compatible YAML above
  disabled: false             # turn the whole port off (module not registered/run)
  ignore_disabled_idps: false # deviation: skip IDPs with enabled=false (upstream audits them)
  version_check:
    enabled: false            # KeycloakVersionShouldBeUpToDate is network-dependent: opt-in only
    latest_version: ""        # inject a known latest tag instead of calling GitHub
```

### 9.1 Deliberate deviations from upstream (recommended, document in the module description)

| Deviation | Reason |
|---|---|
| Crash-free handling of missing/malformed fields (`2.7`) | upstream raises `KeyError`/`ValueError` and aborts the whole run |
| OIDC PKCE missing `pkceMethod` → finding instead of crash | upstream `KeyError` bug; intended semantics is "not S256" |
| Scope mapper without `user.attribute` → skip instead of crash | upstream `KeyError` bug |
| Version rule opt-in / injectable | no surprise outbound calls from a scanner; CI determinism |
| Optional `ignore_disabled_idps` | avoids noise from dormant IDPs while preserving default parity |
| Local `details` map rendered as report evidence | upstream JSON only; keyclohack reports need readable evidence |
| Optional kcwarden-compatible fingerprint | baseline/suppression interop (`2.4`); not required |
| Findings sorted by severity/auditor/entity | deterministic output; upstream keeps generation order |

---

## 10. Verification log (reproducible, no live targets touched)

```text
# snapshot + licence
git -C /tmp/kcwarden rev-parse HEAD            -> d6ee9cfaa765c80f7ff3a88bfee6361c1a2b1ced
git -C /tmp/kcwarden log -1 --format=%ad%n%s   -> 2026-11-23T09:37:35+01:00 / "Add auditors for ..."
shasum /tmp/kcwarden/LICENSE                   -> 7df059597099bb7dcf25d2a9aedfaf4465f72d8d
python3 -c "import tomllib;print(tomllib.load(open('/tmp/kcwarden/pyproject.toml','rb'))['project']['license'])"
                                                -> Apache-2.0

# rule metadata extraction (severity/short/long/reference/class list) via the project's own
# auditor-collection helpers (get_auditors_from_package) -> 23 classes (13 realm + 1 scope + 9 idp)

# behavioural vectors: executed the upstream auditors on
#   tests/fixtures/test-realm-with-client.json  -> 6 findings (`7.1`)
#   tests/fixtures/default-realm.json           -> 6 findings (`7.1`)
#   synthetic kitchen-sink export (`7.2`)        -> 20 findings (`7.2`)
# (get_latest_keycloak_version stubbed to fixed values; no network, no live Keycloak)
# edge-case probes: allowlist helper truth table, IDP/PKCE/sync-mode parsing, password policy
# parsing, expiration parsing, disabled-IDP behaviour, crash cases (`7.3`)
```

No keyclohack source file was modified by this research. No Keycloak instance was contacted. No
network request was made by the research scripts (the only network-calling function,
`get_latest_keycloak_version`, was replaced by a stub for every experiment).

---

## Appendix A — rule quick reference (23 rows)

Order = kcwarden runtime order within each group. `Sev` = kcwarden severity (keyclohack name).
Evidence `—` = empty details map.

**Realm (13)** — entity `Realm`, allowlist on realm name, carrier `core-realm-config-audit`

| # | kcwarden class | proposed keyclohack id | Sev | Evidence keys | upstream source |
|---|---|---|---|---|---|
| 1 | `AccessTokenLifespanTooLong` | `core-realm-access-token-lifespan` | High | `realm_access_token_lifespan` | `auditors/realm/access_token_lifespan_too_long.py` |
| 2 | `AdminEventsStoredWithoutExpiration` | `core-realm-admin-events-no-expiration` | Low | — | `auditors/realm/admin_events_stored_without_expiration.py` |
| 3 | `KeycloakVersionShouldBeUpToDate` | `core-realm-keycloak-version-outdated` | Medium (Low for redhat) | `current_version, latest_version` | `auditors/realm/keycloak_version_should_be_up_to_date.py` |
| 4 | `OfflineSessionMaxLifespanDisabled` | `core-realm-offline-session-max-lifespan-disabled` | Info | — | `auditors/realm/offline_session_max_lifespan_disabled.py` |
| 5 | `PasswordHashingIterationsTooLow` | `core-realm-password-hashing-iterations` | High | `algorithm, current_iterations, minimum_recommended_iterations` | `auditors/realm/password_hashing_iterations_too_low.py` |
| 6 | `PasswordPolicyMissing` | `core-realm-password-policy-missing` | High | — | `auditors/realm/password_policy_missing.py` |
| 7 | `RealmBruteForceProtectionDisabled` | `core-realm-brute-force-protection` | Info | — | `auditors/realm/realm_brute_force_protection_disabled.py` |
| 8 | `RealmEmailVerificationDisabled` | `core-realm-email-verification` | Info | — | `auditors/realm/realm_email_verification_disabled.py` |
| 9 | `RealmSelfRegistrationEnabled` | `core-realm-self-registration` | Info | — | `auditors/realm/realm_self_registration_enabled.py` |
| 10 | `RefreshTokenReuseCountShouldBeZero` | `core-realm-refresh-token-reuse` | Medium | — | `auditors/realm/refresh_token_reuse_count_should_be_zero.py` |
| 11 | `RefreshTokensShouldBeRevokedAfterUse` | `core-realm-refresh-token-rotation` | Medium | — | `auditors/realm/refresh_tokens_should_be_revoked_after_use.py` |
| 12 | `SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout` | `core-realm-sso-idle-timeout` | Medium/High/Critical | `sso_session_idle_timeout, client_session_idle_timeout` | `auditors/realm/sso_session_idle_timeout_exceeds_client_session_idle_timeout.py` |
| 13 | `UserEventsStoredWithoutExpiration` | `core-realm-events-no-expiration` | Low | — | `auditors/realm/user_events_stored_without_expiration.py` |

**Scope (1)** — entity `ClientScope`, allowlist on scope name, carrier `core-scope-config-audit`

| # | kcwarden class | proposed keyclohack id | Sev | Evidence keys | upstream source |
|---|---|---|---|---|---|
| 14 | `UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous` | `core-scope-user-attribute-mapper` | High | `used-attribute, clients-using-scope` | `auditors/scope/using_nondefault_user_attributes_in_scopes_without_user_profiles_feature_is_dangerous.py` |

**IDP (9)** — entity `IdentityProvider`, allowlist on alias, carrier `core-idp-config-audit`

| # | kcwarden class | proposed keyclohack id | Sev | Evidence keys | upstream source |
|---|---|---|---|---|---|
| 15 | `IdentityProviderWithMappersWithoutForceSyncMode` | `core-idp-sync-mode-mappers` | Medium | — | `auditors/idp/identity_provider_with_mappers_without_force_sync_mode.py` |
| 16 | `IdentityProviderWithOneTimeSync` | `core-idp-sync-mode` | Info | — | `auditors/idp/identity_provider_with_one_time_sync.py` |
| 17 | `IdentityProviderWithSignatureVerificationDisabled` | `core-idp-oidc-signature-validation` | Critical | — | `auditors/idp/identity_provider_with_signature_verification_disabled.py` |
| 18 | `OIDCIdentityProviderWithoutPKCE` | `core-idp-oidc-pkce` | Medium | `pkceEnabled, pkceMethod` | `auditors/idp/oidc_identity_provider_without_pkce.py` |
| 19 | `SamlIdentityProviderWithSignatureVerificationDisabled` | `core-idp-saml-signature-validation` | Critical | — | `auditors/idp/saml_identity_provider_with_signature_verification_disabled.py` |
| 20 | `SamlIdentityProviderWithoutEncryptedAssertions` | `core-idp-saml-encrypted-assertions` | Medium | — | `auditors/idp/saml_identity_provider_without_encrypted_assertions.py` |
| 21 | `SamlIdentityProviderWithoutPostBindingResponse` | `core-idp-saml-post-binding` | Medium | — | `auditors/idp/saml_identity_provider_without_post_binding_response.py` |
| 22 | `SamlIdentityProviderWithoutSignedAssertions` | `core-idp-saml-signed-assertions` | High | — | `auditors/idp/saml_identity_provider_without_signed_assertions.py` |
| 23 | `SamlIdentityProviderWithoutSignedAuthnRequests` | `core-idp-saml-signed-authn-requests` | Medium | — | `auditors/idp/saml_identity_provider_without_signed_authn_requests.py` |

Companion machine-readable spec: `realm-scope-idp.json` — same 23 rules with
`{id, severity, category, config, logic}` (`category` = `misconfig` like the sibling
`monitors-cli.json`; `config.kcwarden_class` carries the upstream class name for config round-trip).

---

## Appendix B — source inventory and hashes

All paths relative to `/tmp/kcwarden` at commit `d6ee9cf`. SHA-1 from `shasum`.

**Auditor sources (23 classes + bases):**

```text
92e47960911435279725dd4a62c2a00cf87de5bc  kcwarden/auditors/realm/access_token_lifespan_too_long.py
3f56bc6fb62e6b0e182d43e7c328b4f206008e8b  kcwarden/auditors/realm/admin_events_stored_without_expiration.py
467d4314428cfe2f7b203c240a97193bdcc9c8d6  kcwarden/auditors/realm/keycloak_version_should_be_up_to_date.py
54d072f6e102f7ece79ef41a135ac737e340b54a  kcwarden/auditors/realm/offline_session_max_lifespan_disabled.py
c2662da7ca6439c2daf2e69f02f867b3647b04b9  kcwarden/auditors/realm/password_hashing_iterations_too_low.py
5a4d9e58905c7a5e3cdb89ad38d0eb7d7afaee0e  kcwarden/auditors/realm/password_policy_missing.py
08011e63139abaf0f31ba16573979b4b000ae1c5  kcwarden/auditors/realm/realm_brute_force_protection_disabled.py
453fc63081a8dafdfb2f456111bb41e95a14e4ae  kcwarden/auditors/realm/realm_email_verification_disabled.py
ab9e0f2acacddff4654c0b364742f9d05be5da01  kcwarden/auditors/realm/realm_self_registration_enabled.py
b56bb99da8e48f2de86b570536e52649f6515e30  kcwarden/auditors/realm/refresh_token_reuse_count_should_be_zero.py
fb650c279ac8438968cb75180e683749c9dc7265  kcwarden/auditors/realm/refresh_tokens_should_be_revoked_after_use.py
0f631581ab798b91998858daaba7af1a2fc72067  kcwarden/auditors/realm/sso_session_idle_timeout_exceeds_client_session_idle_timeout.py
656b2432935687b563ef6eb832b1c318e160fa65  kcwarden/auditors/realm/user_events_stored_without_expiration.py
056d7377fa1541b81b17abe6c4e989c9b771b5fa  kcwarden/auditors/realm/abstract_realm_auditor.py
8d6333e21115d398c1e9093bd192d2f3d2c74778  kcwarden/auditors/scope/using_nondefault_user_attributes_in_scopes_without_user_profiles_feature_is_dangerous.py
f2ff0365b683fcb035eecdd3d1bcdec4e45c81ae  kcwarden/auditors/idp/identity_provider_with_mappers_without_force_sync_mode.py
5f39fdcc28212dfd5ad964b8e31e42ad3b96f11b  kcwarden/auditors/idp/identity_provider_with_one_time_sync.py
5347609875869210d209f9dc97114eae4c0c7834  kcwarden/auditors/idp/identity_provider_with_signature_verification_disabled.py
da232ecc365fad0da4f8bf7159c68917ee6959bf  kcwarden/auditors/idp/oidc_identity_provider_without_pkce.py
2391f30385d4f09f5d41c2daee37617789d197aa  kcwarden/auditors/idp/saml_identity_provider_with_signature_verification_disabled.py
96351788bcb57a8c6f16d617f396e3870cf9afff  kcwarden/auditors/idp/saml_identity_provider_without_encrypted_assertions.py
5c726fe54136f31664346fd0702b1fa934568b9b  kcwarden/auditors/idp/saml_identity_provider_without_post_binding_response.py
513353b31a73154cd6844ca9cb18d86dbb5c9073  kcwarden/auditors/idp/saml_identity_provider_without_signed_assertions.py
79ed401d83781b903a57c0112b9256b44f33cfcd  kcwarden/auditors/idp/saml_identity_provider_without_signed_authn_requests.py
```

**Subchecks:** `3c35066c0e893c3a6bc6cd3797d57b74660ed5fb auditors/subchecks/access_tokens.py`,
`172d4ebb99af2ad4208be34b808c30d973f2907d auditors/subchecks/realm.py`,
`1a675b68b64f83f3c7ee910d340b4f4733c4e2d7 auditors/subchecks/session_timeouts.py`.

**Framework/config/data-model sources read:** `51887a62fc49fc3a5b2d9161a270ff2aa98d1680 kcwarden/api/auditor.py`,
`aa83a3b4bf50b50012dd80c2bcc92af71018ebfe custom_types/keycloak_object.py`,
`61fc268d1b4464226e90596af5638f90c540934b custom_types/result.py`,
`775de3e69d1bf61c481a81f16316a1c92e0aed69 configuration/auditors.py`,
`b27451eea912f21db87594af60cade4e485f7fbb configuration/template.py`,
`ae165b31bc6b157204214b7bcb701b5997deaf2e database/helper.py`,
`kcwarden/cli.py`, `kcwarden/subcommands/{audit,download,configuration,review}.py`,
`kcwarden/custom_types/{config_keys,result_headers,database}.py`,
`kcwarden/database/{importer,in_memory_db}.py`, `kcwarden/configuration/template.py`,
`kcwarden/utils/{github,auditor_importing}.py`.

**Docs read:** `docs/index.md`, `docs/usage.md`, `docs/advanced_usage.md`, `docs/installation.md`,
`docs/development.md`, `docs/auditors/{index,realm,scope,idp}.md`, `mkdocs.yml`, `README.md`.

**Tests read (for expected behaviour):** `tests/conftest.py`, all 13 files in
`tests/auditors/realm/`, the scope test, all 9 IDP tests, `tests/auditors/subchecks/test_realm.py`,
`tests/fixtures/{test-realm-with-client,default-realm}.json`, `tests/integration/**` (download
provenance: partial-export POST).

---

## Appendix C — verbatim finding texts (short description, long description, reference)

Reproduced verbatim from the Apache-2.0 upstream sources for output parity; see `1.2` for attribution
requirements. Where the upstream reference is the empty string, the "suggested reference" is a
keyclohack addition (not upstream).

### C.1 AccessTokenLifespanTooLong
- Short: `Access token lifespan too long`
- Long: `Access tokens should have a short lifespan to minimize the impact of potential token compromise. The lifespan should be set to 10 minutes or less.`
- Reference: `""` (empty) — suggested: `https://www.keycloak.org/docs/latest/server_admin/#_timeouts`

### C.2 AdminEventsStoredWithoutExpiration
- Short: `Admin events are stored without expiration`
- Long: `The realm stores admin events, but no expiration is configured. Keycloak then keeps these events forever, which lets the admin event table grow indefinitely. This costs disk space, can degrade the performance of event queries, and slows down database dumps and restores. Additionally, admin events contain PII (such as IP addresses, user IDs and, if representations are included, user details) which is retained indefinitely and may violate data protection regulations like the GDPR. Configure an expiration for admin events. If events need to be retained permanently, e.g. for auditing or compliance reasons, they should be forwarded to and stored in an external third-party system (such as a SIEM or log management system) instead of the Keycloak database.`
- Reference: `https://www.keycloak.org/docs/latest/server_admin/#configuring-auditing-to-track-events`

### C.3 KeycloakVersionShouldBeUpToDate
- Short: `Keycloak version should be up-to-date`
- Long: `Only the latest version of Keycloak retrieves security fixes. The used version seems to be outdated and requires an update. Use a vulnerability scanner for a list of the actual vulnerabilities.` (+ appended sentence for Red Hat versions, see `4.3`)
- Reference: `""` (empty)

### C.4 OfflineSessionMaxLifespanDisabled
- Short: `Offline session max lifespan disabled`
- Long: `The realm does not enforce a maximum lifespan for offline sessions. This means offline tokens can be renewed indefinitely as long as they are used within the idle timeout, effectively granting permanent access. In environments with upstream identity providers or strict session governance requirements, this undermines token revocation and session expiry controls.`
- Reference: `""` (empty)

### C.5 PasswordHashingIterationsTooLow
- Short: `Password hashing iterations too low`
- Long: `The number of iterations used for password hashing is too low, which makes password hashes more vulnerable to brute force attacks. The recommended minimum values are: pbkdf2-sha512: 210,000; pbkdf2-sha256: 600,000; pbkdf2: 1,300,000. This check is not applicable to argon2 algorithm.`
- Reference: `https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html`

### C.6 PasswordPolicyMissing
- Short: `Password policy is missing`
- Long: `No password policy has been defined. By default Keycloak does not enforce any password policy. This may lead to insecure passwords being used by users. Consider defining a password policy that enforces strong passwords.`
- Reference: `https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls`

### C.7 RealmBruteForceProtectionDisabled
- Short: `Brute-force protection disabled`
- Long: `The realm does not have brute-force protection enabled, meaning that is vulnerable to password guessing attacks.` (sic — upstream grammar)
- Reference: `""` (empty)

### C.8 RealmEmailVerificationDisabled
- Short: `Email verification disabled`
- Long: `The realm does not have email verification enabled, meaning that email addresses of users haven't been verified using a double opt-in mechanism. Depending on the source of the addresses, they may not be trustworthy.`
- Reference: `""` (empty)

### C.9 RealmSelfRegistrationEnabled
- Short: `Self-Registration enabled`
- Long: `The realm supports self-registration, which means that anyone can register an account. In some cases, this may not be desired, hence kcwarden is flagging this behavior.`
- Reference: `""` (empty)

### C.10 RefreshTokenReuseCountShouldBeZero
- Short: `Refresh tokens MUST be invalidated after use`
- Long: `Refresh tokens allow a client to obtain a new access token. However, if they get leaked, it may allow an attacker to obtain a long-lived session. Thus, they MUST be rotated after use. In this case, the realm is configured to revoke refresh tokens after a set number of uses, but allows the token to be used more than once. This weakens the security of the setting. (Be advised that at the time of writing, revoking refresh tokens may have undesired results when more than one refresh token can be issued by the same client to the same user, for example in some methods of keeping keys in the frontend. Please consult the following Keycloak issue for more details: https://github.com/keycloak/keycloak/issues/14122)`
- Reference: `https://datatracker.ietf.org/doc/html/rfc9700#section-2.2.2`

### C.11 RefreshTokensShouldBeRevokedAfterUse
- Short: `Refresh tokens MUST be invalidated after use`
- Long: `Refresh tokens allow a client to obtain a new access token. However, if they get leaked, it may allow an attacker to obtain a long-lived session. Thus, they MUST be rotated after use. (Be advised that at the time of writing, revoking refresh tokens may have undesired results when more than one refresh token can be issued by the same client to the same user, for example in some methods of keeping keys in the frontend. Please consult the following Keycloak issue for more details: https://github.com/keycloak/keycloak/issues/14122)`
- Reference: `https://datatracker.ietf.org/doc/html/rfc9700#section-2.2.2`

### C.12 SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout
- Short: `SSO session idle timeout exceeds client session idle timeout`
- Long: `The SSO session idle timeout is set to more than 60 minutes, but the client session idle timeout is either not configured (0) or is not shorter than the SSO session idle timeout, meaning clients inherit or exceed the long SSO session idle timeout. Setting a dedicated client session idle timeout that is shorter than the SSO session idle timeout limits how long individual client sessions remain valid, independently of the SSO session. Note that the effective idle timeout (client session idle timeout if set, otherwise SSO session idle timeout) also determines the lifetime of refresh tokens.`
- Reference: `https://www.keycloak.org/docs/latest/server_admin/#_timeouts`

### C.13 UserEventsStoredWithoutExpiration
- Short: `User events are stored without expiration`
- Long: `The realm stores user events, but no expiration is configured. Keycloak then keeps these events forever, which lets the event table grow indefinitely. This costs disk space, can degrade the performance of event queries, and slows down database dumps and restores. Additionally, user events contain PII (such as IP addresses, user IDs, usernames or email addresses) which is retained indefinitely and may violate data protection regulations like the GDPR. Configure an expiration for user events. If events need to be retained permanently, e.g. for auditing or compliance reasons, they should be forwarded to and stored in an external third-party system (such as a SIEM or log management system) instead of the Keycloak database.`
- Reference: `https://www.keycloak.org/docs/latest/server_admin/#configuring-auditing-to-track-events`

### C.14 UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous
- Short: `Scope uses user attributes, but server does not have User Profiles feature enabled`
- Long: `Keycloak allows assigning attributes to users. In addition to the default attributes (like name, email, phone number, etc.) you can also add custom attributes. By default, any user is allowed to edit their own attributes when signing up or accessing the default user console. This means that you MUST NOT store sensitive information in the attributes that you rely on in other systems (e.g., a customer number that is used to link their Keycloak account to a customer database). You can prevent the user from editing their own attributes using the User Profiles feature of Keycloak and defining a policy that controls who is allowed to edit specific attributes. See the linked documentation for details. Note that this auditor might generate false-positives when the attribute is imported via LDAP user federation and set to read-only there.`
- Reference: `https://www.keycloak.org/docs/latest/server_admin/#user-profile`

### C.15 IdentityProviderWithMappersWithoutForceSyncMode
- Short: `Identity Provider uses upstream data, but does not update it`
- Long: `Keycloak allows you to configure external identity providers. You can also set up one or more Identity Provider Mappers, which pull information from the access token of the IDP and import it into Keycloak. By default, this import only happens on the first login, and any future updates in the upstream IDP are ignored. If you use mappers to assign groups or other access rights, this means that the rights will not be updated if the upstream IDP changes them. This may be intended by you (in which case you can silence this finding), but it may also be a security bug. To accept updates from upstream, you can set the sync mode to 'Force', either for the entire IDP (in which case it will also overwrite user information like name and email on each login), or for the relevant mappers. This finding has a higher severity than the IdentityProviderWithOneTimeSync finding, as the configured IDP uses at least one Identity Provider Mapper.`
- Reference: `""` (empty)

### C.16 IdentityProviderWithOneTimeSync
- Short: `Identity Provider does not accept updates from upstream IDP`
- Long: `Keycloak allows you to configure external identity providers. By default, on the first login, information about the user is pulled from the upstream IDP and imported into Keycloak. Subsequent updates of the user in the upstream IDP (e.g., Name, Email address, ...) are then ignored. If this behavior is intended in your setup, silence this finding. If not, you may want to look into the sync mode 'Force', which will import updates from the upstream IDP on every login (overwriting any changes you may have performed locally).`
- Reference: `""` (empty)

### C.17 IdentityProviderWithSignatureVerificationDisabled
- Short: `Identity Provider does not verify upstream IDPs signatures`
- Long: `Keycloak allows you to configure external identity providers. When using OpenID Connect, it is important to verify the cryptographic signature that secures the identity and access tokens generated by the identity provider. This IDP configuration disables this signature check, which makes it vulnerable to accepting forged access tokens, leading to account takeover and other security issues.`
- Reference: `""` (empty) — suggested: `https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.2` / Keycloak OIDC IdP docs

### C.18 OIDCIdentityProviderWithoutPKCE
- Short: `OIDC Identity Provider configured without PKCE`
- Long: `The realm has configured an OIDC Identity Provider, but does not enable PKCE for it. PKCE prevents different kinds of attacks on the OIDC protocol, and it is RECOMMENDED to enable it.`
- Reference: `https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.1`

### C.19 SamlIdentityProviderWithSignatureVerificationDisabled
- Short: `SAML IdP 'Validate Signature' is disabled`
- Long: `The Identity Provider is configured with 'validateSignature' set to false. Keycloak will not verify the digital signature of incoming SAML documents, allowing for token forgery. Note that setting wantAssertionsSigned to true has no effect if validateSignature is disabled.`
- Reference: `""` (empty)

### C.20 SamlIdentityProviderWithoutEncryptedAssertions
- Short: `SAML IdP 'Want Assertions Encrypted' is disabled`
- Long: `The Identity Provider accepts unencrypted assertions. This exposes PII to intermediaries and makes the system more susceptible to XML Signature Wrapping (XSW) attacks.`
- Reference: `""` (empty)

### C.21 SamlIdentityProviderWithoutPostBindingResponse
- Short: `SAML IdP uses HTTP-Redirect (GET) binding`
- Long: `The 'Post Binding Response' setting is disabled, forcing the use of HTTP-Redirect (GET) binding. With HTTP-Redirect, the entire SAML XML response is Base64-encoded and placed into a URL query parameter. This causes three distinct problems: (1) Credential leakage: URLs are routinely recorded in browser history, server access logs, proxy logs, and Referer headers, exposing the encoded assertion to unintended parties. (2) Denial of Service: the XML payload for assertions with many attributes or roles can easily exceed browser and server URL length limits (typically 2-8 KB), causing intermittent login failures for users with complex role sets. (3) Reduced tamper-resistance: HTTP-POST delivers the payload in the request body, which is not recorded in most logs and has no practical size limit, making it both safer and more robust. We recommend enabling 'Post Binding Response'.`
- Reference: `""` (empty)

### C.22 SamlIdentityProviderWithoutSignedAssertions
- Short: `SAML IdP 'Want Assertions Signed' is disabled`
- Long: `The Identity Provider does not require SAML Assertions to be signed. This may allow attackers to modify the assertion content (e.g., username/roles) even if the envelope signature is valid, or if used in conjunction with other flaws.`
- Reference: `""` (empty)

### C.23 SamlIdentityProviderWithoutSignedAuthnRequests
- Short: `SAML IdP 'Want AuthnRequests Signed' is disabled`
- Long: `Keycloak is sending authentication requests to the Identity Provider without a signature. The IdP treats these requests as anonymous, increasing the risk of IdP Confusion attacks and Login CSRF.`
- Reference: `""` (empty)

---

## Appendix D — conformance snapshot of the concurrent Go implementation (observation)

While this spec was being written, the lead implemented the port in
`internal/kcwarden/` (working tree, untracked, 2026-11-25 ~21:47–21:57). This appendix records a
**point-in-time static review** of that implementation against this spec. It is an observation, not
an authoritative audit: no tests were executed and the files were changing concurrently.

Observed files: `realm_checks.go`, `idp_checks.go`, `scope_checks.go`, `clients.go`, `monitors.go`,
`helpers.go`, `load.go` (partial-export `Fetch` + `FetchUsers`), `config.go`, `kcwarden.go`
(`Run`/`Finding`), `registry.go` (53 `AuditorSpec`s, IDs `kcw-<kebab-class>`), `report.go`
(`ToModelFindings`, `BuildOfflineReport`), `kcwarden_test.go` + `testdata/{export.json,config.yaml}`;
`internal/checks/kcwarden_live.go` (one-shot snapshot, 53 native `kcw-*` modules); `cmd/{audit,
download,review,configtemplate}.go`; `internal/report/csv.go`; `docs/KCWARDEN.md`.
The implementation also added `filterUniqueAdminFindings()` to `internal/checks/admin_audit.go`,
which drops the five duplicated realm findings from `core-authenticated-config-audit` in live scans —
this matches the recommendation in `8.6` (option a).

### D.1 Rules that match this spec

All 23 rules are present with the upstream class names as `Finding.Auditor`, the upstream severities
(`model` enum mapped by name), the verbatim short/long descriptions and references (Appendix C), the
correct entity types (`Realm`/`ClientScope`/`IdentityProvider`) and the exact evidence keys, including
the hyphenated `used-attribute`/`clients-using-scope`. Verified specific behaviours:

- `AccessTokenLifespanTooLong` (`lifespan > 0 && <= 600` skip) — equivalent to the upstream predicate.
- `SsoSessionIdle...` (`ssoIdle <= 3600` skip; `clientIdle != 0 && clientIdle < ssoIdle` skip; severity
  8 h/24 h escalation) — matches `3.2`/`4.12`.
- `PasswordHashingIterationsTooLow` parser + ordered minimum table (sha512 → sha256 → pbkdf2) and the
  "policy value wins, no fallback" iteration resolution — matches `3.4`.
- `RefreshTokenReuseCountShouldBeZero` (`revoke && reuse > 0`) — fixes the existing admin_audit `>1` gap.
- Admin/user event expiration parsing incl. string attributes — matches `4.2`/`4.13`.
- `OIDCIdentityProviderWithoutPKCE` — missing `pkceMethod` handled as "not S256" with
  `pkceMethod: "[unset]"` (the upstream crash is fixed as recommended), strict `"true"`/`"S256"`.
- SAML rules: strict `"true"` config compare, `providerId == "saml"` only; IDP mappers looked up by
  `identityProviderAlias`; disabled IDPs are still audited (upstream parity).
- Scope rule: mapper list -> `oidc-usermodel-attribute-mapper` -> non-default attribute,
  `clients-using-scope` in export order with no filtering — matches `5.1`.

### D.2 Deviations / open items found (recommend fixing)

| # | Item | Detail | Severity of issue |
|---|---|---|---|
| 1 | `Config.Ignored` semantics | Still the old unanchored Go-regex implementation (`2.6`). Every allowlist entry is a regex, so a plain name `mobile_app` also matches `mobile_app_v2` (upstream: exact only), and patterns containing `.`/`^`/`$` behave differently from kcwarden. `TestConfigAllowlistAndMonitor` only covers a simple case. Fix: `2.6` implementation + `7.3` item 27 vector test. | correctness/compat |
| 2 | `UsersCanEditAttributes` | Still treats "component present but `unmanagedAttributePolicy` omitted" as "component absent", so on Keycloak ≥26 (policy defaults to `DISABLED` when omitted) the scope rule can emit false positives where upstream emits none. Fix per `3.3`. | false positives |
| 3 | Version rule is offline by design | `kcRealmLatestKeycloakVersion = "26.8.2"` (comment says release 2026-11-05) replaces the GitHub call. This is a reasonable deviation (`4.3` recommends injectable, no network) but: (a) the constant must be refreshed per release (it is a `var`, override possible), (b) `latest == ""` fallback "Could not be determined." is unreachable unless overridden, (c) every realm running a different patch level reports Medium, which will be noisy — consider keeping it opt-in like kcwarden docs suggest ("use a vulnerability scanner"). | noise/maintenance |
| 4 | Missing-field behaviour differs for `accessTokenLifespan` | Absent field -> `RealmInt = 0` -> High finding ("unlimited"). Upstream crashes (`KeyError`); this spec recommended Keycloak default 300 / skip. Only matters for trimmed exports; document it. | minor |
| 5 | Missing `config` map on an IDP | Treated as all-booleans-false, so an OIDC IDP without `config` yields Critical `IdentityProviderWithSignatureVerificationDisabled`. Upstream crashes. Consider skipping/short-circuiting when `config` is absent or empty (config absent cannot prove validation is disabled). | false-positive risk |
| 6 | Module category `"config"` | `kcwarden_live.go` / `report.go` set `module.Info.Category = "config"`, but `docs/MODULES.md` enumerates `recon`, `misconfig`, `cve`, `auth` and all bundled modules use `misconfig`. Recommend `"misconfig"` (tags already carry `config`) unless the category enum is extended. | consistency |
| 7 | Finding `Realm` field empty in live path | `ToModelFindings` sets `Endpoint = "realm:"+EntityName` and `Extracted` metadata but leaves `model.Finding.Realm` empty; report grouping/filters that use `Realm` (CSV/JSON consumers, `--realm`-scoped views) may miss it. Offline `BuildOfflineReport` sets `report.Target.Realm` only. | reporting |
| 8 | `docs/KCWARDEN.md` counts | Says "53 auditors (31 client, 12 realm, 9 IDP, 1 scope)"; the actual split at this commit is **30 client, 13 realm, 9 IDP, 1 scope = 53** (the client list in the doc also has 30 entries). `"## Monitors (9)"` lists 8 names and `MonitorNames()` returns 8 (upstream has 8 monitors). Fix the two numbers. | docs |
| 9 | `partial-export` completeness | Live wiring fetches via `kcwarden.Fetch` (POST partial-export). Confirm on a real target that `clientScopes`, `identityProviders`, `identityProviderMappers` and `components` are present; if any is missing, the scope/IDP rules silently produce nothing. The `2.9` table lists fallback endpoints. Add a smoke test/QA check. | coverage risk |
| 10 | `finding.ID()` vs module ID style | Module IDs are `kcw-<kebab-class>` (e.g. `kcw-access-token-lifespan-too-long`) while finding IDs are `kcw-<lowercased-class>-<entity>-<sha1(details)[:4]>` (no kebab), e.g. `kcw-accesstokenlifespantoolong-...`. Cosmetic inconsistency; consider using the module ID as prefix. | cosmetic |

### D.3 Note on the JSON companion

The machine-readable `realm-scope-idp.json` uses the proposed IDs from this research
(`core-realm-*`/`core-scope-*`/`core-idp-*`, mirroring the sibling client research). The implementation
chose a different convention — one module per auditor with ID `kcw-<kebab-class>`. The `id` field in
the JSON is therefore a **proposal/mapping aid**, not the shipped module ID; the stable join key is
`config.kcwarden_class` (upstream class name), which the implementation also uses (`Finding.Auditor`,
`AuditorSpec.Class`, config `auditors[].auditor`).
