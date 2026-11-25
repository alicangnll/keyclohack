# kcwarden: monitors, CLI, configuration and realm-export data model

Implementation specification for a Go reimplementation inside keyclohack.
Research date: 2026-11-25. Source tree: `/tmp/kcwarden` (git clone of https://github.com/iteratec/kcwarden, branch `main`, HEAD `d6ee9cf` "Add auditors for user and admin events stored without expiration", single shallow commit, no tags).
Authority: this document is a behavioural specification extracted by reading the source, docs and tests; it is not a copy of the code.

Companion deliverable: [monitors-cli.json](./monitors-cli.json) - 8 machine-readable monitor rules with `id`, `severity`, `category`, `config` and `logic` fields, ready to be mapped 1:1 onto Go modules.

Related tasks in this research series: client auditors (`clients.md`), realm/scope/IDP auditors (`realm-scope-idp.md`). This document owns:

- all 8 **monitors** (client, group, role, service-account, protocol-mapper),
- the **CLI** (`audit`, `generate-config-template`, `download`, `review`),
- the **configuration schema** (template, severity/note/reference/allowlist semantics, regex matching, plugin directories),
- the **realm-export data model**, importer, in-memory database and helper algorithms,
- the **test fixtures** and their expected monitor results.

---

## 1. Provenance, license and reuse constraints

| Item | Value |
|---|---|
| Repository | https://github.com/iteratec/kcwarden |
| Clone used | `/tmp/kcwarden`, branch `main`, HEAD `d6ee9cf` (2026-11-23), shallow clone without tags |
| Declared license | **Apache-2.0** - verified twice: full Apache License 2.0 text in `LICENSE`, and `license = "Apache-2.0"` plus the `License :: OSI Approved :: Apache Software License` classifier in `pyproject.toml` |
| NOTICE file | **none** in the repository root or anywhere in the tree |
| Per-file copyright headers | **none** (`grep Copyright --include=*.py kcwarden` returns nothing) |
| Runtime dependencies | `requests` (Apache-2.0), `pyyaml` (MIT), `rich` (MIT) - all permissive, no copyleft in the runtime dependency set |
| Dev dependencies | `pytest`, `testcontainers`, `python-keycloak`, `ruff`, `pre-commit` (tests/CI only) |
| Entry point | `kcwarden = "kcwarden.cli:main"` (console script) |
| Python requirement | `>=3.11,<4` |
| Branding assets | `docs/assets/iteratec.svg` and the README badges are iteratec branding/trademarks - do **not** reuse them |

**Reuse constraints (important):**

1. The premise "kcwarden might be GPL" is **false**: the project is Apache-2.0. There is no GPL, AGPL or other copyleft code in the runtime package.
2. A clean-room Go reimplementation of the *behaviour* described here carries no source-code obligation. Ideas, rule semantics and configuration names are not copyrightable; the literal Python source is.
3. If any kcwarden source text, doc prose, description strings or the generated YAML template is copied verbatim into keyclohack, Apache-2.0 section 4 applies: keep the Apache-2.0 license text/notice for the copied material, state that changes were made, and attribute iteratec/kcwarden. keyclohack is MIT, which is compatible with including Apache-2.0 material as long as the Apache notice is retained. The safest route (recommended) is to rephrase all user-facing descriptions and never copy Python code.
4. Monitor *names* (class names such as `GroupWithSensitiveRole`) and *config keys* (`role`, `role-client`, `allowed`, ...) are the interoperability surface - keeping them makes kcwarden config files portable. That is a compatibility decision, not a copying requirement.
5. Nothing in kcwarden is destructive. The only network-facing feature is `download`, which performs an authenticated **read** of the Keycloak Admin REST API (`POST /partial-export`); it never writes server state. Reimplementation must keep the same read-only guarantee.

---

## 2. What kcwarden is, in one paragraph

kcwarden parses **one Keycloak realm export JSON file**, materialises it into an in-memory object graph and runs a list of checks over it. Checks come in two flavours: *auditors* (fixed built-in checks, configuration can only allowlist offending entity names) and *monitors* (checks that do nothing unless the user writes explicit rules - "this role must only be assigned to /OrgAdm", "only these clients may map this role into tokens", "this mapper configuration is forbidden"). All findings are emitted as `Result` objects with severity, offending entity, short/long description, reference, reporting auditor name and free-form `additional_details` evidence. Results are rendered as terminal table, CSV or JSON; `--fail-on-findings` turns findings into exit code 42 for CI. Two auxiliary commands exist: `download` (fetch a realm export via the Admin API) and `review` (permission-matrix CSV for humans).

The security value for keyclohack is **configuration-drift guardrails**: kcwarden cannot know a deployment's intended permissions, so the monitors encode the operator's intent as YAML rules and report deviations. A Go port would add this as an offline/authenticated "realm export guardrail" feature.

---

## 3. Source architecture (Python) and suggested Go mapping

```text
kcwarden/
├── cli.py                      # argparse tree, main(), exit codes
├── api/
│   ├── auditor.py              # Auditor base class, ClientAuditor, ignore-list/disabled-client logic
│   └── monitor.py              # Monitor base class: custom config template, severity/note/reference overrides
├── configuration/
│   ├── auditors.py             # collect_auditors(): import all packages + plugin dirs + --auditors filter
│   └── template.py             # generate_config_template()
├── custom_types/
│   ├── config_keys.py          # "auditors", "monitors", "ignore_disabled_clients"
│   ├── result.py               # Severity IntEnum, Result, fingerprint, to_dict
│   ├── result_headers.py       # JSON/CSV field names and order
│   ├── keycloak_object.py      # Dataclasses: Realm, Client, ClientScope, RealmRole, ClientRole,
│   │                           #   ProtocolMapper, Group, ServiceAccount, IdentityProvider(Mapper)
│   └── database.py             # Database ABC (adders/getters)
├── database/
│   ├── importer.py             # load_realm_dump(TextIOBase, Database)
│   ├── in_memory_db.py         # InMemoryDatabase (dict indexes)
│   └── helper.py               # role recursion, group inheritance, regex matching, effective roles
├── monitors/{client,group,role,service_account,protocol_mapper,subchecks}/  # 8 monitors
├── subcommands/{audit,configuration,download,review}.py
└── utils/{arguments,auditor_importing,github}.py
```

Suggested Go layout (additive to keyclohack, no existing package needs to change except `internal/config`, `internal/module` and the CLI wiring):

```text
internal/realm/          # realm-export model + loader + helpers (pure, no HTTP)
  model.go               # Realm, Client, ClientScope, Role, ProtocolMapper, Group, ServiceAccount, IdP
  loader.go              # LoadExport(io.Reader) (*Database, error)
  db.go                  # indexes: clients[clientId], scopes[name], groups[path],
                         #   realmRoles[name], clientRoles[client][role], serviceAccounts[username], idps[alias]
  roles.go               # Containers(role), Effective group roles, Effective service-account roles
  match.go               # StringOrRegex matching identical to kcwarden semantics (documented in §7)
internal/checks/realmguard/   # 8 guardrail modules, one per monitor class
  client.go scope.go group.go role.go serviceaccount.go protocolmapper.go
  finding.go             # shared finding construction (evidence, severity override, note/reference)
internal/realmreport/    # optional: review matrix CSV renderer
```

Go modules should be registered as ordinary modules (`module.Module`), read their rule set from `config.Options`, and consume a parsed `*realm.Database` through a new `module.Context.RealmExport` field (loaded once per run). See §14 for the concrete integration proposal.

---

## 4. CLI reference (exact)

`kcwarden` uses a single argparse tree; the first positional argument selects a subcommand (single entry point for the Docker image). Parser construction is in `kcwarden/cli.py`.

```text
usage: kcwarden [-h] [--version]
                {audit,a,generate-config-template,gct,download,d,review,r} ...

Keycloak configuration auditor

positional arguments:
  {audit,a,generate-config-template,gct,download,d,review,r}
    audit (a)           Audit a Keycloak configuration
    generate-config-template (gct)
                        Generate a config file template
    download (d)        Download the Keycloak realm configuration.
    review (r)          Prepare a matrix of Keycloak permissions for human review.

options:
  -h, --help
  --version             show program's version number and exit
```

Subcommand aliases: `audit`=`a`, `generate-config-template`=`gct`, `download`=`d`, `review`=`r`. Subcommand is **required** (argparse exits 2 with usage on `kcwarden` alone). `--version` prints `kcwarden <version>` obtained from installed distribution metadata (`importlib.metadata.version("kcwarden")`); running from a source checkout without installation raises `PackageNotFoundError` and crashes argument parsing for **all** subcommands.

Global behaviour: `logging.basicConfig(level=DEBUG if env DEBUG is truthy else INFO, format="[%(asctime)s %(levelname)-s %(name)s] %(message)s")`. `DEBUG=true` (case-insensitive) enables debug logging.

### 4.1 `audit` (alias `a`) - run checks against a realm export

```text
usage: kcwarden audit [-h] [-c CONFIG] [--format {txt,csv,json}] [-o OUTPUT]
                      [-s {INFO,LOW,MEDIUM,HIGH,CRITICAL}]
                      [--plugin-dir [PLUGIN_DIR ...]]
                      [--auditors [AUDITORS ...]] [--ignore-disabled-clients]
                      [--fail-on-findings]
                      input_file

positional arguments:
  input_file            Specify the file that contains the Keycloak config dump
                        (argparse.FileType("r", encoding="UTF-8"); "-" means stdin)

options:
  -c, --config CONFIG   YAML file with auditor-specific exclusions and monitor
                        rules. Path must exist and be a regular file (custom
                        type is_a_file; converted to absolute Path).
  --format, -f          {txt,csv,json}, default txt
  -o, --output OUTPUT   Output file, default "-" = stdout (FileType("w", UTF-8))
  -s, --min-severity    {INFO,LOW,MEDIUM,HIGH,CRITICAL}; findings below are filtered out
  --plugin-dir, -p      nargs="*" list of directories with additional auditors;
                        each must be an existing directory (type is_dir -> Path)
  --auditors            nargs="*" list of exact auditor/monitor class names to run
                        (case-sensitive, others ignored); no glob/regex support
  --ignore-disabled-clients  bool flag: do not audit disabled OIDC clients
  --fail-on-findings    bool flag: exit 42 when at least one finding remains after
                        the min-severity filter, otherwise exit 0
```

Order of operations inside `subcommands/audit.py::audit`:

1. `selected_auditors = args.auditors` (None means all).
2. `auditors = collect_auditors(selected_auditors, args.plugin_dir)`.
3. `config = generate_config(args, auditors)` (template for the selected auditors, overlaid with the YAML file, then `ignore_disabled_clients` from the CLI).
4. `load_realm_dump(args.input_file, DATABASE)` into the module-level `DATABASE = InMemoryDatabase()` (note: the database is a module global, so calling `audit()` twice in one process accumulates state - irrelevant for the CLI, relevant for tests).
5. `findings = execute_auditors(auditors, config)` - one generator per auditor class, findings concatenated in auditor order.
6. `finding_count = output_findings(findings, args)` - filter by min-severity (default `Info`, i.e. everything) then render and return the number of surviving findings.
7. Return `42` if `--fail-on-findings` and `finding_count > 0`, else `0`.

### 4.2 `generate-config-template` (alias `gct`)

```text
usage: kcwarden generate-config-template [-h] [--plugin-dir [PLUGIN_DIR ...]] [-o OUTPUT]
  --plugin-dir, -p   directories with additional auditors (nargs="*")
  -o, --output       output file, default "-" = stdout
```

Collects auditors (all built-ins + plugin dirs; no `--auditors` filter here), builds the template dict and dumps YAML with a custom `SafeDumper` that disables aliases and uses `sort_keys=False`. Structure: `auditors:` list of `{auditor, allowed: []}` for every non-monitor auditor, then `monitors:` list of `{monitor, config: [<one template dict>]}`. Entry order is the auditor collection order (§5.1), i.e. alphabetical *within* each source package, packages in fixed order. The exact monitor section is reproduced in Appendix A.

### 4.3 `download` (alias `d`) - fetch a realm export over the Admin REST API

```text
usage: kcwarden download [-h] -r REALM [-a AUTH_REALM] -m {password,client}
                         [-u USER] [-t] [--client-id CLIENT_ID]
                         [--client-secret CLIENT_SECRET] [-o OUTPUT]
                         base_url

  base_url                  Base URL of the Keycloak install, including /auth if appropriate
  -r, --realm               realm to download (required)
  -a, --auth-realm          realm used for authentication (default: master)
  -m, --auth-method         {password,client} (required)
  -u, --user                username for password grant
  -t, --totp                prompt for a TOTP code and add it to the password grant
  --client-id               client id for authentication (default: admin-cli)
  --client-secret           client secret; if omitted, read from KCWARDEN_CLIENT_SECRET
  -o, --output              file to write the export to (default "-" = stdout)
```

Details in §10.

### 4.4 `review` (alias `r`) - permission matrix CSV

```text
usage: kcwarden review [-h] [-o OUTPUT] input_file
  input_file   realm export JSON ("-" = stdin)
  -o, --output output CSV file, default "-" = stdout
```

Details in §11.

### 4.5 Exit codes and environment

| Situation | Exit code |
|---|---|
| Successful run (all subcommands) | 0 (`main()` returns `None`/`0`; console script wraps `sys.exit(main())`) |
| `audit --fail-on-findings` and >=1 finding after min-severity filter | **42** |
| argparse usage error (missing subcommand/required option, bad choice, non-existent config file, non-directory plugin dir) | 2 |
| Any uncaught exception (invalid YAML, missing fixture keys, invalid severity in monitor rule, unknown role-client, missing monitor config key, Keycloak request error, ...) | 1 with Python traceback (no graceful error handling) |

Environment variables:

| Variable | Used by | Meaning |
|---|---|---|
| `KCWARDEN_KEYCLOAK_PASSWORD` | `download` password grant | password for `--user`; otherwise interactive `getpass` prompt |
| `KCWARDEN_CLIENT_SECRET` | `download` | client secret fallback when `--client-secret` is absent; default is empty string |
| `DEBUG` | all | `true`/`1` etc. enables DEBUG logging |
| `INTEGRATION_TEST_KEYCLOAK_VERSIONS` | test suite only | space-separated Keycloak image tags for testcontainers |

---

## 5. Audit pipeline internals

### 5.1 Auditor collection order (configuration/auditors.py)

~~~
for package in (client_auditors, realm_auditors, idp_auditors, scope_auditors,
                client_monitors, group_monitors, role_monitors,
                service_account_monitors, protocol_mapper_monitors):
    auditors.extend(sorted(get_auditors_from_package(package), key=lambda a: a.get_classname()))
if additional_auditors_dirs is not None:
    for directory in additional_auditors_dirs:
        auditors.extend(sorted(get_auditors_from_directory(directory), key=lambda a: a.get_classname()))
if requested_auditors is not None:
    auditors = [a for a in auditors if a.get_classname() in requested_auditors]
~~~

Consequences for output ordering and porting:

1. Execution order is fixed: <b>client auditors -> realm auditors -> IDP auditors -> scope auditors -> client monitors -> group monitor -> role monitor -> service-account monitors -> protocol-mapper monitors</b>; inside a package, alphabetical by class name. Findings are concatenated in that order (no global sort). Go should preserve this order or sort explicitly; kcwarden's JSON/CSV order otherwise differs between implementations.
2. Built-in classes: 30 client auditors, 13 realm auditors, 9 IDP auditors, 1 scope auditor, <b>8 monitors</b> = 61 checks total (verified by importing the package: <code>collect_auditors()</code> returns 61 classes).
3. Plugin collection (utils/auditor_importing.py): every <code>--plugin-dir</code> must be an importable Python package (it must contain <code>__init__.py</code>, else ValueError). <code>sys.path.append(directory.parent)</code> then <code>importlib.import_module(directory.name)</code>; recursively imports submodules/subpackages; <code>ImportError</code> is logged and skipped; collects non-abstract classes that subclass <code>Auditor</code> and are defined in the module itself (<code>obj.__module__ == module.__name__</code>). Package dirs with the same basename collide because of <code>sys.modules</code> caching. A plugin monitor must define <code>CUSTOM_CONFIG_TEMPLATE</code> or <code>generate-config-template</code> raises NotImplementedError.
4. <code>--auditors</code> is an exact, case-sensitive class-name filter applied after collection, so it also selects monitors (e.g. <code>--auditors GroupWithSensitiveRole ServiceAccountWithGroup</code>). Unknown names are silently ignored; an empty list runs nothing and exits 0.
5. Each auditor class is instantiated once per run with <code>(DATABASE, config)</code> and its <code>audit()</code> generator is fully consumed.

### 5.2 Config generation and overlay (subcommands/audit.py::generate_config)

~~~
cfg_dict = {"auditors": {}, "monitors": {}}
cfg_template = generate_config_template(auditors)     # list form: auditors[].auditor/allowed, monitors[].monitor/config
cfg_dict = _convert_config_template(cfg_dict, cfg_template)
if args.config:
    cfg_file = yaml.safe_load(open(args.config))      # YAML -> dict
    cfg_dict = _convert_config_template(cfg_dict, cfg_file)
cfg_dict["ignore_disabled_clients"] = args.ignore_disabled_clients
~~~

_convert_config_template converts the list-oriented YAML shape to the internal dict shape:

| YAML entry | internal config |
|---|---|
| <code>auditors: [{auditor: Name, allowed: [...]}]</code> | <code>config["auditors"][Name] = [...allowed]</code> |
| <code>monitors: [{monitor: Name, config: [rule, ...]}]</code> | <code>config["monitors"][Name] = [rule, ...]</code> |

Critical semantics and failure modes:

- The generated template contains all selected check classes: non-monitor auditors as <code>{auditor, allowed: []}</code>; monitors as <code>{monitor, config: [single placeholder rule]}</code>.
- A config file entry replaces the template entry for the same class wholesale (dict assignment, no merging of lists or rule dicts). The file must repeat every rule that should be active for that monitor; you cannot append a rule to the template rule - the placeholder rule disappears as soon as the class appears in the file.
- If the same class appears twice in the YAML list, the last entry wins.
- Unknown class names in the config file are silently accepted and never used (source TODO: no warning is emitted, deliberately, because --auditors may reduce the set of running classes).
- <b>Both top-level keys auditors and monitors must exist</b> in a user config file. Missing one raises <code>KeyError</code> before any audit runs. Verified experimentally: a monitor-only YAML (like the examples in docs/monitors/index.md) raises <code>KeyError: 'auditors'</code>. Always start from generate-config-template.
- YAML <code>ignore_disabled_clients</code> is overwritten by the CLI flag value, so it cannot be set from the config file through the CLI.
- Monitor placeholder rules are skipped at runtime by comparing the monitored value against the template placeholder string (see each monitor in section 13); this makes an unedited template a no-op for monitors.
- No schema validation, no defaulting of missing rule keys, no type checking: malformed rules fail later with KeyError/ValueError/AttributeError (see 6.5).

### 5.3 Severity filtering and rendering

output_findings:
1. <code>min_sev = get_severity_by_name(args.min_severity) if set else Severity.Info</code>.
2. <code>filtered = [f for f in findings if f.severity &gt;= min_sev]</code> (numeric enum comparison).
3. Render filtered as JSON/CSV/text (see section 12).
4. Return <code>len(filtered)</code>; audit() maps a positive count + --fail-on-findings to exit code 42.

---

## 6. Configuration schema

### 6.1 Runtime shape

~~~
{
  "auditors": { "<AuditorClassName>": ["allowlist", "entries", "regex-capable"], ... },
  "monitors": { "<MonitorClassName>": [ { <rule> }, { <rule> }, ... ], ... },
  "ignore_disabled_clients": True | False,      # always set from CLI flag
}
~~~

Everything is optional at lookup time: an auditor not present gets an empty ignore list; a monitor not present gets an empty rule list (monitor silently does nothing). Monitors with zero rules are no-ops by design ("If no roles are defined in the config file, this auditor will not run").

### 6.2 YAML file shape (the format generate-config-template emits)

~~~
auditors:
- auditor: PublicClientsMustEnforcePKCE
  allowed: []
- auditor: ClientWithFullScopeAllowed
  allowed:
  - some-client
  - allowed-prefix-.*
monitors:
- monitor: GroupWithSensitiveRole          # one entry per monitor class
  config:                                  # list of rule dicts, any length
  - role: "org_admin"                      # monitor-specific keys
    role-client: realm
    allowed: [/OrgAdm, /Staff]
    severity: Critical                     # common key
    note: org_admin controls org management. Only /OrgAdm should have it.
    reference: https://wiki.example.com/iam/org-admin-policy
  - role: "site_admin"
    role-client: realm
    allowed: [/Staff]
    severity: High
- monitor: ServiceAccountWithGroup
  config:
  - group: "/(?!ServiceAccount).*"
    allowed: []
    allow_no_group: false
~~~

Do <b>not</b> emit one "- monitor:" block per rule: duplicate monitor class entries overwrite each other. A monitor class has exactly one entry with a config list.

### 6.3 Common monitor rule keys

| Key | Type | Required | Semantics |
|---|---|---|---|
| allowed | list[str] | <b>yes</b> (all monitors index it unconditionally) | Allowlist; regex-capable; matched against the check-specific entity name/path. See section 7. |
| severity | str | no | Case-insensitive one of Info, Low, Medium, High, Critical. Overrides the monitor's default severity for findings generated by this rule. Invalid value aborts the run with ValueError. |
| note | str | no | If truthy <b>and not exactly equal to</b> the template placeholder "A note on why a match is interesting. Will be part of the output on matches.", replaces the finding long_description. Empty string has no effect. |
| reference | str | no | If truthy <b>and not exactly equal to</b> the placeholder "A reference (e.g., a link) to further documentation. Will be part of the output on matches.", replaces the finding reference (default is empty string for every monitor). |

Severity resolution order for a finding (Monitor.generate_finding_with_severity_from_config): explicit Python override argument &gt; rule severity if key present &gt; monitor class DEFAULT_SEVERITY. For all 8 monitors DEFAULT_SEVERITY = Severity.Medium (numeric value 5).

### 6.4 Monitor-specific rule keys (summary)

| Monitor | Required rule keys | Optional rule keys |
|---|---|---|
| ClientWithSensitiveRole | role, role-client, allowed | severity, note, reference, ignore_full_scope_allowed (<b>required at runtime in kcwarden</b> - the code indexes it; the template always supplies it, default true) |
| ClientWithSensitiveScope | scope, allowed | severity, note, reference |
| GroupWithSensitiveRole | role, role-client, allowed | severity, note, reference |
| RoleWithSensitiveAssociatedRole | role, role-client, allowed | severity, note, reference |
| ServiceAccountWithSensitiveRole | role, role-client, allowed | severity, note, reference |
| ServiceAccountWithGroup | group, allowed, allow_no_group | severity, note, reference |
| ProtocolMapperWithConfig | protocol-mapper-type, matched-config, allowed | severity, note, reference |
| ProtocolMapperWithConfigOnClientScope | protocol-mapper-type, matched-config, allowed | severity, note, reference |

All keys use the literal hyphenated spelling shown.

### 6.5 Failure behaviour of bad configuration (verified)

| Situation | Behaviour |
|---|---|
| Config file missing auditors or monitors top-level key | KeyError, run aborts before loading the realm |
| auditors/monitors entry not a dict, or missing auditor/allowed/monitor/config key | AssertionError/KeyError |
| Monitor rule missing a required key | KeyError, aborts when that monitor runs |
| Rule severity invalid | ValueError, aborts when that finding is generated |
| Rule severity present but null | AttributeError (None.lower()) |
| role-client names a client that does not exist / has no roles | KeyError from db.get_all_client_roles()[role_client] |
| Unknown class name in config | silently ignored |
| Unknown extra keys in a rule | silently ignored (Go should reject or warn) |
| YAML syntactically invalid | yaml exception, run aborts |

Go reimplementation should turn all of these into validation errors with file/line/rule context, and should default ignore_full_scope_allowed and allow_no_group so that kcwarden-generated configs keep working.

### 6.6 Plugin directories

- CLI: --plugin-dir/-p on audit and generate-config-template, nargs="*" (zero or more space-separated directories), each validated with is_dir (argparse error 2 if not a directory).
- Requirements: each directory is a Python package (__init__.py present); its parent is appended to sys.path; subpackages also need __init__.py.
- Any non-abstract Auditor/Monitor subclass defined in those modules is collected; abstract classes (abc.ABC, unimplemented audit) are skipped; ImportError in one module is logged and skipped (ERROR level).
- generate-config-template includes plugin classes in the template (sorted by class name per directory, directories in CLI order, appended after all built-ins).
- Same-basename directories collide via sys.modules. A Go port should support plugin rule YAML or Go plugins; at minimum document that kcwarden plugin support is out of scope for a first Go version.

---

## 7. Matching, allowlist and regex semantics (must be replicated)

Three helper functions in database/helper.py define all matching. They are unusual and are a common source of false negatives; port them exactly or document any deviation.

### 7.1 matches_as_string_or_regex(input_string, string_or_regex) -> bool

~~~
1. if input_string == string_or_regex: return True        # exact, case-sensitive, whole-string
2. if the pattern contains at least one of the four characters  ?  !  +  *  :
       return re.match(compile(pattern), input_string) is not None   # PREFIX-anchored regex
3. otherwise: return False
4. on re.error: print "Interpreting input ... as regular expression resulted in an error. Treated as not matching."
   to stderr; return False
~~~

Consequences (verified experimentally against kcwarden.database.helper):

| input | pattern | result | why |
|---|---|---|---|
| sensitive-role | sensitive-role | True | exact match |
| sensitive-role | sensitive-role.* | True | '*' present -> regex re.match |
| sensitive-role-1 | sensitive-role$ | <b>False</b> | no ? ! + * -> treated as literal, never equal |
| sensitive-role-1 | ^sensitive-role$ | <b>False</b> | no trigger chars -> literal |
| abc | a.c | <b>False</b> | dot alone does not enable regex mode |
| abc | [a-z]+ | True | '+' triggers regex |
| org_admin | ^org_.* | True | '*' triggers regex; caret is redundant |
| oidc-usermodel-attribute-mapper | ^(?!oidc-usermodel-attribute-mapper).* | False | negative lookahead with ? and * works |
| anything | .* | True | match-all pattern |

Additional notes: regexes are <b>prefix-anchored</b> (re.match), not full-match and not search, so a pattern must include .* if it should match a substring at the end (docs examples like .*-sensitive-group$ rely on this). Matching is case-sensitive. There is no way to escape regex metacharacters except through the exact-match branch. A pattern that is a valid regex but has none of ? ! + * is silently treated as a literal. Go port option: implement exactly this quirky trigger-character rule for config compatibility, or implement "exact match, else regex if compilable" and document the difference; the former is recommended for drop-in config compatibility.

### 7.2 matches_list_of_regexes(input_string, re_list) -> bool

any(matches_as_string_or_regex(input_string, pattern) for pattern in re_list). Used for allowlists where the candidate is a single name: allowed entries are patterns, the entity name is the input.

### 7.3 regex_matches_list_entry(pattern_string, string_list) -> bool

any(matches_as_string_or_regex(list_entry, pattern_string) for list_entry in string_list). Used where the rule value is the pattern and the object owns a list of candidate strings: e.g. ClientWithSensitiveScope matches the rule scope against every entry of defaultClientScopes/optionalClientScopes; ServiceAccountWithGroup matches rule group against every assigned group path.

### 7.4 Role resolution (retrieve_roles_from_db_with_regex(db, role_client, role_name))

~~~
if role_client is None or role_client.lower() == "realm":
    return [realm_role for realm_role in all_realm_roles if matches_as_string_or_regex(realm_role.name, role_name)]
return [role for role in db.get_all_client_roles()[role_client].values()
        if matches_as_string_or_regex(role.name, role_name)]
~~~

- role-client comparison for realm is case-insensitive ("realm", "REALM", "Realm" all work); every other value is an exact, case-sensitive client name.
- An unknown client name raises KeyError (no graceful "no roles matched").
- The role name pattern is matched against the role name; role names are not trimmed/normalised.

### 7.5 Ignore-list and disabled-client semantics (api/auditor.py)

- _get_ignore_list() = config["auditors"][self.classname] (list of string-or-regex patterns).
- is_ignored_disabled_client(obj): only for Client instances; returns False if the client is enabled; otherwise returns the config value ignore_disabled_clients (truthy -> ignore). Non-Client objects always return False.
- is_not_ignored(obj): False if matches_list_of_regexes(obj.get_name(), ignore_list); False if disabled-client suppression applies; else True.
- Which monitors use it:
  - ClientWithSensitiveRole, ClientWithSensitiveScope: is_not_ignored(client) for the main entity - so additional auditors: entries for these monitor class names work as an ignore list (not included in the generated template, but functional).
  - GroupWithSensitiveRole: is_not_ignored(group) - ignore list matches the group <b>name</b> (the allowed list matches the group <b>path</b>).
  - RoleWithSensitiveAssociatedRole: is_not_ignored(container_role).
  - ServiceAccountWithSensitiveRole, ServiceAccountWithGroup: do <b>not</b> use is_not_ignored; they implement their own _should_consider_service_account (username allowlist + disabled owner client).
  - ProtocolMapperWithConfig: only is_ignored_disabled_client(client); the auditor ignore list is not consulted.
  - ProtocolMapperWithConfigOnClientScope: no ignore semantics at all (scopes have no enabled flag).
- ignore_disabled_clients also affects auditors through ClientAuditor.should_consider_client (is_not_ignored + not internal client). Monitors iterate the DB directly, so Keycloak-internal clients _system and admin-permissions are <b>not</b> auto-skipped by monitors; if a monitor rule can match them, they can be reported.

---

## 8. Realm-export data model (importer)

### 8.1 Input contract

The input is the JSON produced by Keycloak's realm export or by the download command (partial-export). The importer (database/importer.py) reads exactly these top-level keys:

| Key | Required | Default when absent | Consumed as |
|---|---|---|---|
| realm | <b>yes</b> (KeyError) | - | Realm.get_name() |
| clients | <b>yes</b> (KeyError) | - | list of Client |
| roles | <b>yes</b> (KeyError) | - | roles["realm"] list of RealmRole, roles["client"] dict client -> list of ClientRole |
| identityProviderMappers | <b>yes</b> (KeyError: idp_mappers = data["identityProviderMappers"]) | - | attached to IDPs by alias |
| scopeMappings | no | [] | realm-role assignments to scopes/clients |
| clientScopeMappings | no | {} | client-role assignments to scopes/clients |
| clientScopes | no | [] | ClientScope objects |
| users | no | [] | <b>ServiceAccount objects (all users!)</b> |
| groups | no | [] | top-level groups (subgroups recursive) |
| identityProviders | no | [] | IdentityProvider objects |

All other realm-representation keys (settings, attributes, authenticationFlows, components, password policies, keycloakVersion, ...) are kept inside the raw dict of the Realm object and only accessed by auditors through getters; the importer itself ignores them. A malformed/partial JSON will crash with KeyError on the required four keys - verified.

### 8.2 Loader steps (order matters for iteration determinism)

~~~
data = json.load(input_file)
realm = Realm(data); db.add_realm(realm)
scope_mappings = data.get("scopeMappings", [])
client_scope_mappings = data.get("clientScopeMappings", {})
for client in data["clients"]: db.add_client(Client(client, scope_mappings, client_scope_mappings, realm))
for scope in data.get("clientScopes", []): db.add_scope(ClientScope(scope, scope_mappings, client_scope_mappings, realm))
for user in data.get("users", []): db.add_service_account(ServiceAccount(user, realm))
for role in data["roles"]["realm"]: db.add_realm_role(RealmRole(role, realm))
for client_name, roles in data["roles"]["client"].items():
    for role in roles: db.add_client_role(ClientRole(role, realm, client_name))
for group in data.get("groups", []): add_group recursively (parents before children, depth-first)
idp_mappers = data["identityProviderMappers"]
for idp in data.get("identityProviders", []): db.add_identity_provider(IdentityProvider(idp, realm, idp_mappers))
~~~

### 8.3 InMemoryDatabase indexes

~~~
CLIENTS            = {clientId: Client}                     # insertion = JSON order
SCOPES             = {scopeName: ClientScope}
SERVICE_ACCOUNTS   = {username: ServiceAccount}             # all users, keyed by username
GROUPS             = {groupPath: Group}                     # subgroups keyed by their full path
REALMS             = {realmName: Realm}
REALM_ROLES        = {roleName: RealmRole}
CLIENT_ROLES       = {clientName: {roleName: ClientRole}}
IDENTITY_PROVIDERS = {alias: IdentityProvider}
~~~

"get all" returns dict.values() (insertion order); every lookup of a missing key raises KeyError. Duplicate keys overwrite silently. The database is single-realm in practice (the CLI loads one export), and audit.py/review.py keep a module-global instance.

### 8.4 Object mapping (fields used by monitors/CLI)

<b>Realm</b> wraps the whole dump; get_name() -> data["realm"]; get_realm() -> self. Monitors need it only for entity naming; realm-level getters belong to the realm auditors spec.

<b>Client</b> - constructed as Client(raw, scopeMappings, clientScopeMappings, realm); <b>mutates raw</b> by adding directly_assigned_roles = {"realm": [], "client": {}}, filled from scopeMappings (entries where entry.get("client") == clientId -> directly_assigned_roles["realm"] = entry["roles"], break after first) and from clientScopeMappings (for each role_client -> [mapping scopes], for each mapping with mapping.get("client") == clientId -> directly_assigned_roles["client"][role_client] = mapping["roles"]). Fields accessed (no defaults unless shown):

| getter | raw key | notes |
|---|---|---|
| get_name()/get_client_id() | clientId | required |
| is_public() | publicClient | required |
| is_enabled() | enabled | required |
| get_default_client_scopes() | defaultClientScopes | required |
| get_optional_client_scopes() | optionalClientScopes | required |
| has_full_scope_allowed() | fullScopeAllowed | required |
| get_directly_assigned_realm_roles() | injected | list |
| get_directly_assigned_client_roles() | injected | dict |
| get_protocol_mappers() | protocolMappers (default []) | builds ProtocolMapper objects on each call |
| get_attributes() | attributes | required (empty dict in exports) |
| has_service_account_enabled() | serviceAccountsEnabled | required |
| get_service_account_name() | derived: "service-account-" + clientId.lower() if service accounts enabled | used by protocol-mapper monitor |
| get_protocol() | protocol; on KeyError returns openid-connect for realm-specific/system clients, else RuntimeError | |
| is_oidc_client()/is_saml_client() | via protocol | |
| flow flags | standardFlowEnabled, implicitFlowEnabled, directAccessGrantsEnabled; device flow via attributes oauth2.device.authorization.grant.enabled == "true" | |
| get_redirect_uris() | redirectUris required | |
| get_root_url()/get_base_url() | optional .get | |
| get_web_origins() | default [] | |
| get_post_logout_redirect_uris() | attributes post.logout.redirect.uris, split on ## | |
| is_default_keycloak_client() | name in [account, account-console, admin-cli, broker, realm-management, security-admin-console] | |
| is_realm_specific_client() | realm == master and name endswith "-realm" and no protocol key | |
| is_keycloak_internal_client() | name in ["_system", "admin-permissions"] | |
| use_refresh_tokens(), get_access_token_lifespan_override(), get_client_session_idle_timeout_override() | attributes, defaults | auditor-side only |

<b>ClientScope</b> - constructed ClientScope(raw, scopeMappings, clientScopeMappings, realm); <b>mutates raw</b> adding roles = {"realm": [], "client": {}}; fills realm roles from scopeMappings entries where entry.get("clientScope") == scopeName (first match) and client roles from every clientScopeMappings[role_client] entry where mapping.get("clientScope") == scopeName. Getters: get_name() (required name), get_realm_roles(), get_client_roles(), get_protocol_mappers() (default []). Attributes are used by auditors only.

<b>RealmRole</b> - raw keys: name required; clientRole asserted False; composite required; composites default {}. Getters: get_name, is_client_role (asserts False!), is_composite_role, get_composite_roles.

<b>ClientRole</b> - same but clientRole asserted True; carries the owning client name from the importer: get_client_name(). __str__ = &lt;ClientRole: client[role] in Realm realm&gt;.

<b>ProtocolMapper</b> - raw keys name, protocol, protocolMapper, config (all required); created from client.protocolMappers or scope.protocolMappers. __str__ = &lt;ProtocolMapper: name in Realm realm&gt;.

<b>Group</b> - constructed recursively with parent pointer: Group(raw, realm, parent=None). Raw keys required: name, path, attributes, realmRoles, clientRoles, subGroups. Getters: get_name, get_path, get_parent, get_attributes, get_realm_roles (own), get_client_roles (own), get_effective_realm_roles() = set(own) | parent effective, returned as list(set) (<b>unordered</b>), get_effective_client_roles() = deepcopy(parent effective) extended per client (<b>deepcopy prevents mutating parents</b>; regression-tested), has_subgroups, get_subgroups.

<b>ServiceAccount</b> - raw keys: username required, serviceAccountClientId required, realmRoles default [], clientRoles optional (presence checked by has_client_roles(); absent -> {}), <b>groups required</b> (get_groups() is self._d["groups"], so a user without a groups key crashes KeyError: 'groups' - verified; Keycloak partial exports do include it). The importer makes <b>no distinction between service-account users and normal users</b>: every entry of users becomes a ServiceAccount. kcwarden's download uses partial-export, which only exports service-account users (see 10.4), so this is fine for downloaded files but produces false positives on a full realm export that includes human users. Go port must key on serviceAccountClientId != "".

<b>IdentityProvider</b> - raw keys: alias, providerId, enabled, config (required). Importer injects idpMappings = all IdentityProviderMapper objects from identityProviderMappers whose identityProviderAlias == alias. Getters: get_alias/get_name, get_provider_id, is_enabled, get_config, get_identity_provider_mappers, get_sync_mode (default "LEGACY"), is_saml_provider, and SAML config helpers (validateSignature, wantAssertionsEncrypted, wantAssertionsSigned, wantAuthnRequestsSigned, postBindingResponse - all "true" comparisons with default "false").

<b>IdentityProviderMapper</b> - raw: name, identityProviderAlias, identityProviderMapper, config (required).

### 8.5 Robustness gaps in the kcwarden importer (Go must not replicate)

1. Required keys crash instead of degrading: top-level realm/clients/roles/identityProviderMappers; Client fields clientId, publicClient, enabled, defaultClientScopes, optionalClientScopes, fullScopeAllowed, attributes, redirectUris, flow flags; Group fields; ServiceAccount username/serviceAccountClientId/groups.
2. No type validation: wrong JSON types produce Python TypeErrors later, in arbitrary places.
3. All users treated as service accounts (see above).
4. Client scopes referenced by defaultClientScopes/optionalClientScopes but missing from clientScopes cause KeyError in the monitors that call db.get_scope(name) (ClientWithSensitiveRole role-mapper lookups, ProtocolMapperWithConfig). Keycloak exports normally contain all scopes; a trimmed export may not.
5. Service-account user may reference a client absent from clients -> db.get_client(serviceAccountClientId) KeyError in service-account monitors.
6. Composite role referenced in composites but missing from DB -> KeyError in effective-role helpers; composite cycles -> infinite recursion.
7. Recomputed objects: ProtocolMapper and Group objects are created lazily per getter call, so object identity is unstable (used by only one code path: the identity check container_role is role in RoleWithSensitiveAssociatedRole, which is safe because both sides come from the same list).

---

## 9. Helper algorithms (database/helper.py)

### 9.1 Role containment and containers

_role_contains_role(contained, container):
- if contained is a client role: contained.name in container.composites.get("client", {}).get(contained.client_name, [])
- else: contained.name in container.composites.get("realm", []).

get_roles_containing_role(db, role) returns <b>the role itself plus every role that contains it, transitively</b>:

~~~
matching = [role]
for realm_role in all_realm_roles:
    if realm_role.is_composite_role() and _role_contains_role(role, realm_role):
        matching += get_roles_containing_role(db, realm_role)
for client in all_client_roles:
    for client_role in all_client_roles[client].values():
        if client_role.is_composite_role() and _role_contains_role(role, client_role):
            matching += get_roles_containing_role(db, client_role)
return matching
~~~

Properties and pitfalls:
- No visited set and no deduplication: a role can be returned multiple times when several composite paths reach it (e.g. A in B, A in C, B in C). Findings can therefore be duplicated by design accident; monitors do not dedupe. Verified on the test fixture: GroupWithSensitiveRole emits 6 findings for 5 distinct groups because sensitive-child-group is reached via both sensitive-role and sensitive_composite_role.
- Recursion depth is unbounded; a composite role cycle hangs/overflows.
- The role itself is always included, so callers subtract it where needed (the identity check in RoleWithSensitiveAssociatedRole).

### 9.2 Role-assignment predicates (all direct, no expansion)

~~~
_scope_contains_role(role, scope)            role in scope.realm_roles, or role in scope.client_roles[role.client]
_client_contains_directly_assigned_role(role, client)
                                             role in client.directly_assigned_roles["realm"],
                                             or role in client.directly_assigned_roles["client"][role.client]
_group_contains_role(role, group)            role in group.get_effective_realm_roles(),
                                             or role in group.get_effective_client_roles()[role.client]
_service_account_has_role(role, account)     role in account.realmRoles,
                                             or role in account.clientRoles[role.client]
~~~

### 9.3 Collection queries

| Function | Definition |
|---|---|
| get_scopes_containing_role(db, role) | every ClientScope for which _scope_contains_role holds (order = scope insertion order) |
| get_clients_with_scope(db, scope) | every Client with scope.name in defaultClientScopes or optionalClientScopes |
| get_clients_with_directly_assigned_role(db, role) | every Client with a direct assignment of the role |
| get_groups_containing_role(db, role) | every Group whose effective roles contain the role (includes ancestors' roles via effective view) |
| get_service_accounts_with_role(db, role) | every ServiceAccount whose <b>direct</b> realm/client roles include the role |
| get_service_accounts_in_group(db, group) | every ServiceAccount whose groups list contains group.path <b>exactly</b> (no subgroup inheritance on the membership side; inheritance is modelled on the role side) |

### 9.4 Effective roles (composite expansion)

get_effective_roles(db, role) returns {"realm": [...], "client": {client: [...]}}, starting with the role itself and recursively merging every composite child (by name lookup through the DB). Merging uses set union -> deduplicated. No cycle protection. Used for evidence only (client_service_account_effective_roles in the protocol-mapper monitor).

get_effective_roles_for_service_account(db, sa) = direct assignments expanded through composites + roles inherited from the SA's groups (each group's effective roles expanded through composites), merged with set union -> deduplicated. Used only for evidence in ProtocolMapperWithConfig.

### 9.5 Disabled/internal client helpers

| Helper | Definition |
|---|---|
| Client.is_default_keycloak_client() | clientId in {account, account-console, admin-cli, broker, realm-management, security-admin-console} |
| Client.is_keycloak_internal_client() | clientId in {_system, admin-permissions} |
| Client.is_realm_specific_client() | realm name == "master" and clientId endswith "-realm" and raw dict has no "protocol" key |
| Client.get_protocol() | raw protocol; if missing and client is realm-specific/internal -> "openid-connect"; else RuntimeError |

---

## 10. download command: Admin REST contract

### 10.1 Arguments (exact)

| Argument | Default | Notes |
|---|---|---|
| base_url (positional) | required | "The base URL of the Keycloak install, including /auth if appropriate". One trailing "/" is stripped with removesuffix("/"). |
| -r/--realm | required | realm to export |
| -a/--auth-realm | master | realm used for the token request |
| -m/--auth-method | required, choices password / client | password = resource-owner password grant; client = client_credentials (service account) |
| -u/--user | none | username for password grant |
| -t/--totp | false | prompt for TOTP code and include it in the password grant |
| --client-id | admin-cli | client id for both auth methods |
| --client-secret | env KCWARDEN_CLIENT_SECRET (default "") | client secret |
| -o/--output | "-" (stdout) | FileType("w", UTF-8), writes JSON with indent=4 |

### 10.2 Hard-coded URL templates (all in subcommands/download.py)

~~~
KC_TOKEN_AUTH        = "{}/realms/{}/protocol/openid-connect/token"
KC_CLIENT_LIST       = "{}/admin/realms/{}/clients/"          # defined, unused
KC_GROUP_LIST        = "{}/admin/realms/{}/groups/"           # defined, unused
KC_GROUP_DETAILS     = "{}/admin/realms/{}/groups/{}"         # defined, unused
KC_ROLE_LIST         = "{}/admin/realms/{}/roles"             # defined, unused
KC_ROLE_COMPOSITES   = "{}/admin/realms/{}/roles/{}/composites"  # defined, unused
KC_CLIENTSCOPE_LIST  = "{}/admin/realms/{}/client-scopes/"    # defined, unused
KC_CLIENTSCOPE_DETAILS = "{}/admin/realms/{}/client-scopes/{}/scope-mappings/realm"          # unused
KC_CLIENTSCOPE_COMPOSITE = "{}/admin/realms/{}/client-scopes/{}/scope-mappings/realm/composite"  # unused
KC_EXPORT_URL        = "{}/admin/realms/{}/partial-export?exportClients=true&exportGroupsAndRoles=true"
~~~

### 10.3 Authentication flow

Password grant:
~~~
password = env KCWARDEN_KEYCLOAK_PASSWORD if set, else getpass("Please enter the password for user <user>: ")
data = {username, password, grant_type: "password", client_id, client_secret}
if --totp: data["totp"] = input("Please enter the TOTP code: ")
POST {base_url}/realms/{auth_realm}/protocol/openid-connect/token   (form-encoded)
parse JSON; if no "access_token" key -> ValueError with the response body
~~~

Client-credentials grant:
~~~
client_secret = --client-secret if not None else env KCWARDEN_CLIENT_SECRET or ""
data = {grant_type: "client_credentials", client_id, client_secret}
same token endpoint and validation
~~~

Then:
~~~
POST {base_url}/admin/realms/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true
     Headers: Authorization: Bearer <token>
json.dump(export, output, indent=4)
return None   -> process exit code 0
~~~

Implementation quality notes (from reading the code; do not replicate in Go):
- No request timeouts, no TLS-verification control, no retries, no User-Agent, no proxy support.
- The JSON-parse error handler catches <code>requests.RequestException</code> around <code>req.json()</code>, which is the wrong exception type; malformed JSON responses raise an uncaught <code>json.JSONDecodeError</code> with a traceback.
- HTTP status codes are not checked; Keycloak error bodies are parsed and reported only through the "no access_token" ValueError.
- Password-grant <code>client_secret</code> is always sent (empty string for public clients such as admin-cli), and <code>get_password</code> is called even if <code>--user</code> is empty.
- Only one trailing slash is removed from base_url; "/auth" prefixes work because all URLs are appended to the raw base URL.
- Unused constants (client/group/role/client-scope list endpoints) show a planned feature (resolving composite roles for users) that was never implemented (TODO comment: "Do we have checks for groups?").

### 10.4 Keycloak-side semantics of partial-export (verified against Keycloak source)

<code>POST /admin/realms/{realm}/partial-export</code> is implemented by <code>RealmAdminResource.partialExport</code> and calls
<code>exportRealm(realm, new ExportOptions(false, clientsExported, groupsAndRolesExported, clientsExported, true), ...)</code>.
Reading <code>ExportOptions</code> (server-spi-private, org.keycloak.exportimport):

| ExportOptions field | Value | Consequence |
|---|---|---|
| usersIncluded | <b>false</b> | regular users are NOT in the export |
| clientsIncluded | true (kcwarden passes exportClients=true) | clients are exported |
| groupsAndRolesIncluded | true (kcwarden passes exportGroupsAndRoles=true) | groups and roles are exported |
| onlyServiceAccountsIncluded | true (kcwarden passes exportClients=true) | only service-account users are exported (when clients are exported) |
| partial | true | partial export semantics |

That matches the kcwarden importer assumption that every entry under users is a service account, and it is why the test fixtures (generated from Keycloak 21.1.1) contain only service-account users. Required Keycloak permissions: manage-realm for partial-export itself; groups list permission when groups/roles are exported; client view permission when clients are exported. Keycloak returns 403 otherwise; kcwarden surfaces that as a JSON parse failure / ValueError, not as a clean error.

Go integration options (pick one):
1. Extend keyclohack's existing authenticated admin path: after obtaining an admin token (supplied or brute-forced), fetch <code>/admin/realms/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true</code>, keep the JSON in memory and feed the realm-export audit. This is the natural fit; the HTTP client already has retries/timeouts/rate limiting.
2. Add a dedicated <code>keyclohack realm export --realm X -o realm.json</code> subcommand mirroring kcwarden download, reusing keyclohack's admin auth flags (--admin-user/--admin-password/--admin-token/--admin-client-id) and adding TOTP/env support.
3. Offline mode: <code>keyclohack realm audit realm.json</code> reads a previously downloaded export (no auth/network). Recommended as the base feature; the download path is a convenience wrapper.

---

## 11. review command: permission matrix

<code>review</code> is a small auxiliary command (docs: "not part of the main scope ... only partly maintained"). Algorithm (subcommands/review.py):

1. Load the realm dump into the global in-memory database.
2. <code>service_accounts = [sa.get_username() for sa in DATABASE.get_all_service_accounts()]</code> - every user entry of the export (importer labels them all service accounts).
3. For every realm role (in <code>roles.realm</code> order): build a one-off config <code>{"monitors": {"ServiceAccountWithSensitiveRole": [{"role": role.name, "role-client": "realm", "allowed": [], "severity": "INFO"}]}}</code>, instantiate the monitor, run it, and for every finding set <code>row[finding.offending_object.get_name()] = finding.additional_details["matched_by"]</code>.
4. Same for every client role, with <code>role-client</code> = client name, rows keyed <code>"&lt;client&gt;.&lt;role&gt;"</code> (realm roles are keyed <code>"realm.&lt;role&gt;"</code>).
5. Output CSV with header <code>["role"] + service_account_usernames</code> and one row per role; empty cell = no relationship, <code>role</code> = directly/compositely assigned role match, <code>group</code> = matched through group membership (group findings overwrite role findings for the same cell because the group loop runs last inside the monitor).

Practical caveats:
- The matrix reuses the monitor engine, so it inherits composite-role and group-inheritance semantics (and its bugs); it does not expand roles that are reachable only via the realm default role unless the SA actually carries the composite role (default-roles-... is a composite role included in every user's realmRoles by Keycloak, so it appears in the matrix).
- All users are rows (for a partial export: exactly the service accounts).
- No sorting, no deduplication, CRLF line endings from Python's csv module, cells quoted only when needed.
- Severity is forced to INFO so findings are never filtered; no note/reference.
- Verified fixture output excerpt (realm lint-test, 9 service accounts):

~~~
role,service-account-...-recursive-sensitive-group,...,service-account-service-account-client-with-service-account-in-sensitive-subgroup
realm.sensitive_composite_role,group,,,group,role,role,,,group
realm.sensitive-default-role,role,role,role,role,role,role,role,role,role
realm.uma_authorization,role,role,role,role,role,role,role,role,role
realm.offline_access,role,role,role,role,role,role,role,role,role
realm.default-roles-lint-test,role,role,role,role,role,role,role,role,role
realm.normal_role,group,,group,group,role,role,,,group
realm.recursive_sensitive_composite_role,group,,,group,role,,,,
realm.sensitive-role,group,group,,group,role,role,role,,group
realm-management.view-users,,,,,,,,,
~~~

(The mass "role" cells for offline_access/uma_authorization/sensitive-default-role are the default-roles composite expansion, not a bug.)

A Go port can either omit review or implement it as <code>keyclohack realm review --format csv</code>; it is low value for a scanner but cheap once the monitor engine exists.

---

## 12. Findings (Result), evidence and output formats

### 12.1 Severity

~~~
class Severity(IntEnum):
    Info = 0      # CVSS "None"
    Low = 2
    Medium = 5
    High = 7
    Critical = 9
~~~

- Ordered by numeric value; filtering is <code>finding.severity &gt;= min_severity</code>.
- Serialized name is Python enum <code>.name</code>: <code>Info</code>, <code>Low</code>, <code>Medium</code>, <code>High</code>, <code>Critical</code> (CamelCase) in JSON/CSV/text.
- CLI accepts upper-case only: <code>INFO, LOW, MEDIUM, HIGH, CRITICAL</code> (argparse choices).
- Config accepts any case via <code>get_severity_by_name(name) = Severity[name.lower().capitalize()]</code>; invalid names raise <code>ValueError</code>.
- Go mapping: keyclohack has five levels info/low/medium/high/critical - direct 1:1 mapping (kcwarden numeric values are irrelevant except ordering).

### 12.2 Result fields and to_dict order

| # | key | source |
|---|---|---|
| 1 | fingerprint | sha256 hex (below) |
| 2 | severity | enum name |
| 3 | realm | offending_object.get_realm().get_name() |
| 4 | entity | offending_object.get_name() |
| 5 | entity_type | offending_object class name (Client, ClientScope, Group, ServiceAccount, RealmRole, ClientRole, Realm, IdentityProvider) |
| 6 | reporting_auditor | auditor/monitor class name |
| 7 | short_description | monitor SHORT_DESCRIPTION (no override support) |
| 8 | long_description | monitor LONG_DESCRIPTION, replaced by rule note |
| 9 | reference | monitor REFERENCE (all monitors: empty string), replaced by rule reference |
| 10 | additional_details | dict of evidence (monitor-specific, see section 13) |

### 12.3 Fingerprint

~~~
fp_dict = {
  "realm": str(realm.name),
  "entityname": str(offending_object.get_name()),
  "entitytype": str(offending_object.get_type()),
  "auditor": str(reporting_auditor),
  "details": additional_details,
}
fingerprint = sha256(json.dumps(fp_dict, sort_keys=True).encode("utf-8")).hexdigest()
~~~

- Python json default separators are used (", " and ": ") and ensure_ascii=True, so a byte-identical Go fingerprint requires the same serialization details.
- <b>Fingerprints are not stable for some monitors</b>: additional_details can contain lists built from Python sets (group effective roles) or unsorted role-name lists, and json.dumps(sort_keys=True) sorts dict keys only, not list elements. Verified experimentally: the same GroupWithSensitiveRole finding produced fingerprint <code>e2238c2b...</code> under PYTHONHASHSEED=1 and <code>97b944e2...</code> under PYTHONHASHSEED=2 (effective_realm_roles order swapped). Go port must canonicalise evidence (sort every nested string slice) before hashing, and should document that its fingerprints differ from kcwarden's.
- Fingerprint is only used as a stable per-finding identifier (e.g. for baseline/dedup tooling); the CLI itself just prints it.

### 12.4 JSON output (<code>--format json</code>)

~~~
json.dump([finding.to_dict() for finding in filtered_findings], output_file, indent=4)
~~~

- Top-level JSON array, pretty-printed with 4 spaces, no trailing newline.
- Field order as listed in 12.2; <code>additional_details</code> is a nested JSON object; severity CamelCase.
- Empty result = <code>[]</code>.

### 12.5 CSV output (<code>--format csv</code>)

- <code>csv.DictWriter(output_file, fieldnames=ALL_HEADERS, dialect="excel")</code>; header exactly:
<code>fingerprint,severity,realm,entity,entity_type,reporting_auditor,short_description,long_description,reference,additional_details</code>
- <code>additional_details</code> is serialised with Python <code>str(dict)</code>, i.e. <b>single quotes and Python repr</b>, e.g.
<code>{'monitored_role': '&lt;RealmRole: sensitive-role in Realm lint-test&gt;', 'matched_role': ...}</code>.
- Excel dialect: fields quoted only when needed; line terminator CRLF.
- Go port: emit proper JSON in that cell (document divergence) or replicate repr; CSV consumers are rare.

### 12.6 Text output (default <code>--format txt</code>)

Rich <code>Table(show_lines=True)</code> with columns Severity, Type, Object, Summary, Description (short_description); one row per finding; long_description is wrapped by rich. If there are no findings: <code>No issues found 🥳</code> (bold text; emoji included even when redirected; ANSI colour only on a TTY). Box-drawing characters are used, so the output is not plain ASCII.

Go port: keyclohack already has a console renderer; a realm-guardrail module can emit ordinary findings through it instead of replicating the rich table. Only replicate the txt/csv/json triad if a drop-in kcwarden-compatible mode is desired.

### 12.7 Filtering/exit-code summary

- <code>--min-severity</code> filters before rendering and before counting for <code>--fail-on-findings</code>.
- Exit 42 only if <code>--fail-on-findings</code> AND surviving findings &gt; 0.
- Findings order is auditor execution order (section 5.1), not severity-sorted.

---

## 13. The eight monitors (complete spec)

Common to all monitors:

- Base class: <code>Monitor(Auditor, ABC)</code>; <code>HAS_CUSTOM_CONFIG = True</code>; a monitor must define <code>CUSTOM_CONFIG_TEMPLATE</code> (a dict) or template generation raises NotImplementedError.
- Rule source: <code>config["monitors"][ClassName]</code>; empty/missing -> no-op.
- Default severity: <b>Medium</b> for all eight.
- Reference: <code>""</code> for all eight (docs URLs exist, but the code has no reference strings).
- Finding construction: <code>generate_finding_with_severity_from_config(entity, rule, additional_details, ...)</code>; severity from rule <code>severity</code> (missing -> default); <code>long_description</code> replaced by rule <code>note</code> unless note is falsy or equals the placeholder; <code>reference</code> replaced by rule <code>reference</code> unless falsy/placeholder.
- Placeholder-skip: each monitor compares its primary config value to the exact placeholder string from its template and skips that rule (so an unedited generated template is a no-op). Placeholders are quoted per monitor below.
- <code>additional_details</code> strings for roles use the objects' <code>__str__</code>: <code>&lt;RealmRole: name in Realm realm&gt;</code> / <code>&lt;ClientRole: client[name] in Realm realm&gt;</code> / <code>&lt;ProtocolMapper: name in Realm realm&gt;</code>.
- No monitor catches exceptions, validates config, deduplicates findings or sorts evidence lists.

### 13.1 ClientWithSensitiveRole

- File: kcwarden/monitors/client/client_with_sensitive_role.py; docs: docs/monitors/client_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected client uses monitored sensitive role</b>
- LONG: In the configuration, you have defined this role to be sensitive, and defined a set of expected clients that are allowed to use it. An unexpected client has been detected that has been assigned this role as part of an optional or default scope. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
role: "Role name or regular expression"
role-client: "Client name (set to 'realm' for realm roles). No regular expression support"
ignore_full_scope_allowed: true
~~~
- Config keys: <code>role</code> (regex-capable, role-name pattern; placeholder "Role name or regular expression"), <code>role-client</code> (exact client name; "realm" case-insensitive for realm roles), <code>allowed</code> (client-name allowlist, regex-capable), <code>ignore_full_scope_allowed</code> (bool, required by the code, template default true; when true the full-scope branch below is skipped entirely).
- Helper sub-logic:
  - role mapper types: exactly <code>oidc-usermodel-client-role-mapper</code> and <code>oidc-usermodel-realm-role-mapper</code> (<code>_protocol_mapper_is_role_mapper</code>).
  - <code>_get_role_mappers_for_client(client)</code>: directly attached mappers of those types.
  - <code>_get_role_mapping_default_scopes_for_client(client)</code> / <code>..._optional_..._</code>: names of the client's default/optional scopes that contain at least one mapper of those types (duplicates possible if a scope has two role mappers: the scope name is appended once per matching mapper).
  - <code>_client_has_some_way_of_mapping_roles(client)</code>: any of the three above non-empty.
- Algorithm, per rule:
  1. Skip if <code>role == "Role name or regular expression"</code>.
  2. Resolve roles via <code>retrieve_roles_from_db_with_regex</code> (exact role-client "realm" case-insensitive; role string-or-regex).
  3. For each resolved role R: <code>final = containers(R)</code> (R plus all composite containers, duplicates possible).
  4. Direct-assignment branch: for each C in final, for each client in <code>get_clients_with_directly_assigned_role(C)</code>: report if <code>is_not_ignored(client)</code> AND client name not matching <code>allowed</code> AND <code>_client_has_some_way_of_mapping_roles(client)</code>. Evidence: <code>{"monitored_role": str(R), "matched_by": "RoleAssignmentToClient", "client_roles": client.get_directly_assigned_client_roles(), "realm_roles": client.get_directly_assigned_realm_roles()}</code>.
  5. Scope branch: scopes = for each C in final, <code>get_scopes_containing_role(C)</code> concatenated (duplicates possible); for each scope, for each client in <code>get_clients_with_scope(scope)</code>: report if <code>is_not_ignored(client)</code> AND not allowed AND <code>_client_has_some_way_of_mapping_roles(client)</code>. Evidence: <code>{"monitored_role": str(R), "matched_by": "clientScope", "matched_scope": scope.get_name(), "default_scopes": client.get_default_client_scopes(), "optional_scopes": client.get_optional_client_scopes()}</code>.
  6. Full-scope branch, only if <code>ignore_full_scope_allowed</code> is falsy: for every client in DB with <code>is_not_ignored(client)</code> AND not allowed AND <code>client.is_oidc_client()</code> AND <code>client.has_full_scope_allowed()</code>:
     - for each directly attached role mapper: evidence <code>{"monitored_role": str(R), "matched_by": "full_scope_allowed_and_directly_assigned_role_mapper", "matched_role_mapper_name": mapper.name, "matched_role_mapper_type": mapper.protocolMapper}</code> (one finding per mapper);
     - for each default scope with a role mapper: <code>matched_by: full_scope_allowed_and_default_scope_with_role_mapper, matched_scope: scopeName</code> (one per occurrence - duplicate scope names produce duplicate findings);
     - for each optional scope with a role mapper: <code>matched_by: full_scope_allowed_and_optional_scope_with_role_mapper, matched_scope</code>.
     This branch deliberately does <b>not</b> verify that the sensitive role is reachable by the client; it reports "client has full scope + role mapper = every role can be mapped". It is the main false-positive source (57 of 62 findings on the fixture came from this branch when enabled with an empty allowlist).
- Edge cases / known behaviour:
  - One client can produce several findings from the same rule (different branches, different container roles, different matched scopes).
  - Branches 4/5 require both role assignment and role-mapper plumbing; the "roles" default client scope (which contains the two role mappers) satisfies the mapper requirement for almost every real realm, so in practice branches 4/5 often reduce to "the client has a scope/assignment containing the role".
  - <code>_get_role_mapping_*_scopes_for_client</code> calls <code>DB.get_scope(name)</code> -> KeyError if a client references a missing scope, and repeated scope names are appended per mapper.
  - Disabled clients: controlled by <code>ignore_disabled_clients</code> via <code>is_not_ignored</code>; internal clients <code>_system</code>/<code>admin-permissions</code> are not skipped.
  - Config template sets <code>ignore_full_scope_allowed: true</code>, so a generated-but-unedited config would skip branch 6 even if the placeholder rule were active; a real rule must decide this flag explicitly.
- Unit tests (tests/monitors/client/test_client_with_sensitive_role.py): helper tests for mapper detection; a 48-case parametrised truth table over (role direct, role default scope, role optional scope, role composite direct, role composite scope, role full scope, mapper direct, mapper default scope, mapper optional scope) asserting exact finding counts (0-5) and the presence of the expected <code>matched_by</code> values/scopes. It documents the intended semantics: branches 4/5 fire once per role/mapper combination regardless of how many mappers exist; branch 6 fires once per mapper occurrence.
- Fixture run (config: role sensitive-role/realm, allowed [], ignore_full_scope_allowed false): 62 findings; with ignore_full_scope_allowed true: 5 findings. (Order-of-magnitude evidence; exact numbers depend on the config.)
- Docs example:
~~~
monitors:
- monitor: ClientWithSensitiveRole
  config:
  - role: "org_admin"
    severity: Critical
    role-client: realm
    allowed: [admin_backend]
    note: org_admin controls access to org management. Only admin_backend should have it.
~~~

### 13.2 ClientWithSensitiveScope

- File: kcwarden/monitors/client/client_with_sensitive_scope.py; docs: docs/monitors/client_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected client uses monitored sensitive scope</b>
- LONG: In the configuration, you have defined this scope to be sensitive, and defined a set of expected clients that are allowed to use it. An unexpected client has been detected that has been assigned this scope as either optional or default scope. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
scope: "scope name or regular expression"
~~~
- Config keys: <code>scope</code> (regex-capable; placeholder "scope name or regular expression"), <code>allowed</code> (client-name allowlist).
- Algorithm, per rule:
  1. Skip if <code>scope == "scope name or regular expression"</code>.
  2. For each client in DB: if not <code>is_not_ignored(client)</code> -> skip; if <code>regex_matches_list_entry(scope, client.defaultClientScopes)</code> OR <code>regex_matches_list_entry(scope, client.optionalClientScopes)</code>, and client name does not match <code>allowed</code> -> emit finding.
  3. Evidence: <code>{"monitored_scope": scope, "default_scopes": [...], "optional_scopes": [...]}</code>.
- Deliberate behaviour: does not check the scope's <code>include.in.token.scope</code> attribute (docs explain: scope assignments matter for other reasons too, and enforcing it would create false negatives).
- Edge cases: at most one finding per client per rule (OR of both lists); a scope matched via regex is echoed literally as <code>monitored_scope</code> (not the concrete scope name); disabled-client suppression works through <code>is_not_ignored</code>; no mapper requirements.
- Unit tests: default scope, optional scope, regex match, allowlist exact, allowlist regex, and a parametrised disabled-client test ((ignore=True,enabled=False)->0, (True,True)->1, (False,False)->1).
- Fixture run (scope benign-scope, allowed []): 1 finding (client-with-benign-scope).
- Docs example:
~~~
monitors:
- monitor: ClientWithSensitiveScope
  config:
  - scope: interesting_scope
    allowed: [allowed_client]
    note: This scope should only be assigned to allowed_client
    severity: Medium
~~~

### 13.3 GroupWithSensitiveRole

- File: kcwarden/monitors/group/group_with_sensitive_role.py; docs: docs/monitors/group_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected group has sensitive role assigned</b>
- LONG: In the configuration, you have defined this role to be sensitive, and defined a set of expected groups that are allowed to use it. An unexpected group has been detected that has been assigned this role as part of an optional or default scope. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact):
~~~
allowed: [/group-path, /group/subgroup, "/group-name-(regex|support)"]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
role: "Role name or regular expression"
role-client: "Client name (set to 'realm' for realm roles). No regular expression support"
~~~
(the <code>allowed</code> placeholder is overridden by the monitor to show group-path syntax)
- Config keys: <code>role</code>, <code>role-client</code>, <code>allowed</code> (group <b>paths</b>, regex-capable).
- Algorithm, per rule:
  1. Skip if role is the placeholder.
  2. Resolve roles (string-or-regex role name, exact role-client).
  3. For each resolved role R: for each contained role C in <code>containers(R)</code>: for each group in <code>get_groups_containing_role(C)</code> (all groups in DB, including subgroups; group qualifies when C is in its <b>effective</b> realm/client roles, i.e. own roles plus all ancestors' roles):
     - skip if <code>matches_list_of_regexes(group.get_path(), allowed)</code>;
     - skip if not <code>is_not_ignored(group)</code> (auditor ignore list matches group NAME, disabled-client logic irrelevant);
     - else emit finding with evidence <code>{"monitored_role": str(R), "matched_role": str(C), "directly_assigned_realm_roles": group.get_realm_roles(), "directly_assigned_client_roles": group.get_client_roles(), "effective_realm_roles": group.get_effective_realm_roles(), "effective_client_roles": group.get_effective_client_roles()}</code> (effective_* are unordered lists built from Python sets).
- Edge cases / known behaviour:
  - Duplicates: verified on fixture - 6 findings for 5 distinct groups (sensitive-child-group reported once via sensitive-role and once via sensitive_composite_role). No dedup in code.
  - Inherited roles: a group whose parent has the sensitive role is reported even if it has no direct assignment (effective roles); a subgroup of a sensitive group is reported because roles inherit downward.
  - Allowed list uses group path; docs examples show /OrgAdm, /group/subgroup and regex.
  - Group ignore list (optional auditors: entry for GroupWithSensitiveRole) matches the group name, not path.
- Unit tests (tests/monitors/group/test_group_with_sensitive_role.py): 7 mock-based tests - direct realm role, client role, composite role, allowed group path, regex role name (2 findings), multiple monitor definitions (2), skip template placeholder. No fixture-based test for this monitor; fixture result above was produced during this research.
- Docs example as in section 6.2.

### 13.4 RoleWithSensitiveAssociatedRole

- File: kcwarden/monitors/role/role_with_sensitive_associated_role.py; docs: docs/monitors/role_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected composite role includes sensitive role</b>
- LONG: In the configuration, you have defined this role to be sensitive, and defined a set of expected composite roles that are allowed to include it. An unexpected composite role has been detected that contains the sensitive role, directly or transitively. Anyone assigned that composite role will also receive the sensitive role. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
role: "Role name or regular expression"
role-client: "Client name (set to 'realm' for realm roles). No regular expression support"
~~~
- Config keys: <code>role</code>, <code>role-client</code>, <code>allowed</code> (container/composite role names, regex-capable).
- Algorithm, per rule:
  1. Skip if <code>role == "Role name or regular expression"</code>.
  2. Resolve monitored roles.
  3. For each resolved role R: <code>containers = get_roles_containing_role(R)</code>; for every container C:
     - skip if <code>C is R</code> (identity, not name);
     - skip if <code>matches_list_of_regexes(C.get_name(), allowed)</code>;
     - skip if not <code>is_not_ignored(C)</code> (ignore list by role name);
     - else emit finding on <b>C</b> with evidence <code>{"monitored_role": str(R), "container_role": str(C), "container_role_composites": C.get_composite_roles()}</code>.
  4. Transitivity: both intermediate and outer composites are reported (unit test: sensitive-role &lt;- intermediate-role &lt;- outer-role -> 2 findings).
- Edge cases: no finding when the role is not contained in any composite (only the role itself, which is skipped); duplicates possible if the containers list contains a role twice (reachable through multiple composite paths); client roles supported via role-client (unit test with client role of a client); allowlist compares the container role name only (not client-qualified).
- Unit tests (tests/monitors/role/test_role_with_sensitive_associated_role.py): composite realm role, allowed container, no composites, client role case, transitive chain (asserts intermediate+outer), regex role, multiple definitions, skip placeholder.
- Fixture run (role sensitive-role/realm, allowed []): 3 findings - sensitive_composite_role, recursive_sensitive_composite_role, client-role-containing-sensitive-realm-role (the client role is a composite containing the realm role). With allowed [sensitive_composite_role]: 2 findings.
- Docs example: role org_admin, allowed [admin], note.

### 13.5 ServiceAccountWithSensitiveRole

- File: kcwarden/monitors/service_account/service_account_with_sensitive_role.py; docs: docs/monitors/service_account_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected service account uses monitored sensitive role</b>
- LONG: In the configuration, you have defined this role to be sensitive, and defined a set of expected service accounts that are allowed to use it. An unexpected service account has been detected that has been assigned this role as part of an optional or default scope. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact; note the lowercase "role" in the placeholder):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
role: "role name or regular expression"
role-client: "Client name (set to 'realm' for realm roles). No regular expression support"
~~~
- Config keys: <code>role</code>, <code>role-client</code>, <code>allowed</code> (service-account <b>usernames</b>, regex-capable).
- Eligibility (_should_consider_service_account): returns True when the username does NOT match <code>allowed</code> AND the owner client (looked up as <code>DB.get_client(service_account.get_client_id())</code>) is not suppressed by the disabled-client setting. It does not consult the auditor ignore list. Owner-client lookup KeyErrors if the client is absent.
- Algorithm, per rule:
  1. Skip if role equals the lowercase placeholder (case-sensitive comparison; a rule with "Role name or regular expression" is NOT skipped).
  2. Resolve roles; for each R: <code>final = containers(R)</code>; collect <code>groups = union of get_groups_containing_role(C) for C in final</code>.
  3. Role path: for each C in final, for each service account with a direct assignment of C (<code>get_service_accounts_with_role</code>): if eligible, emit finding with evidence <code>{"monitored_role": str(R), "matched_role": str(C), "matched_by": "role", "service_account_realm_roles": sa.get_realm_roles(), "service_account_client_roles": sa.get_client_roles()}</code>.
  4. Group path: for each group G in <code>groups</code>, for each service account whose <code>groups</code> list contains G.path exactly (<code>get_service_accounts_in_group</code>): if eligible, emit finding with evidence <code>{"monitored_role": str(R), "matched_by": "group", "service_account_groups": sa.get_groups()}</code>.
  5. No deduplication: an account that has both a direct/composite role and a group path (or is reachable via several container roles) can appear in multiple findings.
- Why containers matter: the direct-assignment check only looks at the account's own realmRoles/clientRoles, so a composite role containing the sensitive role is caught by iterating all containers; group-inherited roles are caught by the group path.
- Unit tests (tests/monitors/service_account/test_service_account_with_sensitive_role.py): fixture-based expectations with role sensitive-role/realm: 7 findings (list of usernames asserted) for allowed []; 6 with one allowlisted account; 4 with regex allowlist <code>service-account-client-with-service-account-with-.*</code>; 16 with role regex <code>.*-role$</code>; disabled-client parametrisation: ignore_disabled_clients True -> 6, False -> 7, None -> 7 (test comments mentioning 4/5 are stale; assertions are 6/7). Plus mock tests for _should_consider_service_account and disabled-client helper.
- Fixture evidence samples (role sensitive-role, allowed [], ignore_full_scope not applicable):
  - role path: entity <code>service-account-client-with-service-account-with-sensitive-composite-role</code>, details <code>{"monitored_role": "&lt;RealmRole: sensitive-role in Realm lint-test&gt;", "matched_role": "&lt;RealmRole: sensitive_composite_role in Realm lint-test&gt;", "matched_by": "role", "service_account_realm_roles": ["sensitive_composite_role","default-roles-lint-test"], "service_account_client_roles": {}}</code>
  - group path: entity <code>...in-subgroup-of-sensitive-composite-group</code>, details <code>{"monitored_role": "...", "matched_by": "group", "service_account_groups": ["/recursive-sensitive-composite-group/subgroup-of-recursive-sensitive-composite-group"]}</code>
- Docs example: ring_bearer / realm / allowed [service-account-frodo].

### 13.6 ServiceAccountWithGroup

- File: kcwarden/monitors/service_account/service_account_with_group.py; docs: docs/monitors/service_account_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Service Account in unexpected group</b>
- LONG: In the configuration, you have defined rules for which groups service accounts are allowed to be assigned to. This service account violates these rules. If this is a mistake, add an exclusion in the configuration.
- Template rule (exact):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
group: "/group path or regular expression"
allow_no_group: true
~~~
- Config keys: <code>group</code> (group <b>path</b> pattern, regex-capable; placeholder "/group path or regular expression"), <code>allow_no_group</code> (bool, required by the code, template default true), <code>allowed</code> (service-account usernames, regex-capable).
- Algorithm, per rule:
  1. Skip if <code>group == "/group path or regular expression"</code>.
  2. For every service account in the DB:
     - skip if username matches <code>allowed</code> or if its owner client is disabled and <code>ignore_disabled_clients</code> is enabled;
     - let assigned = sa.get_groups();
     - if <code>allow_no_group</code> is false AND assigned == []: emit finding, then <code>continue</code> (the second test is skipped);
     - if <code>regex_matches_list_entry(group, assigned)</code> (rule pattern vs each assigned path): emit finding.
  3. Evidence: <code>{"monitored_group": group, "assigned_groups": assigned}</code> (identical for both cases).
- Semantics clarification (docs are slightly misleading): <code>allow_no_group=false</code> enforces "every eligible service account must be in at least one group", it does not enforce "must be in the monitored group". Combined with a group pattern such as <code>/(?!ServiceAccount).*</code> + allow_no_group false + allowed [], the rule means "no service account may be in any group other than /ServiceAccount*, and none may be groupless". Note that the negative-lookahead pattern works only because it contains ? and * (the regex trigger characters, section 7.1).
- Edge cases: exactly one finding per account per rule (the empty-group case continues); a groupless account when allow_no_group=true produces no finding; disabled-client suppression needs the owner client to exist.
- Unit tests (tests/monitors/service_account/test_service_account_with_group.py): fixture tests - group /sensitive-group allow_no_group true -> 1 finding (specific username asserted); allow_no_group false -> 5 findings; allowlist exact -> 0; allowlist regex <code>.*-sensitive-group$</code> -> 0; two definitions (/sensitive-group + /benign-group) -> 2; group regex <code>.*sensitive.*</code> -> 4; additional_details contains monitored_group and assigned_groups. Plus mock tests.
- Fixture evidence sample: entity <code>service-account-client-with-service-account-in-sensitive-group</code>, details <code>{"monitored_group": "/sensitive-group", "assigned_groups": ["/sensitive-group"]}</code>.

### 13.7 ProtocolMapperWithConfig

- File: kcwarden/monitors/protocol_mapper/protocol_mapper_with_config.py; docs: docs/monitors/protocol_mapper_monitor.md; subcheck: kcwarden/monitors/subchecks/protocol_mapper.py
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected use of Protocol Mapper detected</b>
- LONG: In the configuration, you have defined a specific type of Protocol Mapper to be sensitive. An unexpected use of this protocol mapper has been detected. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
protocol-mapper-type: "mapper name or regular expression"
matched-config:
  config-key (no regular expression): Matched config value (string or regular expression)
  hint: you can also leave this dictionary empty to match all mappers of the defined type
~~~
- Config keys: <code>protocol-mapper-type</code> (pattern matched against the JSON field <code>protocolMapper</code>; placeholder "mapper name or regular expression"), <code>matched-config</code> (dict; keys compared exactly, values string-or-regex; every key must exist and match; empty dict matches all mappers of the type; the template's two keys are placeholders - a rule that forgets to replace them matches nothing), <code>allowed</code> (client names, regex-capable).
- Matching subcheck <code>protocol_mapper_matches_config(mapper, type, dict)</code>:
  1. <code>matches_as_string_or_regex(mapper.protocolMapper, type)</code> else no match;
  2. for each (key, value) in dict: key must be present in mapper.config; then <code>matches_as_string_or_regex(mapper.config[key], value)</code>; any failure -> no match.
- Algorithm, per rule:
  1. Skip if type is the placeholder.
  2. For each client in DB order: skip if client name matches <code>allowed</code>; skip if <code>is_ignored_disabled_client(client)</code> (note: the auditor ignore list is not consulted by this monitor).
  3. Direct branch: for each mapper in client.get_protocol_mappers(): if match -> finding with <code>matched_by = "client_defined_mapper"</code>.
  4. Default-scope branch: for each scope name in client.get_default_client_scopes(): for each mapper in DB.get_scope(name).get_protocol_mappers(): if match -> finding with <code>matched_by = "default_scope_defined_mapper", matched_scope = scope name</code>.
  5. Optional-scope branch: same with <code>optional_scope_defined_mapper</code>.
  6. One finding per matching mapper occurrence; a mapper seen via two scopes or via direct attachment + scope produces several findings.
- Evidence (_generate_additional_details): <code>{"matched_by": ..., "mapper": str(mapper), "mapper_config": mapper.get_config(), "client_default_scopes": [...], "client_optional_scopes": [...], "client_has_service_account": client.has_service_account_enabled() and not client.is_public()}</code> plus <code>"matched_scope": scopeName</code> for scope branches, and when client_has_service_account: <code>"client_service_account_effective_roles": {"realm": [...], "client": {...}}</code> computed from the <code>service-account-&lt;clientId.lower()&gt;</code> user (KeyError if absent; unordered lists from set unions).
- Edge cases: unused-scope mappers are invisible (documented; use 13.8 instead); mappers on the client's scopes are inspected once per scope reference (duplicates if the same scope name appears multiple times, unlikely); IDP mappers are not covered; only <code>protocolMapper</code> type and config dict fields are matchable (name/protocol/consentRequired are not).
- Unit tests (tests/monitors/protocol_mapper/test_protocol_mapper_with_config.py): no matches; direct client match; default-scope match (DB.get_scope mocked); allowlisted client; two rules -> only matching one reports; disabled-client helper parametrised. Subcheck tests (tests/monitors/subchecks/test_protocol_mapper.py): type+config match, config mismatch, type mismatch, regex in type, regex in config, empty config matches all, missing config key -> no match.
- Fixture run (protocol-mapper-type oidc-usermodel-attribute-mapper, matched-config {}, allowed []): 461 findings (every occurrence of those mappers across clients/scopes - shows why matched-config must be narrow). With type oidc-usersessionmodel-note-mapper, matched-config {}: 27 findings. Evidence sample (service-account client): <code>{"matched_by": "client_defined_mapper", "mapper": "&lt;ProtocolMapper: Client ID in Realm lint-test&gt;", "mapper_config": {"user.session.note": "client_id", ...}, "client_default_scopes": [...], "client_optional_scopes": [...], "client_has_service_account": true, "client_service_account_effective_roles": {"realm": [...] , "client": {"account": [...]}}}</code>.
- Docs examples include the negative-lookahead pattern <code>^(?!oidc-usermodel-attribute-mapper).*</code> and a second rule pinning user.attribute with <code>(?!user_id).*</code>.

### 13.8 ProtocolMapperWithConfigOnClientScope

- File: kcwarden/monitors/protocol_mapper/protocol_mapper_with_config_on_client_scope.py; docs: docs/monitors/protocol_mapper_monitor.md
- Default severity: Medium. Reference: "".
- SHORT: <b>Unexpected use of Protocol Mapper on Client Scope detected</b>
- LONG: In the configuration, you have defined a specific type of Protocol Mapper to be sensitive. An unexpected use of this protocol mapper has been detected on a client scope. If this is expected, please add it to the allowlist in the configuration file.
- Template rule (exact, identical shape to 13.7):
~~~
allowed: [allowed-entity-name, allowed-entity-regex.*]
note: A note on why a match is interesting. Will be part of the output on matches.
reference: A reference (e.g., a link) to further documentation. Will be part of the output on matches.
severity: Medium
protocol-mapper-type: "mapper name or regular expression"
matched-config:
  config-key (no regular expression): Matched config value (string or regular expression)
  hint: you can also leave this dictionary empty to match all mappers of the defined type
~~~
- Config keys: same three, but <code>allowed</code> lists <b>client-scope names</b> (regex-capable).
- Algorithm, per rule:
  1. Skip if type is the placeholder.
  2. For each client scope in DB order: skip if scope name matches allowed; for each mapper in scope.get_protocol_mappers(): if protocol_mapper_matches_config(...) -> emit finding on the <b>scope</b>.
  3. Evidence: <code>{"mapper": str(mapper), "mapper_config": ..., "used_by_clients": [client.get_name() for client in get_clients_with_scope(db, scope)], "scope_is_used_by_any_client": len(used_by_clients) &gt; 0}</code>.
- Intent: counterpart to 13.7 that also sees mappers on scopes no client uses, and that reports the scope itself instead of the transitive client effect. No ignore/disabled logic (scopes have no enabled flag).
- Unit tests (tests/monitors/protocol_mapper/test_protocol_mapper_with_config_on_client_scope.py): no matches; match on unused scope (asserts used_by_clients [] and scope_is_used_by_any_client false); match on scope used as default scope; used via optional scope; allowlisted scope -> 0; two scopes -> 2 findings; two rules -> only matching one; template placeholder skip.
- Fixture run (type oidc-usermodel-attribute-mapper, matched-config {}, allowed []): 17 findings (email/phone/profile/... scopes; scope profile appears many times because it has many mappers of that type).

---

## 14. Test fixtures and expected results

### 14.1 tests/fixtures/default-realm.json

- A stock Keycloak **21.1.1** realm export of realm <code>default-realm</code> (created from a fresh Keycloak instance), 71 KB.
- Contents: 6 clients (account, account-console, admin-cli, broker, realm-management, security-admin-console), 10 client scopes, 0 users, 0 groups, empty identityProviders/identityProviderMappers, all standard realm settings (accessTokenLifespan 300, ssoSessionIdleTimeout 1800, bruteForceProtected false, revokeRefreshToken false, refreshTokenMaxReuse 0, offlineSessionMaxLifespanEnabled false, eventsEnabled false, adminEventsEnabled false, registrationAllowed false, verifyEmail false, sslRequired external, ...).
- Purpose: baseline default configuration; used by auditor tests and as an example of a "clean" realm. It is not used by the fixture-based monitor tests (those use the second fixture), but it is useful as a negative test for the Go port since monitors configured with benign rules must produce nothing on it.

### 14.2 tests/fixtures/test-realm-with-client.json

- A Keycloak **21.1.1** partial export of realm <code>lint-test</code>, 129 KB, purpose-built to exercise legacy auditors and all monitors. Loaded by the <code>example_db</code> fixture (tests/conftest.py), i.e. the fixture-based monitor tests use it.
- Clients: 27. Client scopes: 16. Users: 9 (all service accounts). Groups: 6 top-level, 9 total including subgroups. Identity providers/mappers: none.
- Realm roles (8): sensitive_composite_role (composite -> normal_role, sensitive-role), sensitive-default-role, uma_authorization, offline_access, default-roles-lint-test (composite -> sensitive-default-role, offline_access, uma_authorization, plus account client roles manage-account/view-profile), normal_role, recursive_sensitive_composite_role (composite -> sensitive_composite_role), sensitive-role.
- Client roles of interest: realm-management (18 roles incl. realm-admin composite), account (9), client-with-client-roles (benign-client-role, sensitive-client-role), client-with-client-role-containing-sensitive-realm-role (client-role-containing-sensitive-realm-role -> composite containing realm sensitive-role), broker (read-token).
- Groups (path -> own realmRoles): /benign-group -> normal_role; /group-with-sensitive-child-group -> sensitive_composite_role, with children /group-with-sensitive-child-group/sensitive-child-group -> sensitive-role and .../composite-sensitive-child-group -> sensitive_composite_role; /group-with/in-the-name (edge case: slash inside a group name) with child child-group-with/in-the-name; /recursive-sensitive-composite-group -> recursive_sensitive_composite_role with child .../subgroup-of-recursive-sensitive-composite-group; /sensitive-composite-group (no roles); /sensitive-group -> sensitive-role.
- Service accounts (username -> direct realmRoles / groups): ...with-sensitive-role -> sensitive-role; ...with-sensitive-composite-role -> sensitive_composite_role; ...with-recursive-sensitive-role -> recursive_sensitive_composite_role; ...in-sensitive-group -> group /sensitive-group; ...in-recursive-sensitive-group -> group /recursive-sensitive-composite-group; ...in-sensitive-subgroup -> group /group-with-sensitive-child-group/composite-sensitive-child-group; ...in-subgroup-of-sensitive-composite-group -> group /recursive-sensitive-composite-group/subgroup-of-recursive-sensitive-composite-group; ...with-benign-role -> normal_role + group /benign-group; ...-with-client-role -> client role sensitive-client-role of client-with-client-roles. All also carry default-roles-lint-test.
- Scope assignments (scopeMappings, realm-role -> scope/client): client-with-explicitly-defined-roles-in-client-scope gets sensitive-role directly; scope-with-sensitive-role -> normal_role + sensitive-role; scope-with-recursive-sensitive-composite-role -> recursive_sensitive_composite_role; scope-with-sensitive-composite-role -> sensitive_composite_role; benign-scope -> normal_role; offline_access -> offline_access.
- clientScopeMappings (client-role -> scope/client): client-with-client-roles[client-scope-with-client-role] -> sensitive-client-role; client-with-client-role-containing-sensitive-realm-role[scope-with-client-role-containing-sensitive-realm-role] -> client-role-containing-sensitive-realm-role; account[account-console] -> manage-account/view-groups; account[client-with-explicitly-defined-roles-in-client-scope] -> view-profile.
- Client subsets relevant to monitors: <code>client-with-sensitive-role</code> (default scope scope-with-sensitive-role, fullScopeAllowed true), <code>client-with-sensitive-composite-role</code> (default scope scope-with-sensitive-composite-role), <code>client-with-recursive-sensitive-composite-role</code>, <code>client-with-client-roles</code> (full scope true), <code>client-with-benign-scope</code> (default scope benign-scope, full scope true), <code>client-with-userattribute-mapper</code> (oidc-usermodel-attribute-mapper directly attached), <code>security-admin-console</code> (also has a usermodel-attribute mapper), the 7 service-account clients (confidential, serviceAccountsEnabled true, fullScopeAllowed true, 3 usersessionmodel-note mappers each), and 6 built-in clients (account, account-console, admin-cli, broker, realm-management, security-admin-console).
- The <code>roles</code> default client scope contains oidc-usermodel-client-role-mapper and oidc-usermodel-realm-role-mapper; it is a default scope of almost every client, which is why the "client has some way of mapping roles" gate in ClientWithSensitiveRole is almost always satisfied on this fixture.
- Note: the fixture is a partial export shape (users are only service accounts, identityProviderMappers is present as []), matching the assumptions in section 8/Section 10.4.

### 14.3 Expected monitor results on test-realm-with-client.json (verified during this research)

These are regression baselines for a Go port that wants byte-level behavioural parity. Unless stated otherwise the rule is <code>role: sensitive-role</code>, <code>role-client: realm</code>, <code>allowed: []</code> (or the stated value).

| Monitor + rule | Findings | Notes |
|---|---|---|
| GroupWithSensitiveRole, allowed [/sensitive-group] | 6 (5 distinct groups) | sensitive-child-group appears twice (sensitive-role + sensitive_composite_role paths) |
| RoleWithSensitiveAssociatedRole, allowed [] | 3 | sensitive_composite_role, recursive_sensitive_composite_role, client-role-containing-sensitive-realm-role |
| RoleWithSensitiveAssociatedRole, allowed [sensitive_composite_role] | 2 | allowlist removes one container |
| ServiceAccountWithSensitiveRole, allowed [] | 7 | usernames asserted by the unit test: ...with-sensitive-role, ...with-sensitive-composite-role, ...with-recursive-sensitive-role, ...in-sensitive-subgroup, ...in-recursive-sensitive-group, ...in-subgroup-of-sensitive-composite-group, ...in-sensitive-group |
| ServiceAccountWithSensitiveRole, allowed [one of them] | 6 | |
| ServiceAccountWithSensitiveRole, allowed regex service-account-client-with-service-account-with-.* | 4 | |
| ServiceAccountWithSensitiveRole, role .*-role$ | 16 | multiple realm roles match |
| ServiceAccountWithSensitiveRole, disabled owner client + ignore_disabled_clients=true | 6 | vs 7 when false/unset |
| ServiceAccountWithGroup, group /sensitive-group, allow_no_group true | 1 | ...in-sensitive-group |
| ServiceAccountWithGroup, group /sensitive-group, allow_no_group false | 5 | adds groupless accounts |
| ServiceAccountWithGroup, allowlist username | 0 | |
| ServiceAccountWithGroup, allowed regex .*-sensitive-group$ | 0 | |
| ServiceAccountWithGroup, two rules (/sensitive-group, /benign-group) | 2 | |
| ServiceAccountWithGroup, group regex .*sensitive.* | 4 | |
| ClientWithSensitiveScope, scope benign-scope | 1 | client-with-benign-scope |
| ClientWithSensitiveRole, ignore_full_scope_allowed true | 5 | assignment/scope branches |
| ClientWithSensitiveRole, ignore_full_scope_allowed false | 62 | 57 full-scope-branch findings dominate |
| ProtocolMapperWithConfig, type oidc-usersessionmodel-note-mapper, matched-config {} | 27 | service-account clients |
| ProtocolMapperWithConfig, type oidc-usermodel-attribute-mapper, matched-config {} | 461 | shows how broad an empty matched-config is |
| ProtocolMapperWithConfigOnClientScope, type oidc-usermodel-attribute-mapper, matched-config {} | 17 | scope-based, includes unused scopes |

(All numbers produced with kcwarden HEAD d6ee9cf by importing the package directly, loading the fixture through <code>load_realm_dump</code> and running <code>execute_auditors</code>; see Appendix B for the reproduction snippet. They are config-sensitive; use them as sanity checks, not as fixed contract.)

### 14.4 Other fixtures and test infrastructure

- tests/conftest.py provides: <code>default_config</code> = <code>{"auditors": {"PublicClientMustEnforcePKCE": []}}</code>; <code>database</code> (empty InMemoryDatabase); <code>mock_database</code> (autospec Mock); factories <code>create_mock_client</code>, <code>create_mock_scope</code>, <code>create_mock_role</code>, <code>create_mock_protocol_mapper</code>; mocks <code>mock_client</code>, <code>public_client</code>, <code>confidential_client</code>, <code>mock_service_account</code>, <code>mock_group</code>, <code>mock_realm</code>, <code>mock_scope</code>, <code>mock_protocol_mapper</code>, <code>mock_role</code>; and <code>example_db</code> which loads the test-realm fixture. Test module collection can be switched to integration-only with <code>--integration</code> (pytest option), and non-integration tests are skipped when the run contains only integration tests.
- tests/integration/conftest.py: module-scoped <code>keycloak</code> testcontainers fixture over <code>quay.io/keycloak/keycloak:&lt;tag&gt;</code>, tags from env <code>INTEGRATION_TEST_KEYCLOAK_VERSIONS</code> (space-separated), default <code>latest 26.0 24.0 22.0</code>.
- tests/integration/subcommands/test_download.py: runs the real CLI (<code>cli.main([...download...])</code>) with password grant against the container, sets <code>KCWARDEN_KEYCLOAK_PASSWORD</code>, asserts the output JSON has <code>realm == "master"</code> and <code>len(clients) == 6</code>. This is the only end-to-end test of the download contract.
- CI (.github/workflows/checks.yaml): unit tests on Python 3.12/3.13/3.14 (<code>uv run pytest</code>), ruff check + format check, integration job (<code>uv run pytest --integration</code> with a Docker network).
- Platform tests in tests/custom_types/test_keycloak_object.py pin several data-model behaviours the Go port must keep: default <code>use.refresh.tokens</code> = true, client session idle timeout override parsing (0 for missing/empty), internal client detection (_system, admin-permissions), protocol fallback to openid-connect for system clients, client authenticator type None for public/internal clients, password policy parsing/iterations, event expiration parsing (0 for missing/empty/None), and non-mutating/stability of Group.get_effective_client_roles across calls.
- tests/api/test_client_auditor_should_consider_client.py pins ClientAuditor semantics (internal clients skipped, ignore list exact/regex). Monitors do not use ClientAuditor, but the ignore-list helper is shared.

---

## 15. Tricky details, bugs and porting decisions (checklist)

Ordered roughly by risk. Each item states the kcwarden behaviour and the recommended Go behaviour.

1. <b>Monitor-only config files crash in kcwarden.</b> The overlay function requires both top-level <code>auditors</code> and <code>monitors</code> keys; the docs' monitor-only examples are therefore not runnable as-is (<code>KeyError: 'auditors'</code>, verified). Go: accept any subset; validate the rest.
2. <b>Regex trigger-character quirk.</b> Patterns only become regexes when they contain at least one of <code>? ! + *</code>; <code>$</code>, <code>^</code>, <code>.</code>, character classes without <code>+</code>/<code>*</code> and alternation are treated as literals unless one of the four characters is present. Prefix-anchored <code>re.match</code>, case-sensitive, invalid regex silently non-matching (stderr message). To be config-compatible, implement the trigger rule exactly.
3. <b>Placeholder-skip uses exact string equality</b> and the placeholders are inconsistent: most monitors use capitalised "Role name or regular expression"; ServiceAccountWithSensitiveRole uses lowercase "role name or regular expression"; group uses "/group path or regular expression"; scope uses "scope name or regular expression"; mapper monitors use "mapper name or regular expression". A real role literally named like the placeholder would be skipped (or, for the SA monitor, a capitalised placeholder would not be skipped). Go: replace placeholder-skip with "rule considered unconfigured" detection based on unchanged template (also accept the exact placeholder for config compatibility) and document it.
4. <b>Duplicate findings are normal.</b> Containers lists are not deduplicated; scope lists are concatenated per container role; SA monitors can report the same account via role and group paths; full-scope branch can report a client once per mapper/scope. Verified: GroupWithSensitiveRole 6 findings for 5 groups. Go: dedupe deterministically by (rule, realm, entity, matched_by, matched_role/matched_scope/mapper identity) and document the intentional divergence, or replicate duplicates for parity (not recommended for a scanner).
5. <b>Unstable fingerprints.</b> Evidence lists originating from Python sets (group effective roles, service-account effective roles) are unordered; fingerprint hashes the details as-is, so the same finding yields different fingerprints across processes (verified: e2238c2b vs 97b944e2 for the same group finding under different PYTHONHASHSEED). Go: sort all evidence lists before hashing/printing.
6. <b>All users are service accounts.</b> The importer labels every entry of <code>users</code> a ServiceAccount. Partial exports only contain service accounts, but a full realm export with human users would produce false positives in SA monitors. Go: filter on <code>serviceAccountClientId</code> non-empty; warn if regular users are present.
7. <b>Download uses partial-export.</b> Keycloak's <code>POST /admin/realms/{realm}/partial-export?exportClients=true&amp;exportGroupsAndRoles=true</code> sets usersIncluded=false, onlyServiceAccounts=true (verified in Keycloak source: RealmAdminResource.partialExport + ExportOptions), so the export contains clients/groups/roles and only service-account users. Required permission: manage-realm (+ client view, groups list). Document this and prefer in-memory fetch in keyclohack.
8. <b>Missing scopes/clients crash monitors.</b> A client referencing a scope name that is absent from clientScopes, an SA whose serviceAccountClientId names a missing client, or a composite referencing a missing role all raise KeyError. Go: skip the affected relationship and emit an Info-level data-quality finding (kcwarden prints a traceback instead).
9. <b>ignore_disabled_clients precedence.</b> The CLI flag always overwrites the YAML value; unset is treated as false (do not ignore disabled clients). YAML key has no effect. Go: keep a single source of truth (flag overrides config) and document.
10. <b>is_not_ignored requires config["auditors"].</b> Calling it with a config dict lacking that key raises KeyError; always feed it a complete config. Go: default to empty ignore list.
11. <b>Monitors do not skip internal/default clients.</b> _system/admin-permissions/account/etc. can be reported by monitors; only ClientAuditor.should_consider_client skips internal clients. Go: deliberately keep reporting capability but consider an "is_default_client" tag in evidence.
12. <b>Inconsistent ignore-list handling.</b> ProtocolMapperWithConfig ignores only disabled clients (not the auditor ignore list); SA monitors ignore only their own allowlist; GroupWithSensitiveRole's ignore list matches group name while allowed matches path. Go: unify as "allowlist per rule + global ignore list per rule/monitor" but document deviations.
13. <b>Full-scope branch volume and semantics.</b> ClientWithSensitiveRole's third branch reports every fullScopeAllowed OIDC client with any role mapper for each rule, without checking role reachability. Template default <code>ignore_full_scope_allowed: true</code> suppresses it; docs do not explain the option. On the fixture this branch is 57 of 62 findings. Go: keep the flag, default true, and describe it as "detect clients that can map any role".
14. <b>ignore_full_scope_allowed / allow_no_group are indexed without defaults</b> in kcwarden, so deleting them from a rule crashes. Go must default them (true) so kcwarden configs work.
15. <b>allow_no_group semantics</b> differ from the docs' wording: false means "report accounts with no group", not "must be in the monitored group". Implement the code semantics.
16. <b>Severity config errors crash kcwarden</b> (ValueError for unknown name, AttributeError for null). Go: validation error with rule context; accept case-insensitively.
17. <b>note/reference placeholder equality.</b> A note/reference equal to the template placeholder is ignored; empty string is ignored. Long description defaults per monitor; references default to empty (all monitor REFERENCE = ""). Go: same behaviour, but consider separate fields (description/impact/reference).
18. <b>Output format details.</b> JSON is pretty JSON array, 4-space indent, no trailing newline; CSV uses Python dict repr in additional_details, CRLF, minimal quoting; text output is a rich table with box-drawing and the "No issues found 🥳" message. Severity serialises CamelCase. Findings are not sorted by severity.
19. <b>Ordering.</b> Auditor package order + alphabetical class name within package defines finding order; dict/JSON order defines entity iteration order. Go should pin deterministic ordering (e.g. preserve JSON order for entities, rule order for rules).
20. <b>Composite cycles.</b> No cycle protection in containers/effective-roles recursion; a malicious/malformed export can hang the tool. Go: visited set, depth limit, Info finding on cycle.
21. <b>role-client semantics.</b> "realm" case-insensitive; client names exact and case-sensitive; missing client KeyError; client roles matched by (client, name) only, no name qualification in findings.
22. <b>review command quirks.</b> Uses all users as service accounts; forces severity INFO; group findings overwrite role findings in a cell; CSV CRLF; no sorting; default-role composite expansion makes many cells non-empty. Low priority for the port.
23. <b>download command quality issues.</b> No HTTP status checking, no timeouts/TLS options, wrong exception type around response.json(), unused admin endpoint constants, only one trailing slash removed from base_url, password prompt even for empty user. Go: implement a normal, well-behaved client.
24. <b>--version crashes from an uninstalled checkout</b> (importlib.metadata lookup). Not relevant to Go.
25. <b>Docs inconsistencies:</b> README download command omits the required <code>--auth-method</code>; monitor docs examples are monitor-only YAML (crash when used with <code>audit -c</code> per item 1); docs' allowlist regex examples rely on the trigger-character quirk; docs state "IDPs only lightly covered"; RoleWithSensitiveAssociatedRole and ProtocolMapperWithConfigOnClientScope are newest (docs exist, mkdocs nav includes them).
26. <b>Single-realm assumption.</b> One export per run; the DB is flat and module-global in the CLI. Go: one parsed export per run; if multiple realms must be supported, keep separate Databases.
27. <b>No validation of the realm export schema version.</b> Keycloak export fields change between versions (21 vs 26); the importer uses required keys only. Go: tolerate missing optional structures and report data-quality Info findings.
28. <b>No deduplication across rules.</b> Two rules in the same monitor can report the same entity (e.g. role regex + explicit role); each rule emits its own findings. Go: keep per-rule semantics but dedupe identical (rule, entity, evidence) pairs if the same rule list is duplicated.

---

## 16. Go reimplementation proposal for keyclohack

### 16.1 Product shape

kcwarden's monitors are not HTTP probes: they need a realm export and operator-authored rules. Recommended integration is therefore an offline/authenticated **realm guardrail** feature, not new network modules:

- <code>keyclohack realm audit &lt;export.json&gt; [--config kcwarden.yaml] [--format ...] [--severity ...] [--fail-on ...]</code> - the core feature (offline, deterministic, safe).
- <code>keyclohack realm download --url ... --realm ... -o realm.json</code> - optional convenience wrapper over the kcwarden download contract (or reuse the existing admin-token plumbing inside <code>scan</code> and fetch partial-export in memory).
- <code>keyclohack realm review &lt;export.json&gt; -o matrix.csv</code> - optional, low priority.
- Keep the existing <code>scan</code> behaviour unchanged; guardrails run only when configured/export supplied.

### 16.2 Configuration (additive to internal/config)

~~~
type RealmGuardrailOptions struct {
    Enabled               bool             // yaml: enabled
    Export                string           // yaml: export (path to realm JSON, "-" = stdin)
    IgnoreDisabledClients bool             // yaml: ignore_disabled_clients
    Rules                 []RealmGuardRule // yaml: rules
}

type RealmGuardRule struct {
    Monitor             string            // yaml: monitor (kcwarden class name, e.g. GroupWithSensitiveRole)
    Severity            string            // yaml: severity (optional, overrides monitor default)
    Note                string            // yaml: note (optional, overrides description)
    Reference           string            // yaml: reference (optional)
    Allowed             []string          // yaml: allowed
    Role                string            // yaml: role
    RoleClient          string            // yaml: role-client
    Scope               string            // yaml: scope
    Group               string            // yaml: group
    AllowNoGroup        *bool             // yaml: allow_no_group (pointer so default true is distinguishable)
    IgnoreFullScopeAllowed *bool          // yaml: ignore_full_scope_allowed
    ProtocolMapperType  string            // yaml: protocol-mapper-type
    MatchedConfig       map[string]string // yaml: matched-config
}
~~~

Add <code>RealmGuardrails RealmGuardrailOptions</code> to <code>config.Options</code> (yaml: <code>realm_guardrails</code>), defaults: Enabled=false, IgnoreDisabledClients=false, empty rules. Keeping the kcwarden key names (<code>role-client</code>, <code>protocol-mapper-type</code>, <code>matched-config</code>, <code>allow_no_group</code>) makes existing kcwarden config files portable; note that keyclohack normally uses snake_case, so a small kcwarden-to-keyclohack config converter is preferable to mixing conventions long-term. Example:

~~~
realm_guardrails:
  enabled: true
  export: realm.json
  ignore_disabled_clients: false
  rules:
  - monitor: GroupWithSensitiveRole
    role: org_admin
    role-client: realm
    allowed: ["/OrgAdm"]
    severity: critical
    note: org_admin controls org-wide management. Only /OrgAdm should have it.
    reference: https://wiki.example.com/iam/org-admin-policy
  - monitor: ClientWithSensitiveRole
    role: org_admin
    role-client: realm
    allowed: [admin_backend]
    ignore_full_scope_allowed: true
  - monitor: ServiceAccountWithGroup
    group: "/(?!ServiceAccount).*"
    allowed: []
    allow_no_group: false
~~~

### 16.3 Realm model package (internal/realm)

- Types mirroring section 8, with **safe defaults for every optional field** and no panics: parse into raw maps, then build indexes; collect <code>[]LoadWarning</code> for missing required structures instead of failing the run.
- <code>LoadExport(r io.Reader) (*Database, []LoadWarning, error)</code>; <code>Database</code> exposes the same eight indexes and the helper queries of section 9 (role containers, effective group roles, effective SA roles, direct assignments).
- Filter <code>users</code> to service accounts (<code>serviceAccountClientId != ""</code>); report an Info finding if non-SA users are present.
- Implement the exact string-or-regex matcher of section 7.1 (including the <code>? ! + *</code> trigger rule) in <code>internal/realm/match.go</code>, with table-driven tests copied from the examples in 7.1.
- Implement containers/effective-roles with a visited set and depth cap; deduplicate results; sort names.
- Reject/normalise composite cycles; on missing references emit warnings.

### 16.4 Modules and finding mapping

Register one module per monitor (8), all native, read-only, category <code>misconfig</code>, tags <code>["keycloak","realm","guardrail","kcwarden","realm-export"]</code>, no CVEs, <code>Unsafe=false</code>, <code>Disabled=false</code>; they no-op when <code>realm_guardrails.enabled</code> is false or no rules match. Module IDs = the JSON ids in section 17 / monitors-cli.json.

| Module id | Display name | Default severity | Remediation (proposed, keyclohack-style) |
|---|---|---|---|
| guard-client-with-sensitive-role | Client can map a sensitive role into tokens | medium | Restrict the role: remove it from the client's scopes/direct assignments, disable Full Scope Allowed, or grant the role only to intended clients. |
| guard-client-with-sensitive-scope | Client has a sensitive scope assigned | medium | Remove the sensitive client scope from the client's default/optional scopes and assign it only to intended clients. |
| guard-group-with-sensitive-role | Group has a sensitive role (directly, by inheritance or composite) | medium | Remove the sensitive role or the composite role that contains it from the group (or its parent); allow only intended groups. |
| guard-role-with-sensitive-associated-role | Composite role includes a sensitive role | medium | Remove the sensitive role from the composite role; keep it only in explicitly intended composite roles. |
| guard-service-account-with-sensitive-role | Service account has a sensitive role (directly, by composite or via group) | medium | Revoke the sensitive role (or its composite role) from the service account and its groups; apply least privilege to machine identities. |
| guard-service-account-with-group | Service account group membership violates policy | medium | Move the service account to a policy-conformant group and ensure every service account has exactly the intended group memberships. |
| guard-protocol-mapper-with-config | Sensitive protocol-mapper configuration on a client | medium | Modify or remove the protocol mapper so it no longer matches the sensitive rule; scope the mapper to intended clients/scopes. |
| guard-protocol-mapper-with-config-on-client-scope | Sensitive protocol-mapper configuration on a client scope | medium | Modify or remove the protocol mapper on the client scope; create a dedicated scope if the mapper is legitimate. |

Finding construction:

| kcwarden field | keyclohack mapping |
|---|---|
| reporting_auditor | module id (also <code>Finding.Module</code>; keep the kcwarden class name in a tag or Details key <code>kcwarden_monitor</code> for traceability) |
| severity | rule severity override mapped to model.Severity, else model.Medium |
| short_description | <code>Finding.Name</code> (own wording recommended; or verbatim kcwarden text with attribution) |
| long_description / note | <code>Finding.Description</code> (note override wins, same placeholder-equality rule) |
| reference | <code>Finding.References</code> (single entry when set; none by default) |
| realm / entity / entity_type | <code>Finding.Realm</code> + new <code>Details["entity"]</code>/<code>Details["entity_type"]</code>; leave <code>Endpoint</code> empty (offline mode) |
| additional_details | new optional <code>model.Finding.Details map[string]any</code> (JSON key "details"), plus a human-readable <code>Evidence</code> string such as <code>monitored_role=...; matched_by=...; matched_role=...</code> |
| fingerprint | not required; keyclohack's <code>Finding.Key()</code> covers dedup. If a stable per-finding ID is desired, use <code>moduleID + "-" + slug(realm) + "-" + slug(entity) + "-" + shortHash(canonical(evidence))</code> |

Determinism rules for the Go port: sort allowlist-matched names, container lists, effective role lists and evidence arrays; iterate rules in config order and entities in export order; dedupe identical (rule, entity, matched_by, matched_role/matched_scope) findings; cap findings per rule (the mapper monitor can produce hundreds on a real realm) and emit an Info "findings truncated" marker if capped.

Loader plumbing: add <code>RealmExport *realm.Database</code> to <code>module.Context</code> (nil when not configured), load it once in the command before running modules, and have each guard module return nil when <code>ctx.RealmExport == nil</code>. This avoids re-parsing the JSON eight times and keeps the existing engine unchanged. If parse warnings exist, emit one Info finding per warning (id <code>guard-realm-export-inconclusive</code>) similar to the admin audit's "inconclusive" findings.

### 16.5 CLI mapping and compatibility

| kcwarden | proposed keyclohack |
|---|---|
| <code>kcwarden audit export.json</code> | <code>keyclohack realm audit export.json</code> (or <code>scan --realm-export export.json</code>) |
| <code>-c/--config config.yaml</code> | <code>--config config.yaml</code> with <code>realm_guardrails.rules</code>; a converter can read kcwarden YAML (auditors ignored or mapped to ignore lists) |
| <code>--format txt|csv|json</code> | keyclohack has console/json/markdown/html/sarif; no CSV. Map txt->console; csv is not needed (add only if requested) |
| <code>--min-severity INFO..CRITICAL</code> | per-finding filter for guardrail findings (keyclohack <code>--severity</code> filters modules by their static severity, which is different); implement a report-level min-severity filter or reuse <code>--fail-on</code> |
| <code>--fail-on-findings</code> (exit 42) | <code>--fail-on low|medium|high|critical</code> (exit code 2 in keyclohack; document the difference) |
| <code>--ignore-disabled-clients</code> | <code>realm_guardrails.ignore_disabled_clients</code> (flag override) |
| <code>--auditors GroupWithSensitiveRole ...</code> | <code>--modules guard-group-with-sensitive-role</code> (existing selector) |
| <code>--plugin-dir</code> | out of scope initially; YAML rule config already covers most use cases |
| <code>download</code> | <code>keyclohack realm download</code> or in-memory fetch during authenticated scan |
| <code>review</code> | optional <code>keyclohack realm review</code> CSV |

### 16.6 Tests for the port

1. Table-driven matcher tests from section 7.1 (including the <code>sensitive-role$</code> false case and negative-lookahead true/false cases).
2. Fixture port: copy <code>test-realm-with-client.json</code> and <code>default-realm.json</code> into <code>internal/realm/testdata/</code> **with an attribution file** (Apache-2.0, iteratec/kcwarden; the fixtures are data, not code, but attribution is cheap and avoids licence ambiguity), or regenerate equivalent fixtures with keyclohack's own demo Keycloak. Assert the expected counts in section 14.3 for the exact rule configs listed.
3. Unit tests per monitor mirroring the kcwarden test cases summarised in section 13 (mock-free: parse a small inline realm JSON and run the module).
4. Determinism test: run audit twice, compare JSON output (no fingerprint instability); run with shuffled map iteration seeds.
5. Robustness tests: missing top-level keys, missing scope references, missing owner client, composite cycle, non-SA users in users[] - expect warnings/Info findings, never panics.
6. Golden output test for JSON and console formats.

### 16.7 Safety

- Realm guardrails are offline: no network, no target interaction, no state changes - safe by default.
- The optional download path is read-only (authenticated POST partial-export; requires manage-realm). Use GET-only admin plumbing where possible, and never call write/import endpoints.
- Only use the feature against realms you are authorized to audit.

---

## 17. Machine-readable rule index (monitors-cli.json)

The companion file <code>monitors-cli.json</code> contains exactly 8 objects with the requested fields:

| field | meaning |
|---|---|
| id | proposed Go module id (<code>guard-&lt;monitor-kebab&gt;</code>) |
| severity | default severity (<code>medium</code> for all eight; per-rule override via config) |
| category | <code>misconfig</code> (keyclohack category vocabulary: recon/misconfig/cve/auth/brute) |
| config | object describing every rule option with type/required/default/regex semantics |
| logic | precise trigger algorithm, matching kcwarden semantics including edge cases |

| id | kcwarden monitor | docs page |
|---|---|---|
| guard-client-with-sensitive-role | ClientWithSensitiveRole | docs/monitors/client_monitor.md |
| guard-client-with-sensitive-scope | ClientWithSensitiveScope | docs/monitors/client_monitor.md |
| guard-group-with-sensitive-role | GroupWithSensitiveRole | docs/monitors/group_monitor.md |
| guard-role-with-sensitive-associated-role | RoleWithSensitiveAssociatedRole | docs/monitors/role_monitor.md |
| guard-service-account-with-sensitive-role | ServiceAccountWithSensitiveRole | docs/monitors/service_account_monitor.md |
| guard-service-account-with-group | ServiceAccountWithGroup | docs/monitors/service_account_monitor.md |
| guard-protocol-mapper-with-config | ProtocolMapperWithConfig | docs/monitors/protocol_mapper_monitor.md |
| guard-protocol-mapper-with-config-on-client-scope | ProtocolMapperWithConfigOnClientScope | docs/monitors/protocol_mapper_monitor.md |

Validation performed on the JSON: parsed with Python's json module, 8 rules, unique ids, all required keys present.

---

## Appendix A: exact generated monitor section of the config template

Output of <code>kcwarden generate-config-template</code> (HEAD d6ee9cf), <code>monitors:</code> part verbatim (YAML produced by a SafeDumper that disables aliases, <code>sort_keys=False</code>). The <code>auditors:</code> part contains one <code>{auditor, allowed: []}</code> entry for each of the 53 non-monitor classes, in collection order (section 5.1): 30 client auditors, 13 realm auditors, 9 IDP auditors, 1 scope auditor. Monitor entries are ordered by package: client (2), group (1), role (1), service-account (2), protocol-mapper (2).

~~~yaml
monitors:
- monitor: ClientWithSensitiveRole
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    role: Role name or regular expression
    role-client: Client name (set to 'realm' for realm roles). No regular expression
      support
    ignore_full_scope_allowed: true
- monitor: ClientWithSensitiveScope
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    scope: scope name or regular expression
- monitor: GroupWithSensitiveRole
  config:
  - allowed:
    - /group-path
    - /group/subgroup
    - /group-name-(regex|support)
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    role: Role name or regular expression
    role-client: Client name (set to 'realm' for realm roles). No regular expression
      support
- monitor: RoleWithSensitiveAssociatedRole
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    role: Role name or regular expression
    role-client: Client name (set to 'realm' for realm roles). No regular expression
      support
- monitor: ServiceAccountWithGroup
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    group: /group path or regular expression
    allow_no_group: true
- monitor: ServiceAccountWithSensitiveRole
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    role: role name or regular expression
    role-client: Client name (set to 'realm' for realm roles). No regular expression
      support
- monitor: ProtocolMapperWithConfig
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    protocol-mapper-type: mapper name or regular expression
    matched-config:
      config-key (no regular expression): Matched config value (string or regular
        expression)
      hint: you can also leave this dictionary empty to match all mappers of the defined
        type
- monitor: ProtocolMapperWithConfigOnClientScope
  config:
  - allowed:
    - allowed-entity-name
    - allowed-entity-regex.*
    note: A note on why a match is interesting. Will be part of the output on matches.
    reference: A reference (e.g., a link) to further documentation. Will be part of
      the output on matches.
    severity: Medium
    protocol-mapper-type: mapper name or regular expression
    matched-config:
      config-key (no regular expression): Matched config value (string or regular
        expression)
      hint: you can also leave this dictionary empty to match all mappers of the defined
        type
~~~

Key-order rule for generating this template: python dict merge <code>COMMON | CUSTOM</code> then <code>config["severity"] = DEFAULT_SEVERITY.name</code>. Python dict union preserves the left operand's key order and appends new keys from the right operand; re-assigning severity does not move it. Hence every rule starts with <code>allowed, note, reference, severity</code> followed by monitor-specific keys (with <code>allowed</code> overridden in place for GroupWithSensitiveRole). To reproduce byte-identically in Go, emit exactly this key order and pyyaml's line-wrap behaviour (the reference is wrapped at ~80 columns by pyyaml; the <code>role-client</code> placeholder wraps after "regular expression"). Exact bytes matter only if diffing generated configs against kcwarden output.

## Appendix B: reproduction and evidence log

All statements in this document were verified against <code>/tmp/kcwarden</code> at HEAD d6ee9cf. Key experiments and observed raw values:

1. Module count / order: importing <code>kcwarden.configuration.auditors.collect_auditors()</code> returned 61 classes; the generated template had 53 <code>auditors</code> entries and 8 <code>monitors</code> entries.
2. Config template: generated with <code>collect_auditors() + generate_config_template()</code> and a no-alias SafeDumper; Appendix A is the resulting YAML.
3. Monitor fixture run (test-realm-with-client.json) - representative findings captured in section 13 (evidence keys/values quoted from the actual <code>Result.to_dict()</code> output).
4. Regex matcher: direct calls to <code>kcwarden.database.helper.matches_as_string_or_regex</code> produced the table in 7.1 (e.g. <code>sensitive-role$</code> vs <code>sensitive-role-1</code> -> False; <code>^(?!oidc-usermodel-attribute-mapper).*</code> vs the mapper type -> False).
5. Disabled-client config: <code>ServiceAccountWithSensitiveRole</code> on the fixture produced 7 findings with ignore_disabled_clients False/None and 6 with True after setting the owner client enabled=false (matches the unit test assertions).
6. Template no-op: running all 61 checks on the fixture with the unmodified generated template produced 0 monitor findings (118 findings overall from the non-monitor auditors) - confirms placeholder skipping.
7. Partial config: YAML with only a <code>monitors:</code> key raised <code>KeyError: 'auditors'</code> in <code>_convert_config_template</code>.
8. Invalid severity: rule <code>severity: Severe</code> raised <code>ValueError: Provided severity was "Severe" but must be one of Info, Low, Medium, High, Critical.</code>
9. Unknown role-client: rule <code>role-client: does-not-exist</code> raised <code>KeyError: 'does-not-exist'</code>.
10. Fingerprint instability: GroupWithSensitiveRole finding for sensitive-child-group had fingerprint e2238c2b... under PYTHONHASHSEED=1 and 97b944e2... under PYTHONHASHSEED=2; evidence lists were ['sensitive-role','sensitive_composite_role'] vs ['sensitive_composite_role','sensitive-role'].
11. Output formats: JSON array pretty-printed with indent 4; CSV header/rows as quoted in section 12.5 (additional_details shown as Python dict repr with single quotes, CRLF); text table columns Severity/Type/Object/Summary/Description; min-severity filtering and <code>--fail-on-findings</code> exit 42 verified (critical filter could produce exit 0 and <code>[]</code>).
12. Keycloak partial-export semantics: fetched <code>RealmAdminResource.java</code> and <code>ExportOptions.java</code> from keycloak/keycloak main via raw.githubusercontent.com (untrusted external data, used only as documentation): <code>new ExportOptions(false, clientsExported, groupsAndRolesExported, clientsExported, true)</code> with usersIncluded=false, onlyServiceAccountsIncluded=true.
13. Importer robustness: <code>load_realm_dump</code> raised KeyError for a dump missing <code>clients</code>, then for missing <code>identityProviderMappers</code>; a ServiceAccount JSON without <code>groups</code> raised KeyError: 'groups'.
14. Review output: exact CSV excerpt in section 11 produced from the fixture.
15. download command: only inspected statically (no live Keycloak was contacted during this research; the repository's integration test test_download.py is the executable reference).

Reproduction snippet (research machine, Python 3.12 with pyyaml/rich/requests installed; kcwarden not pip-installed, so import submodules directly):

~~~
cd /tmp/kcwarden
PYTHONPATH=/tmp/kcwarden python3 - <<'PY'
import argparse, json
from kcwarden.subcommands import audit

args = argparse.Namespace(
    input_file=open("tests/fixtures/test-realm-with-client.json"),
    config="/tmp/kct-monitors.yaml", format="txt", output=open("/tmp/o.txt","w"),
    min_severity=None, plugin_dir=None, auditors=None,
    ignore_disabled_clients=False, fail_on_findings=True,
)
auditors = audit.collect_auditors(None, None)
config = audit.generate_config(args, auditors)
audit.load_realm_dump(args.input_file, audit.DATABASE)
findings = audit.execute_auditors(auditors, config)
for f in findings:
    print(f.reporting_auditor, f.severity.name, f.offending_object.get_name())
PY
~~~

## Appendix C: source-file map and research gaps

Files read for this spec (all under /tmp/kcwarden):

- <code>kcwarden/cli.py</code>, <code>subcommands/{audit,configuration,download,review}.py</code> - CLI, pipeline, download, review.
- <code>kcwarden/api/{auditor,monitor}.py</code> - base classes, config/allowlist/severity logic.
- <code>kcwarden/configuration/{auditors,template}.py</code> - collection and template.
- <code>kcwarden/custom_types/{config_keys,result,result_headers,database,keycloak_object}.py</code> - config keys, findings, data model.
- <code>kcwarden/database/{importer,in_memory_db,helper}.py</code> - loader, indexes, algorithms.
- <code>kcwarden/monitors/**</code> (all 8 monitors + protocol-mapper subcheck) - monitor logic.
- <code>kcwarden/utils/{arguments,auditor_importing,github}.py</code> - CLI arg types, plugin import, GitHub version check (auditor-side).
- <code>docs/</code>: usage.md, advanced_usage.md, monitors/*.md, auditors/index.md, development.md, installation.md, index.md.
- <code>tests/</code>: conftest.py, monitors/**, api/, database/test_helper.py, custom_types/test_keycloak_object.py, utils/test_auditor_importing.py, integration/**, fixtures/*.json.
- <code>pyproject.toml</code>, <code>LICENSE</code>, <code>uv.lock</code>, <code>README.md</code>, <code>mkdocs.yml</code>, <code>Docker/*</code>, <code>.github/workflows/*</code>, <code>.pre-commit-config.yaml</code>, <code>.dockerignore</code>.
- External (untrusted, documentation only): keycloak/keycloak main branch sources <code>services/.../RealmAdminResource.java</code> and <code>server-spi-private/.../ExportOptions.java</code> for partial-export semantics.

Research gaps / caveats:

- The clone is a single shallow commit (d6ee9cf, dated 2026-11-23) without tags, so kcwarden's released version could not be identified; behaviour is snapshotted at that commit. If the PyPI release differs, re-verify with <code>pip download kcwarden</code>.
- No live Keycloak was used; download semantics are derived statically plus from the shipped integration test. Older Keycloak versions may differ in partial-export user handling (the 21.1.1 fixtures are consistent with current main).
- The other non-monitor auditors (client/realm/IDP/scope) are documented in the sibling research files, not here; their classes influence the template and ordering only.
- kcwarden plugin (custom Python auditor) support is described for completeness but is not directly portable to Go; the rule-config surface covers the monitor use case.
- External Keycloak source was treated as untrusted data; only the exported API documentation statements were used.
