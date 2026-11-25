# kcwarden feature integration

keyclohack integrates the feature set of [iteratec/kcwarden](https://github.com/iteratec/kcwarden),
an Apache-2.0 licensed Keycloak configuration auditor. The checks are
independently reimplemented in Go and operate on a Keycloak realm export
(`partial-export` JSON), so they work both offline and against a live realm
with an admin token.

## Integration plan (status)

| Phase | Work | Status |
|---|---|---|
| 1 | Load Keycloak realm exports (file/stdin) and live `partial-export` via Admin API | done |
| 2 | Data model for realm, clients, client scopes, groups, roles, users, identity providers/mappers | done |
| 3 | Reimplement all 53 kcwarden auditors (30 client, 13 realm, 9 IDP, 1 scope) with original severities | done |
| 4 | Reimplement all 8 monitors with kcwarden config semantics | done |
| 5 | kcwarden-compatible YAML config: auditor allowlists, monitors, ignore-disabled-clients | done |
| 6 | CLI parity: download, audit, review, generate-config-template, stdin/stdout, CSV/JSON/console, exit 42 | done |
| 7 | Live scan integration: 53 native modules `kcw-*`, shared one-shot export fetch, severity/module filtering | done |
| 8 | Reporting integration: console/JSON/CSV/Markdown/HTML/SARIF and severity filtering | done |
| 9 | Tests: export parsing, config allowlists, auditors, monitors, offline/live commands | done |
| 10 | Documentation and upstream provenance | this document |

## Auditors (53)

All auditors are registered as keyclohack modules with ID
`kcw-<kebab-case-class>`, original kcwarden severity and tags
`kcwarden,config,<client|realm|idp|scope>`.

### Client (30)

`PublicClientsMustEnforcePKCE`, `ConfidentialClientShouldEnforcePKCE`,
`ClientShouldDisableImplicitGrantFlow`,
`PublicClientShouldDisableDirectAccessGrants`,
`ConfidentialClientShouldDisableDirectAccessGrants`,
`ClientAuthenticationViaMTLSOrJWTRecommended`,
`ClientMustNotUseUnencryptedNonlocalRedirectUri`,
`ClientUsesCustomRedirectUriScheme`, `ClientHasUndefinedBaseDomainAndSchema`,
`ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri`,
`ClientShouldNotUseWildcardRedirectURI`,
`ClientHasErroneouslyConfiguredWildcardURI`,
`ClientMustNotUseGlobalWildcardURI`,
`ClientWithServiceAccountAndOtherFlowEnabled`,
`UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous`,
`ClientWithDefaultOfflineAccessScope`, `ClientWithOptionalOfflineAccessScope`,
`ClientWithFullScopeAllowed`, `ClientHasNoRedirectUris`,
`ClientAccessTokenLifespanTooLong`, `ClientWebOriginsMustNotUseWildcard`,
`ClientWebOriginsMustBeValid`,
`ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong`,
`SamlClientWithAssertionSignatureDisabled`, `SamlClientWithEncryptionDisabled`,
`SamlClientWithoutOneTimeUseCondition`, `SamlClientWithClientSignatureDisabled`,
`SamlClientWithWeakSignatureAlgorithm`, `SamlClientShouldNotUseWildcardRedirectURI`,
`SamlClientHasErroneouslyConfiguredWildcardURI`.

### Realm (13)

`RefreshTokensShouldBeRevokedAfterUse`, `RefreshTokenReuseCountShouldBeZero`,
`RealmSelfRegistrationEnabled`, `RealmEmailVerificationDisabled`,
`RealmBruteForceProtectionDisabled`, `KeycloakVersionShouldBeUpToDate`,
`PasswordPolicyMissing`, `PasswordHashingIterationsTooLow`,
`AccessTokenLifespanTooLong`, `SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout`,
`OfflineSessionMaxLifespanDisabled`, `UserEventsStoredWithoutExpiration`,
`AdminEventsStoredWithoutExpiration`.

### Identity provider (9)

`IdentityProviderWithSignatureVerificationDisabled`,
`OIDCIdentityProviderWithoutPKCE`, `IdentityProviderWithOneTimeSync`,
`IdentityProviderWithMappersWithoutForceSyncMode`,
`SamlIdentityProviderWithoutPostBindingResponse`,
`SamlIdentityProviderWithSignatureVerificationDisabled`,
`SamlIdentityProviderWithoutEncryptedAssertions`,
`SamlIdentityProviderWithoutSignedAssertions`,
`SamlIdentityProviderWithoutSignedAuthnRequests`.

### Scope (1)

`UsingNonDefaultUserAttributesInScopesWithoutUserProfilesFeatureIsDangerous`.

## Monitors (8)

`ClientWithSensitiveRole`, `ClientWithSensitiveScope`, `GroupWithSensitiveRole`,
`ProtocolMapperWithConfig`, `ProtocolMapperWithConfigOnClientScope`,
`RoleWithSensitiveAssociatedRole`, `ServiceAccountWithGroup`,
`ServiceAccountWithSensitiveRole`.

Monitors are configured under `monitors:` in the kcwarden config and can use
`severity`, `note`, `reference`, `allowed` (regex) and monitor-specific fields
(`role`, `role-client`, `mapper-type`, `config-key`, `config-value`, ...).
They attach the configured note/reference and severity to findings.

## CLI parity

| kcwarden | keyclohack | Notes |
|---|---|---|
| `kcwarden download ...` | `keyclohack download ...` | password/client auth, `--token`, `--include-users`, `-o -` |
| `kcwarden audit config.json` | `keyclohack audit config.json` | file or `-`; offline |
| `kcwarden review config.json` | `keyclohack review config.json` | role/group/service-account matrix |
| `kcwarden generate-config-template` | `keyclohack generate-config-template` | all auditors/monitors |
| `--config` | `--kcwarden-config` | global `--config` is already used for scanner settings |
| `--format txt/svg/json` | `--format console/csv/json/markdown/html/sarif` | CSV added to the global report formats |
| `--min-severity` | `--min-severity` | Info..Critical |
| `--auditors` | `--auditors` | class names or `kcw-*` module IDs |
| `--ignore-disabled-clients` | `--ignore-disabled-clients` (audit) / `--kcwarden-ignore-disabled-clients` (scan) | |
| `--fail-on-findings` | `--fail-on-findings` | exit code 42 |
| `--plugin-dir` | not ported | Python plugin loading is not portable; keyclohack's Go native modules and YAML modules perform the same extension role |

## Usage

```bash
# Download and audit offline
keyclohack download -u https://sso.example.com -r master \
  --user admin --password '...' --include-users -o realm.json
keyclohack audit realm.json --kcwarden-config kcwarden.yaml \
  --format console --min-severity medium --fail-on-findings

# Review role/group/service-account usage
keyclohack review realm.json

# Generate a config template
keyclohack generate-config-template -o kcwarden.yaml
```

Live scan integration: when scan has an admin token (supplied or brute-forced),
all 53 `kcw-*` modules run automatically. The realm export is fetched once per
target and shared by all modules. Use `--kcwarden-config` to apply allowlists
and monitors, `--modules kcw-*` / `--tags kcwarden` to select only these
checks, or `--exclude-tags kcwarden` to exclude them.

The existing `core-authenticated-config-audit` module still provides the unique
JWT/key/SSL/client-secret/IDP-CVE checks. When kcwarden modules are selected
(default with an admin token), its kcwarden-overlapping client/realm checks are
filtered out; when kcwarden modules are excluded, the full core audit remains
available. `core-kcwarden-audit-health` reports a realm-export/config load
failure instead of silently returning no findings.

## Configuration example

```yaml
ignore_disabled_clients: true
auditors:
  - auditor: ClientWithOptionalOfflineAccessScope
    allowed: ["mobile_.*"]       # regex allowlist for entity names
  - auditor: PublicClientsMustEnforcePKCE
    allowed: []
monitors:
  - monitor: GroupWithSensitiveRole
    config:
      - role: org_admin
        role-client: realm
        severity: Critical
        allowed: ["/OrgAdm"]
        note: Only /OrgAdm may hold org_admin.
        reference: https://wiki.example.com/iam/org-admin
```

## Data and safety

- A realm export contains configuration and, with `--include-users`, user
  records. Keep exports private; they may contain PII.
- Auditors are read-only configuration checks; the live integration performs
  one `partial-export` POST plus an optional users GET with the supplied admin
  token. No configuration is changed.
- Findings are configuration facts, not exploit traffic.
- Upstream provenance: iteratec/kcwarden (Apache-2.0). The Python code was used
  as a behavioural reference; this is an independent Go implementation. Some
  descriptive/message strings are adapted from the Apache-2.0 upstream project;
  attribution and the upstream license text are in third_party/kcwarden/. No
  Python code is linked or executed by the binary.
- The version-up-to-date auditor uses a configurable/current-version floor
  rather than calling GitHub at scan time; update the constant when new Keycloak
  releases ship.

## Known differences / TODO

- Python `--plugin-dir` is intentionally not supported; extension points are
  keyclohack's Go module registry and YAML modules.
- The live audit and the pre-existing `core-authenticated-config-audit` overlap;
  explicit module/tag selection avoids duplicate findings.
- Offline reports use keyclohack's schema (console/JSON/CSV/Markdown/HTML/SARIF),
  not kcwarden's exact JSON field names. A compatibility field mapping is
  possible if needed.
- Future: a single YAML file containing both scanner and kcwarden settings
  (currently the scan uses `--kcwarden-config` for the kcwarden part).
