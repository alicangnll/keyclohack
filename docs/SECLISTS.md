# SecLists Keycloak identity/access-management paths

keyclohack embeds the SecLists Keycloak path dictionary and uses it as a
read-only endpoint-surface check.

## Source

- Current list:
  https://github.com/danielmiessler/SecLists/blob/db925350dc6512707b51427caf1822aa31f73c0e/Discovery/Web-Content/Service-Specific/Keycloak-Identity-Access-Management.txt
- Original PR that introduced the 25-line list as `Discovery/Web-Content/keycloak.txt`:
  https://github.com/danielmiessler/SecLists/pull/960
- Repo copy: [wordlists/keycloak-seclists.txt](../wordlists/keycloak-seclists.txt)
- Embedded copy: `internal/checks/wordlists/keycloak-seclists.txt`

## Check

`core-seclists-keycloak-paths` (Info, recon) probes the 25 paths with:

- `{realm-name}` replaced by the discovered realm
- `{user-id}` replaced by a zero UUID probe value
- `{client-id}` replaced by `account`
- `{role-name}` replaced by `offline_access`

It reports one Info surface finding per realm with reachable and admin-surface
paths, and a **High** finding if an admin path returns unauthenticated `2xx
application/json` data. A `401/403` admin response is recorded as reachable
surface, not as a vulnerability.

The check is GET-only, sends no credentials unless the operator supplied a
global header/token configuration, does not mutate state and does not send
exploit payloads. Info findings are hidden from the default console view but
remain in JSON/Markdown/HTML/SARIF/CSV reports.

## Usage

```bash
keyclohack scan -u https://sso.example.com --show-info
keyclohack scan -u https://sso.example.com -m core-seclists-keycloak-paths --format json
```

## Limitations

- The list is a surface dictionary, not a vulnerability catalogue. Most
  Keycloak admin paths answer 401/403 or redirect to the admin console.
- Placeholder user/client/role values are synthetic; paths with ID-specific
  behavior may return 404 even when the API exists.
- The check intentionally does not authenticate, so it cannot prove IDOR,
  broken object-level authorization or admin data exposure beyond the
  unauthenticated JSON case.
