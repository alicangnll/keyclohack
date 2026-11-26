# OAuth/OIDC flow engine and flow-hardening checks

This page documents the `internal/authflow` package (a safe, in-memory OAuth 2.0 /
OpenID Connect flow engine) and the read-only native module
`core-oauth-flow-hardening` that inspects OAuth/OIDC flow capabilities and
authorization-endpoint redirect handling.

Both pieces share one rule: **protocol flows are only ever executed when an
explicit caller (a unit test or an authorized operator-run tool) invokes them,
and the scanner check itself never performs a state-bearing flow request.** The
check uses metadata plus plain GET probes only.

- Engine package: `internal/authflow` (stdlib only, no new dependencies)
- Check module: `internal/checks/oauth_flow.go`, bound into the registry as
  `&oauthFlowHardening{}` in `internal/checks/checks.go`
- Tests: `internal/authflow/*_test.go`, `internal/checks/oauth_flow_test.go`
- Module id: `core-oauth-flow-hardening`

## Safety boundaries

| Rule | How it is enforced |
|---|---|
| No flow traffic during a scan | `core-oauth-flow-hardening` only calls `Get` on discovery and authorization endpoints. It never calls the token, device, PAR or CIBA endpoints; the tests assert this by recording every request. |
| No login, no code exchange, no token minting | The redirect probes send an authorization GET with a reserved `.invalid` redirect URI and never submit the login form. No authorization code is ever present, so there is nothing to exchange. |
| No state changes | No dynamic client registration, no password changes, no session or client creation, no token replay. Probes use a fresh cookie jar per request (`module.Context.Fork`) and never follow redirects. |
| No third-party traffic | Every unregistered redirect_uri uses the reserved RFC 2606 `keyclohack.invalid` domain, which cannot resolve; redirects are not followed, so an accepted probe cannot send traffic to a real host. |
| No persisted secrets | `authflow` never writes tokens, codes, verifiers or credentials to disk. `TokenSet`, `ClientAuth` and `Credentials` redact secrets in `String`, `GoString` and JSON. Findings and evidence never include response bodies, `Set-Cookie` headers or discovery values outside the reviewed fields. |
| Fail closed | A client is only probed when an unregistered control redirect_uri is rejected first. Inconclusive responses (WAF, 5xx, 404, unrelated redirects) stop probing for that client. A realm without discovery metadata is skipped entirely instead of guessing endpoints. |
| No exploit payloads | Probes are limited to the redirect hardening cases listed below; there are no XSS/CRLF/SQL/command-injection payloads and no requested state changes. |

The engine accepts supplied user credentials/tokens for callers that need them:

- `CodeExchangeRequest.Code` - authorization code obtained by the user;
- `CIBARequest.LoginHint` / `.LoginHintToken` / `.IDTokenHint` / `.UserCode` - supplied user hints;
- `TokenExchangeRequest.SubjectToken` / `.ActorToken` - supplied tokens;
- `authflow.Credentials` - a redaction-safe container whose `ApplyCIBA` and
  `ApplyTokenExchange` helpers fill a request without overriding explicitly set
  values.

They are used only by the explicit request that names them, are never logged or
serialized in clear text, and add no persistence path.

## Engine API (`internal/authflow`)

```go
client := authflow.New(authflow.Options{}) // redirect-disabled HTTP transport

// Authorization Code + PKCE (S256).
pkce, _ := authflow.GeneratePKCE()
authURL, _ := authflow.BuildAuthorizationURL(authflow.AuthorizationRequest{
    Endpoint:    issuer + "/protocol/openid-connect/auth",
    ClientID:    "app",
    RedirectURI: "https://app.example/cb",
    Scope:       []string{"openid", "profile"},
    PKCE:        &pkce,
})
// ... user signs in out of band; the callback is supplied by the caller ...
result, err := authflow.ParseAuthorizationResponse(callbackURL, authURL.State)
if err != nil { /* state mismatch or OAuth error */ }
token, err := client.ExchangeAuthorizationCode(ctx, authflow.CodeExchangeRequest{
    TokenEndpoint: issuer + "/protocol/openid-connect/token",
    Client:        authflow.ClientAuth{ClientID: "app", ClientSecret: "…", Method: authflow.ClientAuthSecretBasic},
    RedirectURI:   "https://app.example/cb",
    Code:          result.Code,
    PKCE:          &pkce,
})
_ = token // in memory only
```

```go
// RFC 8628 device authorization + polling (interval, slow_down and expiry aware).
device, _ := client.StartDeviceAuthorization(ctx, authflow.DeviceAuthorizationRequest{
    DeviceAuthorizationEndpoint: issuer + "/protocol/openid-connect/device",
    Client:                      authflow.ClientAuth{ClientID: "device-app"},
    Scope:                       []string{"openid"},
})
// Show device.UserCode to the user; the engine never submits it.
token, _ := client.PollDeviceToken(ctx, authflow.DeviceTokenRequest{
    TokenEndpoint: issuer + "/protocol/openid-connect/token",
    Client:        authflow.ClientAuth{ClientID: "device-app"},
}, device)

// CIBA initiation (caller supplies the user hint/token).
ciba, _ := client.InitiateBackchannelAuthentication(ctx, authflow.CIBARequest{
    Endpoint:  issuer + "/protocol/openid-connect/ext/ciba/auth",
    Client:    authflow.ClientAuth{ClientID: "app", ClientSecret: "…", Method: authflow.ClientAuthSecretPost},
    Scope:     []string{"openid"},
    LoginHint: "alice@example.com",
})

// PAR (RFC 9126) + front-channel request_uri.
par, _ := client.PushAuthorizationRequest(ctx, authflow.PARRequest{
    Endpoint:      issuer + "/protocol/openid-connect/ext/par/request",
    Client:        authflow.ClientAuth{ClientID: "app", ClientSecret: "…", Method: authflow.ClientAuthSecretBasic},
    Authorization: authflow.AuthorizationRequest{ClientID: "app", RedirectURI: "https://app.example/cb", PKCE: &pkce},
})
frontChannel, _ := authflow.BuildPARAuthorizationURL(issuer+"/protocol/openid-connect/auth", "app", par.RequestURI)

// RFC 8693 token exchange (caller supplies the subject token).
exchanged, _ := client.ExchangeToken(ctx, authflow.TokenExchangeRequest{
    TokenEndpoint: issuer + "/protocol/openid-connect/token",
    Client:        authflow.ClientAuth{ClientID: "app", ClientSecret: "…", Method: authflow.ClientAuthSecretBasic},
    SubjectToken:  subjectAccessToken,
    Audience:      []string{"api://downstream"},
})
```

```go
// RFC 9449 DPoP proofs.
dpop, _ := authflow.GenerateDPoPKey()
proof, _ := dpop.Proof(authflow.DPoPProofOptions{
    HTM:         "POST",
    HTU:         issuer + "/protocol/openid-connect/token",
    AccessToken: accessToken, // optional ath claim
    Nonce:       serverNonce, // optional server nonce
})
parsed, err := authflow.ValidateDPoPProof(proof, authflow.DPoPValidationOptions{
    Method:      "POST",
    URL:         issuer + "/protocol/openid-connect/token",
    AccessToken: accessToken,
    Nonce:       serverNonce,
})
```

Engine design notes:

- `Transport` is injectable; the default `HTTPTransport` disables redirect
  following so a 3xx is a terminal protocol response.
- `Options.Clock` and `Options.Sleep` are injectable so device-flow polling and
  DPoP freshness are deterministic in tests.
- `TokenSet.IssuedAt` / `ExpiresIn` are derived from the engine clock; tokens are
  read-only values, not persisted anywhere.
- Client authentication supports `none` (public), `client_secret_basic`,
  `client_secret_post` and `private_key_jwt` (ES256 client assertions).
- PKCE is generated as S256 by default; `plain` only exists for detection and
  interoperability tests and is never generated.

## Check module: `core-oauth-flow-hardening`

Read-only module, category `oauth`, module severity `medium` (the maximum any
finding from this module can have is Medium). It runs for up to three discovered
realms.

### 1. Discovery capability drift

Fetches `{realm}/.well-known/openid-configuration` and falls back to
`{realm}/.well-known/oauth-authorization-server`. Missing discovery => realm
skipped. Signals come from `authflow.AnalyzeDiscovery`; the signal severity
type cannot express High/Critical by construction.

| Signal id suffix | Severity | Meaning |
|---|---|---|
| `par-advertised-not-required` | info | PAR endpoint advertised, `require_pushed_authorization_requests` false/absent: front-channel tampering is not prevented by policy. |
| `par-without-request-uri-support` | low | PAR advertised while `request_uri_parameter_supported` is false (inconsistent metadata). |
| `par-without-pkce` | low | PAR advertised without S256 among the code challenge methods. |
| `par-required-without-endpoint` | medium | `require_pushed_authorization_requests` true but no PAR endpoint advertised. |
| `pkce-not-advertised` | medium | `code_challenge_methods_supported` absent. |
| `pkce-without-s256` | medium | PKCE advertised without S256. |
| `pkce-plain` | low | PKCE plain advertised alongside S256. |
| `device-grant-enabled` | info | RFC 8628 device authorization enabled (device-code phishing surface). |
| `device-endpoint-without-grant` | low | Device endpoint advertised without the `device_code` grant. |
| `device-grant-without-endpoint` | low | `device_code` grant advertised without the device endpoint. |
| `ciba-enabled` | info | CIBA backchannel authentication enabled. |
| `ciba-endpoint-without-grant` | low | CIBA endpoint advertised without the CIBA grant type. |
| `ciba-grant-without-endpoint` | low | CIBA grant advertised without the backchannel endpoint. |
| `ciba-without-delivery-modes` | info | CIBA advertised without `backchannel_token_delivery_modes_supported`. |
| `token-exchange-enabled` | info | RFC 8693 token exchange advertised (delegation/impersonation surface). |
| `token-exchange-public-clients` | low | Token exchange advertised while `token_endpoint_auth_methods_supported` allows `none`. |
| `dpop-advertised` | info | RFC 9449 DPoP advertised; verify enforcement, not just advertisement. |
| `dpop-without-es256` | low | DPoP advertised without ES256. |
| `dpop-weak-algorithms` | low | DPoP advertised with `none` or HMAC algorithms. |
| `authorization-code-without-endpoint` | low | `authorization_code` grant advertised without an authorization endpoint. |
| `authorization-endpoint-without-grant` | info | Authorization endpoint advertised without the `authorization_code` grant. |

Capability drift is intentionally informational/low; the descriptions state the
hardening meaning and never claim exploitability from metadata alone.

### 2. Authorization-endpoint redirect hardening probes

Only run for a realm with an advertised authorization endpoint and at least one
already-enumerated client id (`target.Clients`, populated by discovery). Each
probe is a single `GET` with a fresh cookie jar, no redirect following and a
generated S256 `code_challenge` so PKCE-enforcing clients do not reject the
probe for the wrong reason.

For each client (bounded):

1. **Control**: `redirect_uri=https://keyclohack.invalid/kcw-flow-control-<nonce>`.
   - rejected (400 / `invalid redirect_uri`) => continue with the narrower probes;
   - accepted (login flow started) => `unregistered-redirect-uri` finding (Medium, firm):
     the client does not enforce a redirect_uri allowlist; no login was submitted
     and no code was issued;
   - inconclusive => stop probing that client.

2. Narrower probes, reported only when accepted while the control was rejected:

| Probe id suffix | Severity / confidence | What it tests |
|---|---|---|
| `missing-redirect-uri` | low / firm | A code request with no redirect_uri starts a login flow; the endpoint does not require the parameter. |
| `fragment-redirect-uri` | low / firm | A canary redirect_uri ending in `#fragment` is accepted; fragment normalization before allowlist matching. |
| `userinfo-redirect-uri` | low / firm | `https://<target-host>@keyclohack.invalid/cb` is accepted; validator confuses the userinfo part with the host. |
| `origin-path-redirect-uri` | low / tentative | An unregistered path on the target origin is accepted; may be an intentional wildcard same-origin pattern, hence tentative. |

Findings include the probed client id, the candidate redirect URI, HTTP status,
acceptance reason and Location; response evidence carries only status, URL,
`Location` and `Content-Type`. No response bodies and no cookies are stored.

### Relationship to existing modules

- `core-oidc-discovery-audit` reports single-capability observations (DCR,
  device/CIBA/PAR enabled, legacy grants, PKCE plain, CORS).
- `core-oauth-redirect-uri-bypass` actively tests registered clients with an
  admin token and can attribute a bypass to a specific registered URI (High).
- `core-oauth-flow-hardening` focuses on **capability drift between related
  metadata fields** and on **unauthenticated redirect-hardening drift**, and is
  deliberately capped at Medium so a metadata inconsistency is never reported as
  a critical vulnerability. Where the authenticated module cannot run (no admin
  token), this module still gives a conservative redirect validation signal.

## Tests

```bash
gofmt -l internal/authflow internal/checks/oauth_flow.go internal/checks/oauth_flow_test.go
go vet ./internal/authflow/... ./internal/checks/...
go test ./internal/authflow/... ./internal/checks/...
```

`internal/authflow` tests use `httptest` for every flow and cover:

- RFC 7636 PKCE generation/validation including the RFC test vector, verifier
  syntax bounds and tampering detection.
- Authorization URL construction (endpoint query preservation, generated
  state/nonce, no verifier leakage, parameter override protection), callback
  parsing (query and fragment), state mismatch and OAuth error handling.
- Code exchange against an `httptest` token endpoint: form fields, PKCE
  verifier, basic/post/private_key_jwt client authentication, DPoP proof header
  validation, error responses, and token redaction in `String`/`GoString`/JSON.
- Device authorization start + polling with a fake clock: interval waits,
  `slow_down` (+5s), `authorization_pending`, `expired_token`, deadline,
  context cancellation and unsupported grant errors.
- CIBA initiation validation and form contents; PAR request/response and
  `BuildPARAuthorizationURL`; RFC 8693 token exchange fields and error handling.
- DPoP: proof round trip, htm/htu/ath/nonce/freshness/jti checks, tampered
  signatures, `alg=none`, HMAC alg, wrong typ, missing/private JWK, symmetric
  JWK, foreign-key signature, htu normalization and stable JWK thumbprint.
- Discovery parsing and capability-drift analysis, including severity caps,
  clean hardened metadata producing no signals and PAR/device/CIBA drift cases.

`internal/checks/oauth_flow_test.go` covers:

- Discovery capability findings (severities, no High/Critical, finding
  validation) and zero probes when no clients are enumerated.
- Redirect probes against an `httptest` authorization server: strict client
  (missing redirect_uri and same-origin path accepted), loose client (control
  accepted => Medium), unknown client (no findings), plus a strict read-only
  assertion that every request was a `GET` to a discovery or authorization path.
- Skip behavior without discovery metadata and without an authorization
  endpoint; RFC 8414 metadata fallback; inconclusive endpoint returns no probe
  findings.
- Secret hygiene: the findings JSON never contains the test session cookie,
  discovery canaries, response bodies or `Set-Cookie` headers.

## References

- RFC 6749 - The OAuth 2.0 Authorization Framework
- RFC 7636 - Proof Key for Code Exchange (PKCE)
- RFC 8628 - OAuth 2.0 Device Authorization Grant
- RFC 8693 - OAuth 2.0 Token Exchange
- RFC 9126 - OAuth 2.0 Pushed Authorization Requests
- RFC 9449 - OAuth 2.0 Demonstrating Proof of Possession (DPoP)
- RFC 9700 - Best Current Practice for OAuth 2.0 Security
- OpenID Connect Discovery 1.0, OpenID Connect CIBA Core 1.0
