// Package authflow implements a small, safe OAuth 2.0 / OpenID Connect flow
// engine used by keyclohack for protocol-level tests and primitives.
//
// # Flows
//
// The package provides testable primitives for:
//
//   - Authorization Code with PKCE (S256): authorization URL construction,
//     authorization response parsing and code exchange.
//   - RFC 8628 device authorization: authorization request and token polling.
//   - OpenID Connect CIBA initiation (backchannel authentication).
//   - RFC 9126 pushed authorization requests (PAR).
//   - RFC 8693 token exchange.
//   - RFC 9449 DPoP proof generation and validation.
//
// # Safety contract
//
// The engine is deliberately conservative:
//
//   - Every flow request is an explicit method call. There is no background
//     poller, scheduler or goroutine, and nothing runs at package init.
//   - Flow state (authorization codes, tokens, PKCE verifiers, DPoP nonces) is
//     kept in memory only. The package never writes to disk, never persists
//     tokens and never sends a secret to an endpoint other than the one named
//     in the caller-supplied request struct.
//   - TokenSet, ClientAuth and Credentials redact secrets in String, GoString
//     and JSON so accidental logging or report serialization cannot leak them.
//   - The engine does not automate login forms, solve challenges, register
//     clients or change passwords. The Authorization Code flow requires the
//     caller to supply the code (or redirect callback URL) obtained through
//     normal user interaction, and supplied user credentials/tokens are only
//     used in the exact request that names them.
//   - The bundled HTTP transport never follows redirects: a 3xx is returned as
//     the protocol response, so credentials are never forwarded to another
//     host by a redirect.
//   - Callers are responsible for invoking flows only against systems they are
//     authorized to test. The scanner's core-oauth-flow-hardening module uses
//     this package only for read-only discovery analysis; it never invokes the
//     state-bearing flow methods.
package authflow
