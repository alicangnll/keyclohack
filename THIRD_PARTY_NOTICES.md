# Third-party notices

## iteratec/kcwarden

This project contains a Go reimplementation of the configuration-auditor and
monitor feature set of **iteratec/kcwarden**:

- Upstream: https://github.com/iteratec/kcwarden
- License: Apache License 2.0 (see [third_party/kcwarden/LICENSE](third_party/kcwarden/LICENSE))
- Snapshot: upstream commit d6ee9cf (2026-11-23) was used as the behavioural reference.
- Nature of reuse: independent Go implementation of the checks. Some short and
  long descriptive messages/reference URLs are adapted from the upstream project
  (Apache-2.0). No Python source code is linked, vendored or executed by
  keyclohack.
- Changes: reimplemented in Go; integrated into the keyclohack finding/report
  model; added robustness for malformed exports where the Python implementation
  would raise; template-placeholder and regex semantics preserved.

keyclohack itself is MIT-licensed. The Apache-2.0 license text is retained in
third_party/kcwarden/LICENSE for the adapted material.
