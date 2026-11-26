// Package checks wires the built-in native modules into the registry.
package checks

import (
	"github.com/hakanyavuz/keyclohack/internal/checks/vuln"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

// Modules returns all native modules bundled with keyclohack.
func Modules() []module.Module {
	out := make([]module.Module, 0, 16)
	out = append(out, reconModules()...)
	out = append(out, configModules()...)
	out = append(out, &adminConfigAudit{})
	out = append(out, &adminAdvisoryAudit{})
	out = append(out, &userAuthorizationAudit{})
	out = append(out, &samlMetadataAudit{})
	out = append(out, &samlBrokerHardening{})
	out = append(out, &oidcDiscoveryAudit{})
	out = append(out, &oauthFlowHardening{})
	out = append(out, &oauthRedirectURIBypass{})
	out = append(out, &ssrfAbsolute{})
	out = append(out, &jwksAudit{})
	out = append(out, &jwtSelfTest{})
	out = append(out, &cveDatabase{})
	out = append(out, kcwardenModules()...)
	out = append(out, vuln.Modules()...)
	return out
}
