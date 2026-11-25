// Package vuln contains native vulnerability checks.
package vuln

import "github.com/hakanyavuz/keyclohack/internal/module"

// Modules returns all native vulnerability modules bundled with keyclohack.
func Modules() []module.Module {
	return []module.Module{
		newCVE202618963(),
		newOpenRedirectLogout(),
		newOpenRedirectPostLogout(),
		newRedirectURIWildcard(),
		newXSS6134(),
		newXSS6927(),
		newXSS4137(),
		newXSS20323(),
		newSSRF10770(),
		newBrokenAccess3656(),
		newSessionHijack0264(),
		newAdminPathBypass(),
	}
}
