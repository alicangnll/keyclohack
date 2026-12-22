// Package vuln contains native vulnerability checks.
package vuln

import "github.com/hakanyavuz/keyclohack/internal/module"

func newCVE20248883() module.Module   { return &cve20248883{} }
func newCVE202027838() module.Module  { return &cve202027838{} }
func newCVE2026117691() module.Module { return &cve2026117691{} }
func newCVE2026127227() module.Module { return &cve2026127227{} }
func newCVE201814655() module.Module  { return &cve201814655{} }

// Modules returns all native vulnerability modules bundled with keyclohack.
func Modules() []module.Module {
	return []module.Module{
		newCVE202618963(),
		newJava4Shell(),
		newCVE20248883(),
		newCVE202027838(),
		newCVE2026117691(),
		newCVE2026127227(),
		newCVE201814655(),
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
