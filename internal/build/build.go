// Package build holds build-time metadata.
package build

var (
	// Version is the keyclohack release version (overridable with -ldflags).
	Version = "1.30.0"
	// Commit is the git commit the binary was built from.
	Commit = "dev"
	// Date is the build date.
	Date = "unknown"
)
