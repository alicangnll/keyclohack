// Package modules embeds the bundled YAML check modules.
package modules

import "embed"

// FS contains the built-in modules under the keycloak/ directory.
//
//go:embed keycloak
var FS embed.FS
