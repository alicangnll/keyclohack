// Command keyclohack is a modular Keycloak security scanner.
package main

import (
	"os"

	"github.com/hakanyavuz/keyclohack/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
