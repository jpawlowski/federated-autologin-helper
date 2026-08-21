// Command falh-server is the FALH backend: OIDC-authenticated credential broker,
// administration interface and API for the browser extension.
//
// See docs/en/development/architecture.md for the overall design.
package main

import (
	"fmt"
	"os"
)

// version is set at build time via -ldflags.
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "falh-server: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		fmt.Println(version)
		return nil
	}
	return fmt.Errorf("not implemented yet: the server is being built in phases, see docs/en/development/architecture.md")
}
