// Command quadsec is a security and hardening linter for Podman Quadlet unit files.
package main

import (
	"os"

	"github.com/ebourgess/quadsec/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args, os.Stdout, os.Stderr))
}
