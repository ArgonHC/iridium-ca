// Command iridium is the Iridium certificate authority.
package main

import (
	"os"

	"github.com/ArgonHC/iridium-ca/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
