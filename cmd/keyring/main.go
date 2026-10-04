// Command keyring is the Coffer command line.
//
// It authenticates against a cofferd server and saves, pulls and deletes
// secrets by path:
//
//	keyring login --server https://coffer.internal
//	keyring set services/api/db/password           # reads stdin, no echo on a TTY
//	keyring get services/api/db/password --raw
//	keyring ls /services --recursive
//	keyring rm services/api/db/password
//
// This file is deliberately thin: everything else lives in internal/cli so
// that Run returns an exit code instead of calling os.Exit, which is what
// makes the whole CLI testable in-process.
package main

import (
	"os"

	"github.com/rahulkj/coffer/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
