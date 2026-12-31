// Command open-agent-runtime finds the AI agents on a machine and what they may do.
package main

import (
	"os"

	"github.com/authsec-ai/open-agent-runtime/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
