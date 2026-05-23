package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/manavdoshi-dev/exhume/internal/cli"
)

func main() {
	err := cli.Execute()
	if err == nil {
		return
	}
	// A findings-detected error exits 2 (for CI gating) without a scary
	// message; everything else is a real error on stderr, exit 1.
	if errors.Is(err, cli.ErrFindings) {
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "exhume:", err)
	os.Exit(1)
}
