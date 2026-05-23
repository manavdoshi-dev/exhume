// Package cli is exhume's command-line surface.
package cli

import (
	"context"
	"errors"
	"os"
	"os/signal"

	"github.com/spf13/cobra"
)

// ErrFindings is returned (when --fail-on-findings is set) to signal CI that
// secrets were found, without printing it as an error.
var ErrFindings = errors.New("secrets found")

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "exhume",
		Short: "Dig secrets out of git history — and show how long they've been exposed",
		Long: `exhume scans a repository's entire git history for leaked credentials and
reconstructs each secret's exposure window: when it was introduced, whether
it is still in HEAD, the commit that "removed" it (which does NOT purge it
from history), how many commits and branches carry it, and how long it has
been exposed. Optionally it verifies whether each secret is still live.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScanCmd())
	return root
}

// Execute runs exhume with a signal-cancellable context.
func Execute() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return newRootCmd().ExecuteContext(ctx)
}
