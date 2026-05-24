package cli

import (
	"encoding/json"
	"fmt"

	"github.com/manavdoshi-dev/exhume/internal/forensics"
	"github.com/manavdoshi-dev/exhume/internal/model"
	"github.com/spf13/cobra"
)

const dateFmt = "2006-01-02"

func renderHuman(cmd *cobra.Command, findings []model.Finding, stats forensics.Stats, suppressed int, verified bool) {
	out := cmd.OutOrStdout()

	fmt.Fprintf(out, "scanned %d commits, %d unique blobs (%d tree references, dedup'd)\n",
		stats.Commits, stats.UniqueBlobs, stats.BlobLookups)

	if len(findings) == 0 {
		fmt.Fprintln(out, "no secrets found.")
		if suppressed > 0 {
			fmt.Fprintf(out, "(%d suppressed by baseline)\n", suppressed)
		}
		return
	}

	fmt.Fprintf(out, "\n%d secret(s) found:\n", len(findings))
	for _, f := range findings {
		desc := f.Description
		if f.Provider != "" {
			desc = f.Provider + " · " + desc
		}
		fmt.Fprintf(out, "\n  [%s] %s\n", f.RuleID, desc)
		fmt.Fprintf(out, "    value    : %s  (entropy %.1f)\n", f.Redacted, f.Entropy)

		e := f.Exposure
		fmt.Fprintf(out, "    intro    : %s by %s in %s (commit %s)\n",
			e.Introduced.Timestamp.Format(dateFmt), e.Introduced.Author, e.Introduced.Path, e.Introduced.Commit)

		switch {
		case e.PresentInHEAD:
			fmt.Fprintf(out, "    status   : STILL IN HEAD — live in the current tree\n")
		case e.RemovedAt != nil:
			fmt.Fprintf(out, "    status   : removed %s by %s (commit %s) — but STILL IN HISTORY, clonable\n",
				e.RemovedAt.Timestamp.Format(dateFmt), e.RemovedAt.Author, e.RemovedAt.Commit)
		default:
			fmt.Fprintf(out, "    status   : not in HEAD — present in history\n")
		}

		fmt.Fprintf(out, "    exposure : %d days · %d commit(s)", e.DaysExposed, e.CommitCount)
		if len(e.Branches) > 0 {
			fmt.Fprintf(out, " · branches: %v", e.Branches)
		}
		fmt.Fprintln(out)

		if verified {
			switch {
			case !f.Verify.Attempted:
				fmt.Fprintf(out, "    verify   : not checkable for this provider\n")
			case f.Verify.Live:
				fmt.Fprintf(out, "    verify   : ⚠ LIVE — this credential still authenticates\n")
			default:
				fmt.Fprintf(out, "    verify   : not live (%s)\n", f.Verify.Detail)
			}
		}
	}

	fmt.Fprintf(out, "\n%d finding(s)", len(findings))
	if suppressed > 0 {
		fmt.Fprintf(out, ", %d suppressed by baseline", suppressed)
	}
	fmt.Fprintln(out)
}

type jsonReport struct {
	Stats      forensics.Stats `json:"stats"`
	Suppressed int             `json:"suppressed"`
	Findings   []model.Finding `json:"findings"`
}

func renderJSON(cmd *cobra.Command, findings []model.Finding, stats forensics.Stats, suppressed int) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{Stats: stats, Suppressed: suppressed, Findings: findings})
}
