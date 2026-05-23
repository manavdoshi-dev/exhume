package cli

import (
	"sort"
	"time"

	"github.com/manavdoshi-dev/exhume/internal/baseline"
	"github.com/manavdoshi-dev/exhume/internal/detect"
	"github.com/manavdoshi-dev/exhume/internal/forensics"
	"github.com/manavdoshi-dev/exhume/internal/model"
	"github.com/manavdoshi-dev/exhume/internal/rules"
	"github.com/manavdoshi-dev/exhume/internal/verify"
	"github.com/spf13/cobra"
)

func newScanCmd() *cobra.Command {
	var (
		rulePath     string
		baselinePath string
		doVerify     bool
		onlyLive     bool
		asJSON       bool
		failOn       bool
	)
	cmd := &cobra.Command{
		Use:   "scan [repo-path]",
		Short: "Scan a repository's history for secrets and report their exposure windows",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			repoPath := "."
			if len(args) == 1 {
				repoPath = args[0]
			}

			rs, err := loadRules(rulePath)
			if err != nil {
				return err
			}
			base, err := baseline.Load(baselinePath)
			if err != nil {
				return err
			}

			eng := detect.New(rs)
			findings, stats, err := forensics.Analyze(repoPath, eng, time.Now())
			if err != nil {
				return err
			}

			findings, suppressed := base.Filter(findings)

			if doVerify {
				v := verify.New()
				for i := range findings {
					v.Verify(cmd.Context(), &findings[i])
				}
			}
			if onlyLive {
				findings = keepLive(findings)
			}

			sortFindings(findings)

			if asJSON {
				if err := renderJSON(cmd, findings, stats, suppressed); err != nil {
					return err
				}
			} else {
				renderHuman(cmd, findings, stats, suppressed, doVerify)
			}

			if failOn && len(findings) > 0 {
				return ErrFindings
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&rulePath, "rules", "", "additional YAML rule pack (layered on built-in defaults)")
	cmd.Flags().StringVar(&baselinePath, "baseline", "", "file of fingerprints to suppress")
	cmd.Flags().BoolVar(&doVerify, "verify", false, "check whether each secret is still live (sends it to the provider API)")
	cmd.Flags().BoolVar(&onlyLive, "only-live", false, "with --verify, show only secrets confirmed live")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit findings as JSON")
	cmd.Flags().BoolVar(&failOn, "fail-on-findings", false, "exit non-zero if any findings remain (for CI)")
	return cmd
}

func loadRules(path string) ([]rules.CompiledRule, error) {
	if path == "" {
		return rules.Default()
	}
	return rules.LoadFile(path)
}

func keepLive(in []model.Finding) []model.Finding {
	out := in[:0]
	for _, f := range in {
		if f.Verify.Live {
			out = append(out, f)
		}
	}
	return out
}

// sortFindings ranks the scariest first: live, then still-in-HEAD, then by how
// long they've been exposed.
func sortFindings(f []model.Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Verify.Live != f[j].Verify.Live {
			return f[i].Verify.Live
		}
		if f[i].Exposure.PresentInHEAD != f[j].Exposure.PresentInHEAD {
			return f[i].Exposure.PresentInHEAD
		}
		return f[i].Exposure.DaysExposed > f[j].Exposure.DaysExposed
	})
}
