// Package forensics is the heart of exhume. It walks a repository's history
// and, for every detected secret, reconstructs its EXPOSURE WINDOW: when it
// was introduced, whether it is still in HEAD, the commit that "removed" it
// (which does NOT purge it from history), how many commits contain it, which
// branches still carry it, and how long it has been exposed.
package forensics

import (
	"fmt"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/manavdoshi-dev/exhume/internal/detect"
	"github.com/manavdoshi-dev/exhume/internal/gitwalk"
	"github.com/manavdoshi-dev/exhume/internal/model"
)

// Stats summarises the scan for reporting.
type Stats struct {
	Commits     int
	UniqueBlobs int
	BlobLookups int
	Findings    int
}

type aggregate struct {
	hit        detect.Hit
	introduced model.Location
	lastSeen   model.Location
	commits    map[string]struct{}
	branches   map[string]struct{}
}

// Analyze scans the repository at repoPath and returns one Finding per unique
// secret, each carrying its full exposure window.
func Analyze(repoPath string, eng *detect.Engine, now time.Time) ([]model.Finding, Stats, error) {
	repo, err := git.PlainOpen(repoPath)
	if err != nil {
		return nil, Stats{}, fmt.Errorf("open repo: %w", err)
	}

	bs := gitwalk.NewBlobScanner(eng)
	agg := make(map[string]*aggregate)
	commitFP := make(map[plumbing.Hash]map[string]struct{}) // per-commit fp set

	// Pass 1: every commit object in storage (covers all branches/history).
	commitIter, err := repo.CommitObjects()
	if err != nil {
		return nil, Stats{}, err
	}
	var stats Stats
	err = commitIter.ForEach(func(c *object.Commit) error {
		stats.Commits++
		secrets, err := bs.CommitSecrets(c)
		if err != nil {
			return nil
		}
		fps := make(map[string]struct{}, len(secrets))
		for fp, fh := range secrets {
			fps[fp] = struct{}{}
			loc := model.Location{
				Commit:    shortHash(c.Hash),
				Path:      fh.Path,
				Author:    c.Author.Name,
				Timestamp: c.Author.When,
			}
			a := agg[fp]
			if a == nil {
				a = &aggregate{
					hit:        fh.Hit,
					introduced: loc,
					lastSeen:   loc,
					commits:    make(map[string]struct{}),
					branches:   make(map[string]struct{}),
				}
				agg[fp] = a
			} else if a.hit.Provider == "" && fh.Hit.Provider != "" {
				// Same secret caught by a more specific (provider) rule in a
				// different blob — prefer the specific attribution.
				a.hit = fh.Hit
			}
			if loc.Timestamp.Before(a.introduced.Timestamp) {
				a.introduced = loc
			}
			if loc.Timestamp.After(a.lastSeen.Timestamp) {
				a.lastSeen = loc
			}
			a.commits[loc.Commit] = struct{}{}
		}
		commitFP[c.Hash] = fps
		return nil
	})
	if err != nil {
		return nil, Stats{}, err
	}

	// HEAD presence.
	headFPs := map[string]struct{}{}
	headHash := plumbing.ZeroHash
	if head, err := repo.Head(); err == nil {
		headHash = head.Hash()
		headFPs = commitFP[headHash]
	}

	// Branch attribution: which branch tips still carry each secret.
	if branches, err := repo.Branches(); err == nil {
		_ = branches.ForEach(func(ref *plumbing.Reference) error {
			for fp := range commitFP[ref.Hash()] {
				if a := agg[fp]; a != nil {
					a.branches[ref.Name().Short()] = struct{}{}
				}
			}
			return nil
		})
	}

	// Removal detection along the first-parent mainline from HEAD.
	removed := removalsAlongMainline(repo, headHash, commitFP, agg)

	// Assemble findings.
	findings := make([]model.Finding, 0, len(agg))
	for fp, a := range agg {
		_, inHead := headFPs[fp]
		exposure := model.ExposureWindow{
			Introduced:    a.introduced,
			LastSeen:      a.lastSeen,
			PresentInHEAD: inHead,
			CommitCount:   len(a.commits),
			Branches:      keys(a.branches),
			DaysExposed:   int(now.Sub(a.introduced.Timestamp).Hours() / 24),
		}
		if !inHead {
			if loc, ok := removed[fp]; ok {
				loc.Path = a.lastSeen.Path
				exposure.RemovedAt = loc
			}
		}
		findings = append(findings, model.Finding{
			RuleID:      a.hit.RuleID,
			Provider:    a.hit.Provider,
			Description: a.hit.Description,
			Fingerprint: fp,
			Redacted:    a.hit.Redacted,
			Entropy:     a.hit.Entropy,
			Exposure:    exposure,
			Secret:      a.hit.Secret,
		})
	}

	stats.UniqueBlobs = bs.Unique
	stats.BlobLookups = bs.Lookups
	stats.Findings = len(findings)
	return findings, stats, nil
}

// removalsAlongMainline walks HEAD's first-parent chain oldest→newest and, for
// each secret, records the commit where it went from present to absent — i.e.
// the commit a developer likely believed "removed" the secret.
func removalsAlongMainline(repo *git.Repository, headHash plumbing.Hash, commitFP map[plumbing.Hash]map[string]struct{}, agg map[string]*aggregate) map[string]*model.Location {
	removed := make(map[string]*model.Location)
	if headHash.IsZero() {
		return removed
	}

	// Build first-parent chain newest→oldest, then reverse.
	var chain []*object.Commit
	h := headHash
	for !h.IsZero() {
		c, err := repo.CommitObject(h)
		if err != nil {
			break
		}
		chain = append(chain, c)
		if c.NumParents() == 0 {
			break
		}
		h = c.ParentHashes[0]
	}
	// Reverse to oldest→newest.
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}

	for fp := range agg {
		seen := false
		for _, c := range chain {
			_, present := commitFP[c.Hash][fp]
			if seen && !present {
				removed[fp] = &model.Location{
					Commit:    shortHash(c.Hash),
					Author:    c.Author.Name,
					Timestamp: c.Author.When,
				}
				break
			}
			if present {
				seen = true
			}
		}
	}
	return removed
}

func shortHash(h plumbing.Hash) string { return h.String()[:10] }

func keys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
