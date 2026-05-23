// Package baseline loads a set of known-finding fingerprints to suppress, so
// teams can acknowledge accepted/legacy findings and only see what's new —
// the standard way mature scanners stay usable in CI without alert fatigue.
package baseline

import (
	"bufio"
	"os"
	"strings"

	"github.com/manavdoshi-dev/exhume/internal/model"
)

// Set is a collection of suppressed fingerprints.
type Set map[string]struct{}

// Load reads a baseline file (one fingerprint per line; blank lines and lines
// beginning with '#' are ignored). A missing path yields an empty set.
func Load(path string) (Set, error) {
	s := make(Set)
	if path == "" {
		return s, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s[line] = struct{}{}
	}
	return s, sc.Err()
}

// Filter drops findings whose fingerprint is in the set, returning the kept
// findings and the number suppressed.
func (s Set) Filter(findings []model.Finding) ([]model.Finding, int) {
	if len(s) == 0 {
		return findings, 0
	}
	kept := findings[:0]
	suppressed := 0
	for _, f := range findings {
		if _, ok := s[f.Fingerprint]; ok {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed
}
