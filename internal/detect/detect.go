// Package detect runs compiled rules (and an entropy gate) against blob
// content and returns the secrets it finds. It is deliberately stateless:
// the caller feeds it bytes, it returns hits. History/forensics live elsewhere.
package detect

import (
	"strings"

	"github.com/manavdoshi-dev/exhume/internal/model"
	"github.com/manavdoshi-dev/exhume/internal/rules"
)

// Hit is a single secret detected in a blob (no history context yet).
type Hit struct {
	RuleID      string
	Provider    string
	Description string
	Secret      string // raw value; stays in-process, never serialized directly
	Fingerprint string
	Redacted    string
	Entropy     float64
}

// Engine applies a fixed set of compiled rules.
type Engine struct {
	rules []rules.CompiledRule
}

func New(rs []rules.CompiledRule) *Engine { return &Engine{rules: rs} }

// Scan returns all unique secrets found in content. Duplicates within the same
// blob (same fingerprint) are collapsed.
func (e *Engine) Scan(content []byte) []Hit {
	text := string(content)
	seen := make(map[string]struct{})
	var hits []Hit

	for _, r := range e.rules {
		re := r.Regex()
		// A rule marks the value-bearing part with a named group (?P<secret>…);
		// otherwise the whole match is the secret. This avoids mistaking an
		// alternation/grouping construct for the value.
		secretIdx := re.SubexpIndex("secret")
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			secret := m[0]
			if secretIdx > 0 && m[secretIdx] != "" {
				secret = m[secretIdx]
			}

			// Entropy gate (only when the rule sets a threshold).
			ent := ShannonEntropy(secret)
			if r.Entropy > 0 && ent < r.Entropy {
				continue
			}
			// Keyword gate: require a nearby keyword to cut false positives.
			if len(r.Keywords) > 0 && !hasKeyword(text, m[0], r.Keywords) {
				continue
			}

			fp := model.Fingerprint(secret)
			if _, dup := seen[fp]; dup {
				continue
			}
			seen[fp] = struct{}{}
			hits = append(hits, Hit{
				RuleID:      r.ID,
				Provider:    r.Provider,
				Description: r.Description,
				Secret:      secret,
				Fingerprint: fp,
				Redacted:    model.Redact(secret),
				Entropy:     ent,
			})
		}
	}
	return hits
}

// hasKeyword reports whether any keyword appears on the same line as the match.
func hasKeyword(text, match string, keywords []string) bool {
	idx := strings.Index(text, match)
	if idx < 0 {
		return true
	}
	start := strings.LastIndexByte(text[:idx], '\n') + 1
	end := idx + len(match)
	if nl := strings.IndexByte(text[end:], '\n'); nl >= 0 {
		end += nl
	} else {
		end = len(text)
	}
	line := strings.ToLower(text[start:end])
	for _, k := range keywords {
		if strings.Contains(line, strings.ToLower(k)) {
			return true
		}
	}
	return false
}
