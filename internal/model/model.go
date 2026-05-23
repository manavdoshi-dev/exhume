// Package model defines the core domain types for exhume: detected secrets
// and, crucially, their exposure window across git history.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Rule is a single detection rule, loaded from a YAML rule pack.
type Rule struct {
	ID          string  `yaml:"id"`
	Description string  `yaml:"description"`
	Regex       string  `yaml:"regex"`
	Provider    string  `yaml:"provider"`    // e.g. "aws", "github", "" for generic
	Entropy     float64 `yaml:"entropy"`     // min Shannon entropy (bits/char); 0 = disabled
	Keywords    []string `yaml:"keywords"`   // optional require-near keywords to cut FPs
}

// Location pins where a secret value was seen in history.
type Location struct {
	Commit    string    `json:"commit"`
	Path      string    `json:"path"`
	Author    string    `json:"author"`
	Timestamp time.Time `json:"timestamp"`
}

// ExposureWindow is exhume's headline output: the lifetime of a secret in the
// repository's history, not just the fact that it exists.
type ExposureWindow struct {
	// Introduced is the earliest commit that contains the secret.
	Introduced Location `json:"introduced"`
	// LastSeen is the most recent commit that contains it.
	LastSeen Location `json:"last_seen"`
	// PresentInHEAD reports whether the secret is still in the current tree.
	PresentInHEAD bool `json:"present_in_head"`
	// RemovedAt, if set, is the commit where the secret disappeared from the
	// tree. The point exhume makes: removal here does NOT purge it from
	// history — it remains clonable, so exposure continues until rotation.
	RemovedAt *Location `json:"removed_at,omitempty"`
	// CommitCount is how many distinct commits contain the secret.
	CommitCount int `json:"commit_count"`
	// Branches lists branch tips whose history contains the secret.
	Branches []string `json:"branches,omitempty"`
	// DaysExposed is the age of the exposure from Introduced to now.
	DaysExposed int `json:"days_exposed"`
}

// Verification records the result of checking whether a secret still works.
type Verification struct {
	Attempted bool   `json:"attempted"`
	Live      bool   `json:"live"`
	Detail    string `json:"detail,omitempty"`
}

// Finding is one detected secret plus its forensic context.
type Finding struct {
	RuleID      string         `json:"rule_id"`
	Provider    string         `json:"provider,omitempty"`
	Description string         `json:"description"`
	// Fingerprint is a stable, non-reversible ID for the secret value (used
	// for dedup and baseline suppression). It is NOT the secret itself.
	Fingerprint string         `json:"fingerprint"`
	// Redacted is a masked preview, e.g. "AKIA…J7QF", safe to print/log.
	Redacted    string         `json:"redacted"`
	Entropy     float64        `json:"entropy"`
	Exposure    ExposureWindow `json:"exposure"`
	Verify      Verification   `json:"verification"`
	// Secret is the raw value, kept in-process for verification only. The
	// `json:"-"` tag guarantees it is never written to output or baselines.
	Secret string `json:"-"`
}

// Fingerprint returns a stable, non-reversible ID for a secret VALUE. It is
// keyed on the value alone (not the rule) so the same secret caught by two
// overlapping rules collapses to one finding, and so a baseline entry
// suppresses a secret regardless of which rule matched it.
func Fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:16])
}

// Redact masks a secret for safe display: keeps a few leading/trailing chars.
func Redact(secret string) string {
	r := []rune(secret)
	if len(r) <= 8 {
		return "********"
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}
