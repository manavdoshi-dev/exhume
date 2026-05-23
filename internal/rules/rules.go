// Package rules loads detection rule packs (YAML) and compiles them into a
// form the detection engine can run.
package rules

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"

	"github.com/manavdoshi-dev/exhume/internal/model"
	"gopkg.in/yaml.v3"
)

//go:embed default.yaml
var defaultPack []byte

// CompiledRule pairs a rule with its compiled regex.
type CompiledRule struct {
	model.Rule
	re *regexp.Regexp
}

// Regex exposes the compiled pattern to the detection engine.
func (c CompiledRule) Regex() *regexp.Regexp { return c.re }

type pack struct {
	Rules []model.Rule `yaml:"rules"`
}

// Default returns the embedded built-in rule pack, compiled.
func Default() ([]CompiledRule, error) {
	return compile(defaultPack)
}

// LoadFile loads and compiles a rule pack from disk, layered on top of the
// built-in defaults (user rules append to, not replace, the defaults).
func LoadFile(path string) ([]CompiledRule, error) {
	base, err := Default()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule pack: %w", err)
	}
	extra, err := compile(raw)
	if err != nil {
		return nil, err
	}
	return append(base, extra...), nil
}

func compile(raw []byte) ([]CompiledRule, error) {
	var p pack
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse rule pack: %w", err)
	}
	out := make([]CompiledRule, 0, len(p.Rules))
	for _, r := range p.Rules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("rule %q: bad regex: %w", r.ID, err)
		}
		out = append(out, CompiledRule{Rule: r, re: re})
	}
	return out, nil
}
