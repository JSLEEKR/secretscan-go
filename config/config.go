// Package config handles JSON-based rule configuration for secretscan-go.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

// Severity levels for findings.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Config is the top-level configuration.
type Config struct {
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Rules       []Rule      `json:"rules"`
	Allowlist   Allowlist   `json:"allowlist"`
}

// Rule defines a secret detection rule.
type Rule struct {
	ID          string    `json:"id"`
	Description string    `json:"description"`
	Regex       string    `json:"regex"`
	Path        string    `json:"path"`
	SecretGroup int       `json:"secretGroup"`
	Entropy     float64   `json:"entropy"`
	Keywords    []string  `json:"keywords"`
	Tags        []string  `json:"tags"`
	Severity    Severity  `json:"severity"`
	Allowlist   Allowlist `json:"allowlist"`

	// Compiled fields (not serialized)
	CompiledRegex *regexp.Regexp `json:"-"`
	CompiledPath  *regexp.Regexp `json:"-"`
}

// Allowlist defines patterns to exclude from findings.
type Allowlist struct {
	Description string   `json:"description"`
	Paths       []string `json:"paths"`
	Regexes     []string `json:"regexes"`
	StopWords   []string `json:"stopWords"`
	Commits     []string `json:"commits"`
	Condition   string   `json:"condition"` // "AND" or "OR" (default: "OR")

	// Compiled fields
	CompiledPaths   []*regexp.Regexp `json:"-"`
	CompiledRegexes []*regexp.Regexp `json:"-"`
}

// Load reads a config from a JSON file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}
	return Parse(data)
}

// Parse parses config from JSON bytes.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := cfg.Compile(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Compile compiles all regex patterns in the config.
func (c *Config) Compile() error {
	for i := range c.Rules {
		if err := c.Rules[i].compile(); err != nil {
			return fmt.Errorf("rule %q: %w", c.Rules[i].ID, err)
		}
	}
	if err := c.Allowlist.compile(); err != nil {
		return fmt.Errorf("global allowlist: %w", err)
	}
	return nil
}

func (r *Rule) compile() error {
	if r.Regex != "" {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return fmt.Errorf("compiling regex: %w", err)
		}
		r.CompiledRegex = re
	}
	if r.Path != "" {
		re, err := regexp.Compile(r.Path)
		if err != nil {
			return fmt.Errorf("compiling path regex: %w", err)
		}
		r.CompiledPath = re
	}
	if r.Severity == "" {
		r.Severity = SeverityMedium
	}
	return r.Allowlist.compile()
}

// Compile compiles the allowlist regex patterns.
func (a *Allowlist) Compile() error {
	return a.compile()
}

func (a *Allowlist) compile() error {
	if a.Condition == "" {
		a.Condition = "OR"
	}
	for _, p := range a.Paths {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("compiling allowlist path %q: %w", p, err)
		}
		a.CompiledPaths = append(a.CompiledPaths, re)
	}
	for _, r := range a.Regexes {
		re, err := regexp.Compile(r)
		if err != nil {
			return fmt.Errorf("compiling allowlist regex %q: %w", r, err)
		}
		a.CompiledRegexes = append(a.CompiledRegexes, re)
	}
	return nil
}

// MergeRules appends additional rules to the config.
func (c *Config) MergeRules(rules []Rule) error {
	for i := range rules {
		if err := rules[i].compile(); err != nil {
			return fmt.Errorf("rule %q: %w", rules[i].ID, err)
		}
	}
	c.Rules = append(c.Rules, rules...)
	return nil
}
