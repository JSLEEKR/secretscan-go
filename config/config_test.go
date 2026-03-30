package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseMinimalConfig(t *testing.T) {
	data := []byte(`{
		"title": "test",
		"rules": [
			{
				"id": "test-rule",
				"description": "Test",
				"regex": "test-[0-9]+"
			}
		]
	}`)

	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}

	if len(cfg.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(cfg.Rules))
	}

	if cfg.Rules[0].ID != "test-rule" {
		t.Errorf("rule ID = %q, want %q", cfg.Rules[0].ID, "test-rule")
	}

	if cfg.Rules[0].CompiledRegex == nil {
		t.Error("CompiledRegex should not be nil")
	}

	// Default severity
	if cfg.Rules[0].Severity != SeverityMedium {
		t.Errorf("default severity = %q, want %q", cfg.Rules[0].Severity, SeverityMedium)
	}
}

func TestParseWithEntropy(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "entropy-rule",
			"description": "Entropy test",
			"regex": "secret=[A-Za-z0-9]+",
			"entropy": 3.5,
			"severity": "high"
		}]
	}`)

	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}

	if cfg.Rules[0].Entropy != 3.5 {
		t.Errorf("entropy = %f, want 3.5", cfg.Rules[0].Entropy)
	}
	if cfg.Rules[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", cfg.Rules[0].Severity)
	}
}

func TestParseWithAllowlist(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "test",
			"description": "test",
			"regex": "test",
			"allowlist": {
				"paths": ["test/.*", "vendor/.*"],
				"regexes": ["EXAMPLE"],
				"stopWords": ["fake"],
				"condition": "OR"
			}
		}],
		"allowlist": {
			"paths": ["go\\.sum"],
			"commits": ["abc123"]
		}
	}`)

	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}

	if len(cfg.Rules[0].Allowlist.CompiledPaths) != 2 {
		t.Errorf("rule allowlist paths = %d, want 2", len(cfg.Rules[0].Allowlist.CompiledPaths))
	}

	if len(cfg.Allowlist.CompiledPaths) != 1 {
		t.Errorf("global allowlist paths = %d, want 1", len(cfg.Allowlist.CompiledPaths))
	}

	if len(cfg.Allowlist.Commits) != 1 {
		t.Errorf("global allowlist commits = %d, want 1", len(cfg.Allowlist.Commits))
	}
}

func TestParseInvalidJSON(t *testing.T) {
	_, err := Parse([]byte(`{invalid`))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestParseInvalidRegex(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "bad",
			"description": "bad regex",
			"regex": "[invalid"
		}]
	}`)

	_, err := Parse(data)
	if err == nil {
		t.Error("expected error for invalid regex")
	}
}

func TestParseInvalidPathRegex(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "bad-path",
			"description": "bad path",
			"regex": "ok",
			"path": "[invalid"
		}]
	}`)

	_, err := Parse(data)
	if err == nil {
		t.Error("expected error for invalid path regex")
	}
}

func TestParseInvalidAllowlistRegex(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "bad-al",
			"description": "bad allowlist",
			"regex": "ok",
			"allowlist": {
				"regexes": ["[invalid"]
			}
		}]
	}`)

	_, err := Parse(data)
	if err == nil {
		t.Error("expected error for invalid allowlist regex")
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := []byte(`{
		"title": "file test",
		"rules": [{
			"id": "file-rule",
			"description": "From file",
			"regex": "test"
		}]
	}`)

	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.Title != "file test" {
		t.Errorf("title = %q, want %q", cfg.Title, "file test")
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load("/nonexistent/config.json")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestMergeRules(t *testing.T) {
	cfg, err := Parse([]byte(`{
		"rules": [{"id": "a", "description": "A", "regex": "aaa"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	err = cfg.MergeRules([]Rule{
		{ID: "b", Description: "B", Regex: "bbb"},
	})
	if err != nil {
		t.Fatalf("MergeRules() error: %v", err)
	}

	if len(cfg.Rules) != 2 {
		t.Errorf("rules count = %d, want 2", len(cfg.Rules))
	}
}

func TestMergeRulesInvalidRegex(t *testing.T) {
	cfg, _ := Parse([]byte(`{"rules": []}`))
	err := cfg.MergeRules([]Rule{
		{ID: "bad", Description: "bad", Regex: "[invalid"},
	})
	if err == nil {
		t.Error("expected error for invalid regex in merge")
	}
}

func TestAllowlistConditionDefault(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "cond",
			"description": "test",
			"regex": "test",
			"allowlist": {
				"paths": [".*"]
			}
		}]
	}`)

	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Rules[0].Allowlist.Condition != "OR" {
		t.Errorf("default condition = %q, want OR", cfg.Rules[0].Allowlist.Condition)
	}
}

func TestAllowlistCompile(t *testing.T) {
	al := &Allowlist{
		Paths:   []string{"test/.*"},
		Regexes: []string{"EXAMPLE"},
	}

	if err := al.Compile(); err != nil {
		t.Fatalf("Compile() error: %v", err)
	}

	if len(al.CompiledPaths) != 1 {
		t.Errorf("compiled paths = %d, want 1", len(al.CompiledPaths))
	}
	if len(al.CompiledRegexes) != 1 {
		t.Errorf("compiled regexes = %d, want 1", len(al.CompiledRegexes))
	}
}

func TestSeverityValues(t *testing.T) {
	tests := []struct {
		sev  Severity
		want string
	}{
		{SeverityCritical, "critical"},
		{SeverityHigh, "high"},
		{SeverityMedium, "medium"},
		{SeverityLow, "low"},
		{SeverityInfo, "info"},
	}

	for _, tt := range tests {
		if string(tt.sev) != tt.want {
			t.Errorf("Severity %v = %q, want %q", tt.sev, string(tt.sev), tt.want)
		}
	}
}

func TestParseWithKeywords(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "kw",
			"description": "keywords test",
			"regex": "AKIA[A-Z0-9]{16}",
			"keywords": ["AKIA"],
			"tags": ["aws"]
		}]
	}`)

	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}

	if len(cfg.Rules[0].Keywords) != 1 || cfg.Rules[0].Keywords[0] != "AKIA" {
		t.Errorf("keywords = %v, want [AKIA]", cfg.Rules[0].Keywords)
	}
	if len(cfg.Rules[0].Tags) != 1 || cfg.Rules[0].Tags[0] != "aws" {
		t.Errorf("tags = %v, want [aws]", cfg.Rules[0].Tags)
	}
}

func TestParseSecretGroup(t *testing.T) {
	data := []byte(`{
		"rules": [{
			"id": "sg",
			"description": "secret group",
			"regex": "password=([A-Za-z0-9]+)",
			"secretGroup": 1
		}]
	}`)

	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Rules[0].SecretGroup != 1 {
		t.Errorf("secretGroup = %d, want 1", cfg.Rules[0].SecretGroup)
	}
}

func TestParseEmptyRules(t *testing.T) {
	data := []byte(`{"rules": []}`)
	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) != 0 {
		t.Errorf("rules = %d, want 0", len(cfg.Rules))
	}
}

func TestInvalidAllowlistPath(t *testing.T) {
	data := []byte(`{
		"rules": [],
		"allowlist": {
			"paths": ["[invalid"]
		}
	}`)

	_, err := Parse(data)
	if err == nil {
		t.Error("expected error for invalid global allowlist path regex")
	}
}
