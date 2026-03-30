package rules

import (
	"testing"
)

func TestBuiltinRulesCount(t *testing.T) {
	rules := BuiltinRules()
	if len(rules) < 25 {
		t.Errorf("expected at least 25 built-in rules, got %d", len(rules))
	}
}

func TestBuiltinRulesHaveIDs(t *testing.T) {
	rules := BuiltinRules()
	for _, r := range rules {
		if r.ID == "" {
			t.Errorf("rule has empty ID: %+v", r)
		}
		if r.Description == "" {
			t.Errorf("rule %q has empty description", r.ID)
		}
		if r.Regex == "" {
			t.Errorf("rule %q has empty regex", r.ID)
		}
	}
}

func TestBuiltinRulesUniqueIDs(t *testing.T) {
	rules := BuiltinRules()
	seen := make(map[string]bool)
	for _, r := range rules {
		if seen[r.ID] {
			t.Errorf("duplicate rule ID: %q", r.ID)
		}
		seen[r.ID] = true
	}
}

func TestBuiltinRulesHaveKeywords(t *testing.T) {
	rules := BuiltinRules()
	for _, r := range rules {
		if len(r.Keywords) == 0 {
			t.Errorf("rule %q has no keywords (degrades performance)", r.ID)
		}
	}
}

func TestBuiltinRulesHaveSeverity(t *testing.T) {
	rules := BuiltinRules()
	for _, r := range rules {
		if r.Severity == "" {
			t.Errorf("rule %q has no severity", r.ID)
		}
	}
}

func TestBuiltinRulesCompile(t *testing.T) {
	cfg := BuiltinConfig()
	if cfg == nil {
		t.Fatal("BuiltinConfig() returned nil")
	}
	for _, r := range cfg.Rules {
		if r.CompiledRegex == nil {
			t.Errorf("rule %q has nil CompiledRegex after compile", r.ID)
		}
	}
}

func TestBuiltinConfigTitle(t *testing.T) {
	cfg := BuiltinConfig()
	if cfg.Title == "" {
		t.Error("BuiltinConfig should have a title")
	}
}

func TestBuiltinRulesHaveTags(t *testing.T) {
	rules := BuiltinRules()
	for _, r := range rules {
		if len(r.Tags) == 0 {
			t.Errorf("rule %q has no tags", r.ID)
		}
	}
}

func TestBuiltinRuleCategories(t *testing.T) {
	rules := BuiltinRules()
	categories := make(map[string]bool)
	for _, r := range rules {
		for _, tag := range r.Tags {
			categories[tag] = true
		}
	}

	expected := []string{"aws", "github", "key", "token", "password", "database"}
	for _, cat := range expected {
		if !categories[cat] {
			t.Errorf("expected category/tag %q in built-in rules", cat)
		}
	}
}
