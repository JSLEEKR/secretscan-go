package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/JSLEEKR/secretscan-go/config"
	"github.com/JSLEEKR/secretscan-go/detect"
)

func sampleFindings() []detect.Finding {
	return []detect.Finding{
		{
			RuleID:      "aws-access-key-id",
			Description: "AWS Access Key ID",
			Severity:    config.SeverityCritical,
			StartLine:   5,
			EndLine:     5,
			StartColumn: 10,
			EndColumn:   30,
			Match:       "AKIAIOSFODNN7EXAMPLE",
			Secret:      "AKIAIOSFODNN7EXAMPLE",
			File:        "config.go",
			Entropy:     3.5,
			Tags:        []string{"aws", "key"},
			Fingerprint: "abc123",
		},
		{
			RuleID:      "github-pat",
			Description: "GitHub PAT",
			Severity:    config.SeverityHigh,
			StartLine:   10,
			EndLine:     10,
			StartColumn: 5,
			EndColumn:   45,
			Match:       "ghp_test1234567890abcdefghijklmnopqrstuvw",
			Secret:      "ghp_test1234567890abcdefghijklmnopqrstuvw",
			File:        "main.go",
			Fingerprint: "def456",
			Commit:      "abc123def456",
			Author:      "Test User",
			Email:       "test@test.com",
			Date:        "2024-01-01",
			Message:     "add token",
		},
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, sampleFindings(), FormatJSON)
	if err != nil {
		t.Fatalf("Write(JSON) error: %v", err)
	}

	var findings []detect.Finding
	if err := json.Unmarshal(buf.Bytes(), &findings); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	if len(findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(findings))
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, sampleFindings(), FormatText)
	if err != nil {
		t.Fatalf("Write(Text) error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Finding #1") {
		t.Error("text output should contain 'Finding #1'")
	}
	if !strings.Contains(output, "aws-access-key-id") {
		t.Error("text output should contain rule ID")
	}
	if !strings.Contains(output, "config.go") {
		t.Error("text output should contain file path")
	}
}

func TestWriteTextWithGitMetadata(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, sampleFindings(), FormatText)

	output := buf.String()
	if !strings.Contains(output, "Commit:") {
		t.Error("text output should contain commit info")
	}
	if !strings.Contains(output, "Author:") {
		t.Error("text output should contain author info")
	}
}

func TestWriteSARIF(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, sampleFindings(), FormatSARIF)
	if err != nil {
		t.Fatalf("Write(SARIF) error: %v", err)
	}

	var report sarifReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}

	if report.Version != "2.1.0" {
		t.Errorf("SARIF version = %q, want 2.1.0", report.Version)
	}

	if len(report.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(report.Runs))
	}

	run := report.Runs[0]
	if run.Tool.Driver.Name != "secretscan-go" {
		t.Errorf("tool name = %q, want secretscan-go", run.Tool.Driver.Name)
	}

	if len(run.Results) != 2 {
		t.Errorf("expected 2 results, got %d", len(run.Results))
	}
}

func TestWriteSARIFRules(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, sampleFindings(), FormatSARIF)

	var report sarifReport
	json.Unmarshal(buf.Bytes(), &report)

	rules := report.Runs[0].Tool.Driver.Rules
	if len(rules) != 2 {
		t.Errorf("expected 2 unique rules, got %d", len(rules))
	}
}

func TestWriteSARIFSeverity(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, sampleFindings(), FormatSARIF)

	var report sarifReport
	json.Unmarshal(buf.Bytes(), &report)

	// Critical → error
	if report.Runs[0].Results[0].Level != "error" {
		t.Errorf("critical severity → level = %q, want error", report.Runs[0].Results[0].Level)
	}
}

func TestWriteSARIFEmpty(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, []detect.Finding{}, FormatSARIF)
	if err != nil {
		t.Fatalf("Write(SARIF empty) error: %v", err)
	}

	var report sarifReport
	json.Unmarshal(buf.Bytes(), &report)

	if len(report.Runs[0].Results) != 0 {
		t.Error("expected 0 results for empty findings")
	}
	// Rules should be empty array, not null
	if report.Runs[0].Tool.Driver.Rules == nil {
		t.Error("rules should be empty array, not null")
	}
}

func TestWriteJSONEmpty(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, []detect.Finding{}, FormatJSON)
	// Should be valid JSON
	var findings []detect.Finding
	if err := json.Unmarshal(buf.Bytes(), &findings); err != nil {
		t.Fatalf("empty JSON not valid: %v", err)
	}
}

func TestWriteTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, []detect.Finding{}, FormatText)
	if buf.Len() != 0 {
		t.Errorf("expected empty text output, got %d bytes", buf.Len())
	}
}

func TestParseFormat(t *testing.T) {
	tests := []struct {
		input string
		want  Format
		err   bool
	}{
		{"json", FormatJSON, false},
		{"JSON", FormatJSON, false},
		{"text", FormatText, false},
		{"", FormatText, false},
		{"sarif", FormatSARIF, false},
		{"SARIF", FormatSARIF, false},
		{"csv", "", true},
		{"xml", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseFormat(tt.input)
			if (err != nil) != tt.err {
				t.Errorf("ParseFormat(%q) error = %v, wantErr %v", tt.input, err, tt.err)
			}
			if got != tt.want {
				t.Errorf("ParseFormat(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestSeverityOrder(t *testing.T) {
	tests := []struct {
		sev  config.Severity
		want int
	}{
		{config.SeverityCritical, 0},
		{config.SeverityHigh, 1},
		{config.SeverityMedium, 2},
		{config.SeverityLow, 3},
		{config.SeverityInfo, 4},
		{"unknown", 5},
	}

	for _, tt := range tests {
		got := severityOrder(tt.sev)
		if got != tt.want {
			t.Errorf("severityOrder(%q) = %d, want %d", tt.sev, got, tt.want)
		}
	}
}

func TestTextSortsBySeverity(t *testing.T) {
	findings := []detect.Finding{
		{RuleID: "low", Severity: config.SeverityLow, File: "a.go", StartLine: 1, StartColumn: 1},
		{RuleID: "critical", Severity: config.SeverityCritical, File: "a.go", StartLine: 1, StartColumn: 1},
		{RuleID: "high", Severity: config.SeverityHigh, File: "a.go", StartLine: 1, StartColumn: 1},
	}

	var buf bytes.Buffer
	Write(&buf, findings, FormatText)

	output := buf.String()
	critIdx := strings.Index(output, "critical")
	highIdx := strings.Index(output, "(high)")
	lowIdx := strings.Index(output, "(low)")

	if critIdx > highIdx || highIdx > lowIdx {
		t.Error("text output should be sorted by severity (critical < high < low)")
	}
}

func TestSARIFGitMetadata(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, sampleFindings(), FormatSARIF)

	var report sarifReport
	json.Unmarshal(buf.Bytes(), &report)

	// Second finding has git metadata
	result := report.Runs[0].Results[1]
	if result.Properties == nil {
		t.Fatal("expected properties with git metadata")
	}
	if result.Properties["commit"] != "abc123def456" {
		t.Errorf("commit = %q, want abc123def456", result.Properties["commit"])
	}
}

func TestSARIFFingerprint(t *testing.T) {
	var buf bytes.Buffer
	Write(&buf, sampleFindings(), FormatSARIF)

	var report sarifReport
	json.Unmarshal(buf.Bytes(), &report)

	fp := report.Runs[0].Results[0].Fingerprints["primaryFingerprint"]
	if fp != "abc123" {
		t.Errorf("fingerprint = %q, want abc123", fp)
	}
}
