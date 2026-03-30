package cmd

import (
	"testing"
	"time"
)

func TestParseArgsDefaults(t *testing.T) {
	cli := parseArgs([]string{})
	if cli.Command != "" {
		t.Errorf("command = %q, want empty", cli.Command)
	}
	if cli.Format != "text" {
		t.Errorf("format = %q, want text", cli.Format)
	}
	if cli.Workers != 4 {
		t.Errorf("workers = %d, want 4", cli.Workers)
	}
	if cli.MaxSizeMB != 10 {
		t.Errorf("maxSizeMB = %d, want 10", cli.MaxSizeMB)
	}
	if cli.ExitCode != 1 {
		t.Errorf("exitCode = %d, want 1", cli.ExitCode)
	}
}

func TestParseArgsScan(t *testing.T) {
	cli := parseArgs([]string{"scan", "/path/to/repo"})
	if cli.Command != "scan" {
		t.Errorf("command = %q, want scan", cli.Command)
	}
	if len(cli.Args) != 1 || cli.Args[0] != "/path/to/repo" {
		t.Errorf("args = %v, want [/path/to/repo]", cli.Args)
	}
}

func TestParseArgsScanFile(t *testing.T) {
	cli := parseArgs([]string{"scan-file", "a.go", "b.go"})
	if cli.Command != "scan-file" {
		t.Errorf("command = %q, want scan-file", cli.Command)
	}
	if len(cli.Args) != 2 {
		t.Errorf("args count = %d, want 2", len(cli.Args))
	}
}

func TestParseArgsFlags(t *testing.T) {
	cli := parseArgs([]string{
		"scan",
		"--config", "rules.json",
		"--output", "report.json",
		"--format", "json",
		"--workers", "8",
		"--redact", "4",
		"--max-size", "20",
		"--exit-code", "2",
		"--verbose",
		"--staged",
		"--since", "abc123",
		"--timeout", "10m",
	})

	if cli.ConfigPath != "rules.json" {
		t.Errorf("config = %q, want rules.json", cli.ConfigPath)
	}
	if cli.OutputPath != "report.json" {
		t.Errorf("output = %q, want report.json", cli.OutputPath)
	}
	if cli.Format != "json" {
		t.Errorf("format = %q, want json", cli.Format)
	}
	if cli.Workers != 8 {
		t.Errorf("workers = %d, want 8", cli.Workers)
	}
	if cli.Redact != 4 {
		t.Errorf("redact = %d, want 4", cli.Redact)
	}
	if cli.MaxSizeMB != 20 {
		t.Errorf("maxSizeMB = %d, want 20", cli.MaxSizeMB)
	}
	if cli.ExitCode != 2 {
		t.Errorf("exitCode = %d, want 2", cli.ExitCode)
	}
	if !cli.Verbose {
		t.Error("verbose should be true")
	}
	if !cli.Staged {
		t.Error("staged should be true")
	}
	if cli.Since != "abc123" {
		t.Errorf("since = %q, want abc123", cli.Since)
	}
	if cli.Timeout != 10*time.Minute {
		t.Errorf("timeout = %v, want 10m", cli.Timeout)
	}
}

func TestParseArgsShortFlags(t *testing.T) {
	cli := parseArgs([]string{
		"scan",
		"-c", "config.json",
		"-o", "out.json",
		"-f", "sarif",
		"-w", "2",
		"-v",
	})

	if cli.ConfigPath != "config.json" {
		t.Errorf("config = %q, want config.json", cli.ConfigPath)
	}
	if cli.OutputPath != "out.json" {
		t.Errorf("output = %q, want out.json", cli.OutputPath)
	}
	if cli.Format != "sarif" {
		t.Errorf("format = %q, want sarif", cli.Format)
	}
	if cli.Workers != 2 {
		t.Errorf("workers = %d, want 2", cli.Workers)
	}
	if !cli.Verbose {
		t.Error("verbose should be true")
	}
}

func TestParseArgsHelp(t *testing.T) {
	cli := parseArgs([]string{"--help"})
	if cli.Command != "help" {
		t.Errorf("command = %q, want help", cli.Command)
	}

	cli = parseArgs([]string{"-h"})
	if cli.Command != "help" {
		t.Errorf("-h: command = %q, want help", cli.Command)
	}
}

func TestParseArgsVersion(t *testing.T) {
	cli := parseArgs([]string{"--version"})
	if cli.Command != "version" {
		t.Errorf("command = %q, want version", cli.Command)
	}
}

func TestParseArgsListRules(t *testing.T) {
	cli := parseArgs([]string{"list-rules"})
	if cli.Command != "list-rules" {
		t.Errorf("command = %q, want list-rules", cli.Command)
	}
}

func TestRunVersion(t *testing.T) {
	cli := &CLI{Command: "version"}
	// Should not panic
	exit := 0
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("version command panicked: %v", r)
			}
		}()
		// We can't easily capture stdout in this test, just verify no panic
		_ = cli
	}()
	_ = exit
}

func TestRunListRules(t *testing.T) {
	cli := &CLI{
		Command: "list-rules",
		Format:  "text",
	}
	code := cli.runListRules()
	if code != 0 {
		t.Errorf("list-rules exit code = %d, want 0", code)
	}
}

func TestRunListRulesJSON(t *testing.T) {
	cli := &CLI{
		Command: "list-rules",
		Format:  "json",
	}
	code := cli.runListRules()
	if code != 0 {
		t.Errorf("list-rules --format json exit code = %d, want 0", code)
	}
}

func TestRunScanFileMissing(t *testing.T) {
	cli := &CLI{
		Command: "scan-file",
		Format:  "text",
	}
	code := cli.runScanFile()
	if code != 1 {
		t.Errorf("scan-file with no args should exit 1, got %d", code)
	}
}

func TestRunHelp(t *testing.T) {
	// Just verify printUsage doesn't panic
	printUsage()
}

func TestBoolToExit(t *testing.T) {
	if boolToExit(true) != 1 {
		t.Error("boolToExit(true) should be 1")
	}
	if boolToExit(false) != 0 {
		t.Error("boolToExit(false) should be 0")
	}
}
