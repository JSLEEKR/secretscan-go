package scanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/JSLEEKR/secretscan-go/config"
	"github.com/JSLEEKR/secretscan-go/detect"
	"github.com/JSLEEKR/secretscan-go/rules"
)

// setupTestRepo creates a temporary git repo with some commits containing secrets.
func setupTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	cmds := [][]string{
		{"git", "init"},
		{"git", "config", "user.email", "test@test.com"},
		{"git", "config", "user.name", "Test"},
	}

	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("setup %v: %v\n%s", args, err, out)
		}
	}

	// Commit 1: clean file
	writeFile(t, dir, "clean.go", `package main

func main() {
	println("hello")
}`)
	gitAdd(t, dir, "clean.go")
	gitCommit(t, dir, "initial commit")

	// Commit 2: file with AWS key
	writeFile(t, dir, "config.go", `package config

const AWSKey = "AKIAIOSFODNN7EXAMPLA"
`)
	gitAdd(t, dir, "config.go")
	gitCommit(t, dir, "add config")

	// Commit 3: file with GitHub token
	writeFile(t, dir, "auth.go", `package auth

var token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
`)
	gitAdd(t, dir, "auth.go")
	gitCommit(t, dir, "add auth")

	return dir
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func gitAdd(t *testing.T, dir, file string) {
	t.Helper()
	cmd := exec.Command("git", "add", file)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add %s: %v\n%s", file, err, out)
	}
}

func gitCommit(t *testing.T, dir, msg string) {
	t.Helper()
	cmd := exec.Command("git", "commit", "-m", msg)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
}

func TestGitScanHistory(t *testing.T) {
	dir := setupTestRepo(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)

	gs := &GitScanner{
		Detector: d,
		RepoPath: dir,
		Workers:  2,
	}

	result, err := gs.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}

	if result.TotalCommits < 2 {
		t.Errorf("totalCommits = %d, want >= 2", result.TotalCommits)
	}

	if len(result.Findings) < 2 {
		t.Errorf("expected at least 2 findings (AWS key + GitHub token), got %d", len(result.Findings))
		for _, f := range result.Findings {
			t.Logf("  %s: %s", f.RuleID, f.Secret)
		}
	}

	// Check that findings have commit metadata
	for _, f := range result.Findings {
		if f.Commit == "" {
			t.Errorf("finding %s has empty commit", f.RuleID)
		}
		if f.Author == "" {
			t.Errorf("finding %s has empty author", f.RuleID)
		}
	}
}

func TestGitScanStaged(t *testing.T) {
	dir := setupTestRepo(t)

	// Stage a file with a secret (use private key pattern which GitHub won't block)
	writeFile(t, dir, "staged.go", `package staged
var key = "-----BEGIN RSA PRIVATE KEY-----"
`)
	gitAdd(t, dir, "staged.go")

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)

	gs := &GitScanner{
		Detector: d,
		RepoPath: dir,
		Workers:  1,
		Staged:   true,
	}

	result, err := gs.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan(staged) error: %v", err)
	}

	found := false
	for _, f := range result.Findings {
		if f.RuleID == "private-key" {
			found = true
		}
	}
	if !found {
		t.Error("expected private-key in staged changes")
	}
}

func TestGitScanCleanRepo(t *testing.T) {
	dir := t.TempDir()

	cmds := [][]string{
		{"git", "init"},
		{"git", "config", "user.email", "test@test.com"},
		{"git", "config", "user.name", "Test"},
	}
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		cmd.CombinedOutput()
	}

	writeFile(t, dir, "clean.go", "package main\nfunc main() {}\n")
	gitAdd(t, dir, "clean.go")
	gitCommit(t, dir, "clean commit")

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)

	gs := &GitScanner{Detector: d, RepoPath: dir, Workers: 1}
	result, err := gs.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings in clean repo, got %d", len(result.Findings))
	}
}

func TestGitScanContextCancel(t *testing.T) {
	dir := setupTestRepo(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	gs := &GitScanner{Detector: d, RepoPath: dir, Workers: 1}
	_, err := gs.Scan(ctx)
	// Should not panic; may return error or empty results
	_ = err
}

func TestParseDiffFile(t *testing.T) {
	tests := []struct {
		line string
		want string
	}{
		{"diff --git a/main.go b/main.go", "main.go"},
		{"diff --git a/pkg/config/config.go b/pkg/config/config.go", "pkg/config/config.go"},
		{"diff --git a/file with spaces.go b/file with spaces.go", "file with spaces.go"},
		{"not a diff line", ""},
	}

	for _, tt := range tests {
		got := parseDiffFile(tt.line)
		if got != tt.want {
			t.Errorf("parseDiffFile(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}

func TestIsCommitSHA(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"abc123def456abc123def456abc123def456abc1", true},
		{"0000000000000000000000000000000000000000", true},
		{"ABC123", false}, // too short
		{"GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG", false}, // invalid chars
		{"abc123def456abc123def456abc123def456abc12", false}, // 41 chars
		{"", false},
	}

	for _, tt := range tests {
		got := isCommitSHA(tt.s)
		if got != tt.want {
			t.Errorf("isCommitSHA(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

func TestParseDiffOutput(t *testing.T) {
	diff := `diff --git a/main.go b/main.go
index abc..def 100644
--- a/main.go
+++ b/main.go
@@ -1,0 +1,3 @@
+package main
+var key = "AKIAIOSFODNN7EXAMPLA"
+func main() {}
diff --git a/other.go b/other.go
--- a/other.go
+++ b/other.go
@@ -1 +1 @@
+package other
`

	fragments := parseDiffOutput(diff)
	if len(fragments) != 2 {
		t.Fatalf("expected 2 fragments, got %d", len(fragments))
	}

	if fragments[0].FilePath != "main.go" {
		t.Errorf("fragment[0].FilePath = %q, want main.go", fragments[0].FilePath)
	}

	if fragments[1].FilePath != "other.go" {
		t.Errorf("fragment[1].FilePath = %q, want other.go", fragments[1].FilePath)
	}
}

func TestGitScanWithAllowlist(t *testing.T) {
	dir := setupTestRepo(t)

	cfg := &config.Config{
		Rules: []config.Rule{
			{
				ID:          "aws-access-key-id",
				Description: "AWS Key",
				Regex:       `AKIA[A-Z0-9]{16}`,
				Keywords:    []string{"AKIA"},
			},
		},
		Allowlist: config.Allowlist{
			Paths: []string{`config\.go`},
		},
	}
	cfg.Compile()

	d := detect.NewDetector(cfg)

	gs := &GitScanner{Detector: d, RepoPath: dir, Workers: 1}
	result, err := gs.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range result.Findings {
		if f.RuleID == "aws-access-key-id" {
			t.Error("config.go should be allowlisted")
		}
	}
}

func TestGitScanDefaultWorkers(t *testing.T) {
	dir := setupTestRepo(t)
	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)

	gs := &GitScanner{Detector: d, RepoPath: dir}
	result, err := gs.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Workers defaults to 4 internally
	if len(result.Findings) == 0 {
		t.Error("expected findings with default workers")
	}
}
