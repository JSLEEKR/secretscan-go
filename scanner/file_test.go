package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/JSLEEKR/secretscan-go/detect"
	"github.com/JSLEEKR/secretscan-go/rules"
)

func setupTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	// File with AWS key
	os.WriteFile(filepath.Join(dir, "config.go"), []byte(`
package config
const AWSKey = "AKIAIOSFODNN7EXAMPLA"
`), 0644)

	// File with GitHub token
	os.WriteFile(filepath.Join(dir, "auth.go"), []byte(`
package auth
var token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
`), 0644)

	// Clean file
	os.WriteFile(filepath.Join(dir, "clean.go"), []byte(`
package main
func main() { println("hello") }
`), 0644)

	// Subdir
	os.MkdirAll(filepath.Join(dir, "sub"), 0755)
	os.WriteFile(filepath.Join(dir, "sub", "secret.txt"), []byte(`
password = "MyS3cur3Pass!Word"
`), 0644)

	return dir
}

func TestFileScanDir(t *testing.T) {
	dir := setupTestDir(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	result, err := fs.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanDir() error: %v", err)
	}

	if result.TotalFiles < 3 {
		t.Errorf("totalFiles = %d, want >= 3", result.TotalFiles)
	}

	if len(result.Findings) < 2 {
		t.Errorf("expected at least 2 findings, got %d", len(result.Findings))
	}
}

func TestFileScanSingleFile(t *testing.T) {
	dir := setupTestDir(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	path := filepath.Join(dir, "config.go")
	result, err := fs.ScanFile(context.Background(), path)
	if err != nil {
		t.Fatalf("ScanFile() error: %v", err)
	}

	if result.TotalFiles != 1 {
		t.Errorf("totalFiles = %d, want 1", result.TotalFiles)
	}

	found := false
	for _, f := range result.Findings {
		if f.RuleID == "aws-access-key-id" {
			found = true
		}
	}
	if !found {
		t.Error("expected AWS key finding in config.go")
	}
}

func TestFileScanCleanFile(t *testing.T) {
	dir := setupTestDir(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	path := filepath.Join(dir, "clean.go")
	result, err := fs.ScanFile(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings in clean file, got %d", len(result.Findings))
	}
}

func TestFileScanMissingFile(t *testing.T) {
	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	_, err := fs.ScanFile(context.Background(), "/nonexistent/file.go")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestFileScanSkipsBinary(t *testing.T) {
	dir := t.TempDir()

	// Write binary-like content
	data := []byte{0x00, 0x01, 0x02, 'A', 'K', 'I', 'A'}
	os.WriteFile(filepath.Join(dir, "binary.bin"), data, 0644)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	result, err := fs.ScanFile(context.Background(), filepath.Join(dir, "binary.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 0 {
		t.Error("should skip binary files")
	}
}

func TestFileScanSkipsHiddenDirs(t *testing.T) {
	dir := t.TempDir()

	// Hidden dir with secret
	hiddenDir := filepath.Join(dir, ".hidden")
	os.MkdirAll(hiddenDir, 0755)
	os.WriteFile(filepath.Join(hiddenDir, "secret.go"), []byte(
		`var key = "AKIAIOSFODNN7EXAMPLA"`,
	), 0644)

	// Normal file
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0644)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	result, err := fs.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range result.Findings {
		if f.RuleID == "aws-access-key-id" {
			t.Error("should not scan hidden directories")
		}
	}
}

func TestFileScanSkipsNodeModules(t *testing.T) {
	dir := t.TempDir()

	nmDir := filepath.Join(dir, "node_modules", "pkg")
	os.MkdirAll(nmDir, 0755)
	os.WriteFile(filepath.Join(nmDir, "index.js"), []byte(
		`const key = "AKIAIOSFODNN7EXAMPLA"`,
	), 0644)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	result, err := fs.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(result.Findings) != 0 {
		t.Error("should skip node_modules")
	}
}

func TestFileScanContextCancel(t *testing.T) {
	dir := setupTestDir(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := fs.ScanDir(ctx, dir)
	_ = err // should not panic
}

func TestIsBinary(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"text", []byte("hello world"), false},
		{"binary with null", []byte{0x48, 0x00, 0x65}, true},
		{"empty", []byte{}, false},
		{"long text", []byte("a long text file without null bytes"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBinary(tt.data); got != tt.want {
				t.Errorf("isBinary() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsBinaryExt(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"image.png", true},
		{"archive.zip", true},
		{"code.go", false},
		{"readme.md", false},
		{"font.woff2", true},
		{"binary.exe", true},
		{"noext", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := isBinaryExt(tt.path); got != tt.want {
				t.Errorf("isBinaryExt(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestIsSkippableDir(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"node_modules", true},
		{"vendor", true},
		{".git", true},
		{"src", false},
		{"pkg", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSkippableDir(tt.name); got != tt.want {
				t.Errorf("isSkippableDir(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestFileScanMaxFileSize(t *testing.T) {
	dir := t.TempDir()

	// Create a file larger than 1MB
	bigData := make([]byte, 2*1024*1024)
	for i := range bigData {
		bigData[i] = 'a'
	}
	os.WriteFile(filepath.Join(dir, "big.txt"), bigData, 0644)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)
	fs.MaxFileSizeMB = 1

	result, err := fs.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}

	if result.TotalFiles != 0 {
		t.Errorf("expected 0 scanned files (too big), got %d", result.TotalFiles)
	}
}

func TestFileScanSubdirectories(t *testing.T) {
	dir := setupTestDir(t)

	cfg := rules.BuiltinConfig()
	d := detect.NewDetector(cfg)
	fs := NewFileScanner(d)

	result, err := fs.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}

	// Should scan files in sub/ directory
	if result.TotalFiles < 4 {
		t.Errorf("totalFiles = %d, want >= 4 (including sub/secret.txt)", result.TotalFiles)
	}
}
