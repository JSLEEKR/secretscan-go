package scanner

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/JSLEEKR/secretscan-go/detect"
)

// FileScanner scans files and directories for secrets.
type FileScanner struct {
	Detector       *detect.Detector
	Workers        int
	MaxFileSizeMB  int
	FollowSymlinks bool

	// Paths to skip (compiled from config allowlist)
	skipPaths []string
}

// NewFileScanner creates a new FileScanner.
func NewFileScanner(detector *detect.Detector) *FileScanner {
	return &FileScanner{
		Detector:      detector,
		Workers:       4,
		MaxFileSizeMB: 10,
	}
}

// ScanFile scans a single file.
func (fs2 *FileScanner) ScanFile(ctx context.Context, path string) (*ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading file %s: %w", path, err)
	}

	if isBinary(data) {
		return &ScanResult{TotalFiles: 1}, nil
	}

	frag := detect.Fragment{
		Raw:      string(data),
		FilePath: path,
	}

	findings := fs2.Detector.Detect(frag)
	fs2.Detector.AddFindings(findings)

	return &ScanResult{
		TotalFiles: 1,
		Findings:   fs2.Detector.Findings(),
	}, nil
}

// ScanDir scans a directory recursively.
func (fs2 *FileScanner) ScanDir(ctx context.Context, dir string) (*ScanResult, error) {
	if fs2.Workers <= 0 {
		fs2.Workers = 4
	}

	files := make(chan string, fs2.Workers*2)
	result := &ScanResult{}
	var mu sync.Mutex
	fileCount := 0

	// Worker pool
	var wg sync.WaitGroup
	for i := 0; i < fs2.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range files {
				select {
				case <-ctx.Done():
					return
				default:
				}

				data, err := os.ReadFile(path)
				if err != nil {
					continue
				}

				if isBinary(data) {
					continue
				}

				frag := detect.Fragment{
					Raw:      string(data),
					FilePath: path,
				}

				findings := fs2.Detector.Detect(frag)
				fs2.Detector.AddFindings(findings)

				mu.Lock()
				fileCount++
				mu.Unlock()
			}
		}()
	}

	// Walk directory
	maxSize := int64(fs2.MaxFileSizeMB) * 1024 * 1024

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip errors
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Skip hidden directories (except the root)
		if d.IsDir() {
			name := d.Name()
			if strings.HasPrefix(name, ".") && path != dir {
				return filepath.SkipDir
			}
			// Skip common non-source directories
			if isSkippableDir(name) {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip symlinks unless following
		if d.Type()&fs.ModeSymlink != 0 && !fs2.FollowSymlinks {
			return nil
		}

		// Check file size
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > maxSize {
			return nil
		}

		// Skip binary file extensions
		if isBinaryExt(path) {
			return nil
		}

		files <- path
		return nil
	})

	close(files)
	wg.Wait()

	mu.Lock()
	result.TotalFiles = fileCount
	mu.Unlock()

	result.Findings = fs2.Detector.Findings()
	if err != nil && ctx.Err() == nil {
		result.Err = err
	}
	return result, nil
}

// isBinary checks if data looks like binary content.
func isBinary(data []byte) bool {
	// Check first 512 bytes for null bytes
	check := data
	if len(check) > 512 {
		check = check[:512]
	}
	for _, b := range check {
		if b == 0 {
			return true
		}
	}
	return false
}

// isBinaryExt checks if a file path has a known binary extension.
func isBinaryExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	binaryExts := map[string]bool{
		".exe": true, ".dll": true, ".so": true, ".dylib": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
		".bmp": true, ".ico": true, ".svg": true, ".webp": true,
		".mp3": true, ".mp4": true, ".avi": true, ".mov": true,
		".zip": true, ".tar": true, ".gz": true, ".bz2": true,
		".7z": true, ".rar": true, ".xz": true,
		".pdf": true, ".doc": true, ".docx": true, ".xls": true,
		".xlsx": true, ".ppt": true, ".pptx": true,
		".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
		".o": true, ".a": true, ".pyc": true, ".class": true,
		".wasm": true, ".jar": true,
	}
	return binaryExts[ext]
}

// isSkippableDir checks if a directory name should be skipped.
func isSkippableDir(name string) bool {
	skippable := map[string]bool{
		"node_modules": true, "vendor": true, "__pycache__": true,
		".git": true, ".svn": true, ".hg": true,
		"dist": true, "build": true, "target": true,
		".cache": true, ".tox": true, ".venv": true,
	}
	return skippable[name]
}
