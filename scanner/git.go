// Package scanner provides git repository and file system scanning.
package scanner

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"

	"github.com/JSLEEKR/secretscan-go/detect"
)

// GitScanner scans git repositories for secrets.
type GitScanner struct {
	Detector    *detect.Detector
	RepoPath    string
	Workers     int
	ScanAll     bool   // scan all branches
	SinceCommit string // only scan commits after this SHA
	Staged      bool   // scan staged changes only
}

// CommitInfo holds parsed git log commit data.
type CommitInfo struct {
	SHA     string
	Author  string
	Email   string
	Date    string
	Message string
}

// ScanResult summarizes a scan.
type ScanResult struct {
	TotalCommits int
	TotalFiles   int
	Findings     []detect.Finding
	Err          error
}

// Scan performs a git history scan.
func (gs *GitScanner) Scan(ctx context.Context) (*ScanResult, error) {
	if gs.Workers <= 0 {
		gs.Workers = 4
	}

	if gs.Staged {
		return gs.scanStaged(ctx)
	}
	return gs.scanLog(ctx)
}

// scanLog scans git log history.
func (gs *GitScanner) scanLog(ctx context.Context) (*ScanResult, error) {
	args := []string{"-C", gs.RepoPath, "log", "-p", "--all", "--full-history", "-U0", "--format=%H%n%an%n%ae%n%aI%n%s%n---END_HEADER---"}
	if gs.SinceCommit != "" {
		args = append(args, gs.SinceCommit+"..HEAD")
	}

	cmd := exec.CommandContext(ctx, "git", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("creating stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting git log: %w", err)
	}

	result := &ScanResult{}
	fragments := make(chan detect.Fragment, gs.Workers*2)

	// Parse git log output
	var wg sync.WaitGroup
	for i := 0; i < gs.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for frag := range fragments {
				findings := gs.Detector.Detect(frag)
				gs.Detector.AddFindings(findings)
			}
		}()
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024) // 10MB max line

	var currentCommit CommitInfo
	var currentFile string
	var diffContent strings.Builder
	inHeader := false
	headerLines := 0
	commitCount := 0

	flushDiff := func() {
		if currentFile != "" && diffContent.Len() > 0 {
			frag := detect.Fragment{
				Raw:       diffContent.String(),
				FilePath:  currentFile,
				CommitSHA: currentCommit.SHA,
				Author:    currentCommit.Author,
				Email:     currentCommit.Email,
				Date:      currentCommit.Date,
				Message:   currentCommit.Message,
			}
			select {
			case fragments <- frag:
			case <-ctx.Done():
				return
			}
			result.TotalFiles++
		}
		diffContent.Reset()
	}

	for scanner.Scan() {
		line := scanner.Text()

		if line == "---END_HEADER---" {
			inHeader = false
			headerLines = 0
			commitCount++
			result.TotalCommits = commitCount
			continue
		}

		// Detect new commit header (SHA is 40 hex chars at start of line after a blank)
		if isCommitSHA(line) && !inHeader {
			flushDiff()
			currentCommit = CommitInfo{SHA: line}
			inHeader = true
			headerLines = 0
			currentFile = ""
			continue
		}

		if inHeader {
			headerLines++
			switch headerLines {
			case 1:
				currentCommit.Author = line
			case 2:
				currentCommit.Email = line
			case 3:
				currentCommit.Date = line
			case 4:
				currentCommit.Message = line
			}
			continue
		}

		// Parse diff headers
		if strings.HasPrefix(line, "diff --git ") {
			flushDiff()
			currentFile = parseDiffFile(line)
			continue
		}

		// Skip diff metadata lines
		if strings.HasPrefix(line, "index ") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "@@") {
			continue
		}

		// Collect added lines (lines starting with +)
		if strings.HasPrefix(line, "+") {
			diffContent.WriteString(line[1:])
			diffContent.WriteString("\n")
		}
	}

	flushDiff()
	close(fragments)
	wg.Wait()

	if err := cmd.Wait(); err != nil {
		// git log may return error for empty repos, that's ok
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() != 0 {
			// Some errors are acceptable
		}
	}

	result.Findings = gs.Detector.Findings()
	return result, nil
}

// scanStaged scans staged changes.
func (gs *GitScanner) scanStaged(ctx context.Context) (*ScanResult, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", gs.RepoPath, "diff", "--staged", "-U0")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("running git diff --staged: %w", err)
	}

	result := &ScanResult{}
	fragments := parseDiffOutput(string(output))

	for _, frag := range fragments {
		findings := gs.Detector.Detect(frag)
		gs.Detector.AddFindings(findings)
		result.TotalFiles++
	}

	result.Findings = gs.Detector.Findings()
	return result, nil
}

// parseDiffOutput parses unified diff output into fragments.
func parseDiffOutput(output string) []detect.Fragment {
	var fragments []detect.Fragment
	lines := strings.Split(output, "\n")

	var currentFile string
	var content strings.Builder

	flush := func() {
		if currentFile != "" && content.Len() > 0 {
			fragments = append(fragments, detect.Fragment{
				Raw:      content.String(),
				FilePath: currentFile,
			})
		}
		content.Reset()
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			currentFile = parseDiffFile(line)
			continue
		}

		if strings.HasPrefix(line, "index ") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "@@") {
			continue
		}

		if strings.HasPrefix(line, "+") {
			content.WriteString(line[1:])
			content.WriteString("\n")
		}
	}

	flush()
	return fragments
}

// parseDiffFile extracts the file path from a diff --git line.
func parseDiffFile(line string) string {
	// "diff --git a/path/to/file b/path/to/file"
	parts := strings.SplitN(line, " b/", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}

// isCommitSHA checks if a line looks like a 40-char hex SHA.
func isCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
