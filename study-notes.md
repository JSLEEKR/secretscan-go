# Study Notes: gitleaks

**Repository:** [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
**Stars:** 25,584 | **Language:** Go | **License:** MIT

## Architecture Overview

```
main.go
  cmd/           CLI (cobra) — root, detect, protect, version
  config/        TOML rule parsing, Config/Rule/Allowlist structs
  detect/        Core detection engine (Detector, location, entropy)
  sources/       Git scanning (git log -p, git diff), file scanning
  report/        Output formatters (JSON, CSV, SARIF, JUnit, template)
  regexp/        Regex utilities
  logging/       Structured logging
  version/       Version info
```

### Data Flow
```
Source (git/files/stdin)
  → Fragment (chunk of content + metadata)
  → Detector.DetectContext(fragment)
    → Aho-Corasick prefilter (keyword matching for speed)
    → Rule regex matching
    → Entropy check
    → Allowlist filtering
    → Location calculation (line/column)
    → Finding generation
  → Reporter.Write(findings)
```

## Core Algorithm: Detection Engine

### 1. Prefiltering (Aho-Corasick)
- Each rule has `Keywords` — short strings that MUST appear for the rule to fire
- At startup, builds an Aho-Corasick trie from all rule keywords
- Before running expensive regexes, checks if any keyword matches in the fragment
- Dramatically reduces regex executions on non-matching content

### 2. Regex Pattern Matching
- Each Rule has a compiled `Regex` pattern (e.g., `AKIA[0-9A-Z]{16}` for AWS keys)
- Optional `Path` regex to limit which files are scanned
- `SecretGroup` — capture group index to extract the actual secret from the match
- Rules evaluated in order; all matching rules produce findings

### 3. Shannon Entropy Detection
- Per-rule `Entropy` threshold (float64)
- Calculated on the extracted secret string
- Formula: H = -sum(p * log2(p)) for each character frequency
- Higher entropy = more random = more likely a real key
- Used as additional filter: match must ALSO exceed entropy threshold

### 4. Multi-pass Decoding
- `MaxDecodeDepth` controls recursive decoding (default: 5)
- Detects base64, hex, percent-encoding in content
- Decodes and re-scans decoded content
- Catches secrets hidden inside encoded strings

### 5. Composite/Required Rules
- A rule can have `RequiredRules` — auxiliary patterns that must also match nearby
- `withinProximity` checks if required matches are within N lines/columns
- Useful for: "password" keyword near a high-entropy string

## Rule Format (TOML)

```toml
[[rules]]
id = "aws-access-key"
description = "AWS Access Key"
regex = '''AKIA[0-9A-Z]{16}'''
keywords = ["akia"]
entropy = 3.5
tags = ["aws", "key"]

  [rules.allowlist]
  description = "allow test keys"
  regexes = ['''AKIAIOSFODNN7EXAMPLE''']
  paths = ['''test/.*''']
  condition = "OR"

[allowlist]
description = "global allowlist"
paths = ['''vendor/.*''', '''go\.sum''']
```

### Rule Fields
- `id`: Unique identifier
- `description`: Human-readable description
- `regex`: Detection pattern (Go regexp)
- `path`: File path filter (optional)
- `secretGroup`: Which capture group is the secret (default: 0 = full match)
- `entropy`: Minimum Shannon entropy threshold
- `keywords`: Fast-path keywords for Aho-Corasick prefilter
- `tags`: Categorization tags
- `allowlist`: Per-rule allowlist with regexes, paths, stopwords, commits
- `allowlist.condition`: "AND" (all must match) or "OR" (any matches)

## Git History Scanning

### Mechanism
1. Executes `git log -p -U0 --full-history --all` as a subprocess
2. Streams output through a gitdiff parser
3. Each diff hunk becomes a Fragment with commit metadata
4. Fragments fed to Detector concurrently via semaphore group

### Fragment Structure
```go
type Fragment struct {
    Raw        string      // Content
    FilePath   string      // File path at that commit
    CommitSHA  string      // Commit hash
    newlineIndices [][]int // For location calculation
    // ... commit metadata
}
```

### Staged Changes
- Uses `git diff --staged -U0` for pre-commit scanning
- Same fragment pipeline, no commit metadata

## File Scanning (Non-Git)
- Walks directory tree
- Reads each file into a Fragment (no commit metadata)
- Same detection pipeline
- Skips files > MaxTargetMegaBytes
- Optional symlink following

## Output Formats

### Finding Structure
```go
type Finding struct {
    RuleID, Description string
    StartLine, EndLine, StartColumn, EndColumn int
    Match, Secret, File string
    Commit, Author, Email, Date, Message string
    Entropy float32
    Tags []string
    Fingerprint string
}
```

### SARIF Output
- SARIF v2.1.0 schema
- Tool driver with rule definitions
- Results with physical locations, snippets
- Partial fingerprints contain commit metadata
- Used for GitHub Code Scanning integration

## Dependencies
- `github.com/spf13/cobra` — CLI framework
- `github.com/spf13/viper` — TOML config parsing
- `github.com/rs/zerolog` — Structured logging
- `github.com/gitleaks/go-gitdiff` — Git diff parsing
- `github.com/petar-dambovaliev/aho-corasick` — Prefilter
- `golang.org/x/sync/semgroup` — Concurrency control
- `github.com/charmbracelet/lipgloss` — Terminal styling

## Weaknesses / Improvement Opportunities

1. **TOML-only config**: No JSON/YAML alternative; TOML is unusual for security tools
2. **Subprocess-based git**: Shells out to `git log`/`git diff` — fragile, no in-process git
3. **No incremental scanning**: Rescans entire history every time; no caching/checkpointing
4. **Global semaphore only**: Concurrency is per-file but not per-rule; could parallelize more
5. **No streaming output**: Collects all findings, then writes report at end
6. **Heavy dependencies**: 7+ direct deps including cobra, viper, lipgloss
7. **No built-in benchmarking**: Can't easily compare scan speed across versions
8. **Windows path issues**: Some path normalization edge cases
9. **Entropy is per-rule only**: No standalone entropy scanner mode
10. **No severity levels**: All findings are equal; no critical/high/medium/low classification

## Our Reimplementation Plan (secretscan-go)

### What We Keep
- Regex-based pattern matching (core algorithm)
- Shannon entropy detection
- Git history scanning via subprocess
- SARIF output format
- Allowlist support

### What We Improve
- **JSON rule config** instead of TOML (zero config parsing deps)
- **Zero/minimal dependencies** (no cobra, viper, lipgloss)
- **Parallel scanning** with configurable worker pools
- **Streaming output** as findings are discovered
- **Severity levels** on rules (critical/high/medium/low)
- **Built-in rule testing** via list-rules command
- **Cross-platform** paths handled correctly

---

*Studied by V2 Researcher Agent, 2026-03-30*
