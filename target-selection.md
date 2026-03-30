# V2 Target Selection: secretscan-go

## Selected Project

| Field | Value |
|-------|-------|
| **Our Name** | secretscan-go |
| **Original** | gitleaks |
| **Original Repo** | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) |
| **Original Stars** | 25,584 |
| **Original Language** | Go |
| **Our Language** | Go |
| **Category** | AI Infrastructure / Security |
| **Trend Score** | 3.0 |
| **Momentum Score** | 10.0 (highest among all candidates) |

## Why This Project

### Core Logic is Clear and Deep
- **Pattern-based secret detection**: Regex rules compiled from TOML config, matching against file contents
- **Shannon entropy detection**: Information-theoretic approach to find high-entropy strings (API keys, tokens)
- **Git history scanning**: Walk entire git commit history, analyze diffs for leaked secrets
- **Rule engine**: TOML-based configurable rules with allowlists, path filters, entropy thresholds
- **Multi-output formats**: JSON, CSV, SARIF for CI/CD integration

### Something to Learn
- Entropy-based secret detection algorithms
- Efficient git tree/commit walking with go-git
- TOML rule configuration and compilation
- SARIF output format for security tooling integration
- Pre-commit hook integration patterns

### Improvement Opportunities
1. **Parallel scanning**: Better concurrency model with worker pools per-file
2. **Incremental scanning**: Cache previous scan results, only scan changed files
3. **Custom entropy profiles**: Per-rule entropy thresholds instead of global
4. **Structured rule testing**: Built-in rule validation and test framework
5. **Windows path handling**: Better cross-platform path normalization
6. **Real-time streaming output**: Stream findings as they're discovered instead of batch
7. **Rule hot-reload**: Watch config file for changes during long scans

### 1-Day Scope (Core Features)
1. TOML rule configuration parser
2. Regex + entropy-based secret detection engine
3. Git repository scanning (full history + staged changes)
4. File system scanning (non-git directories)
5. Allowlist support (paths, commits, regexes)
6. Multiple output formats (JSON, text, SARIF)
7. Pre-commit hook mode
8. CLI with subcommands (detect, protect, version)

### Not in Scope
- Cloud API integrations
- GitHub/GitLab webhook receivers
- Web UI dashboard

## Selection Criteria Check

| Criteria | Status |
|----------|--------|
| Stars 1K-50K | 25,584 |
| Core logic clear | Regex + entropy + git scanning |
| 1-day reimplement | Core detection engine is well-scoped |
| Something to learn | Entropy detection, SARIF, git tree walking |
| Not UI-heavy | CLI tool |
| Not cloud-dependent | Local scanning |
| Not simple wrapper | Real algorithmic core |

## Differentiation from gitguard (V1 Portfolio)

| Aspect | gitguard (V1) | secretscan-go (V2) |
|--------|---------------|---------------------|
| Language | Python | Go |
| Focus | Pre-commit security hooks | Full repo secret scanning |
| Scope | Staged changes only | Entire git history + filesystem |
| Rules | Python-based | TOML configuration |
| Output | Terminal warnings | JSON/SARIF for CI/CD |
| Approach | Hook-based prevention | Audit/detection tool |

## Data Sources
- trending.json: momentum_score 10.0, 25,584 stars, category AI Infrastructure
- Topics: ci-cd, devsecops, dlp, security-tools, secret
- 2,981 days old (mature project), 2 commits/30d (stable codebase)

---

*Selected by Scout Agent, 2026-03-30*
