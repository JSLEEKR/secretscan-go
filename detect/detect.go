package detect

import (
	"strings"
	"sync"

	"github.com/JSLEEKR/secretscan-go/config"
	"github.com/JSLEEKR/secretscan-go/entropy"
)

// Detector is the core secret detection engine.
type Detector struct {
	Config  *config.Config
	Redact  int // number of chars to keep when redacting (0 = no redaction)
	Verbose bool

	mu          sync.Mutex
	findings    []Finding
	fingerprint map[string]bool
}

// NewDetector creates a new Detector with the given config.
func NewDetector(cfg *config.Config) *Detector {
	return &Detector{
		Config:      cfg,
		fingerprint: make(map[string]bool),
	}
}

// Detect scans a fragment against all rules and returns findings.
func (d *Detector) Detect(fragment Fragment) []Finding {
	var findings []Finding

	for i := range d.Config.Rules {
		rule := &d.Config.Rules[i]
		if rule.CompiledRegex == nil {
			continue
		}

		// Check path filter
		if rule.CompiledPath != nil {
			if !rule.CompiledPath.MatchString(fragment.FilePath) {
				continue
			}
		}

		// Keyword prefilter: if rule has keywords, at least one must appear
		if len(rule.Keywords) > 0 {
			lowered := strings.ToLower(fragment.Raw)
			found := false
			for _, kw := range rule.Keywords {
				if strings.Contains(lowered, strings.ToLower(kw)) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}

		// Check global allowlist for path
		if d.isPathAllowed(fragment.FilePath, &d.Config.Allowlist) {
			continue
		}

		// Check rule allowlist for path
		if d.isPathAllowed(fragment.FilePath, &rule.Allowlist) {
			continue
		}

		// Check commit allowlist
		if fragment.CommitSHA != "" {
			if d.isCommitAllowed(fragment.CommitSHA, &d.Config.Allowlist) {
				continue
			}
			if d.isCommitAllowed(fragment.CommitSHA, &rule.Allowlist) {
				continue
			}
		}

		// Run regex
		ruleFindings := d.detectRule(rule, &fragment)
		findings = append(findings, ruleFindings...)
	}

	return findings
}

// detectRule runs a single rule against a fragment.
func (d *Detector) detectRule(rule *config.Rule, fragment *Fragment) []Finding {
	var findings []Finding

	matches := rule.CompiledRegex.FindAllStringSubmatchIndex(fragment.Raw, -1)
	if matches == nil {
		return nil
	}

	lines := strings.Split(fragment.Raw, "\n")

	for _, match := range matches {
		if len(match) < 2 {
			continue
		}

		// Determine the secret: use SecretGroup if specified
		secretStart, secretEnd := match[0], match[1]
		if rule.SecretGroup > 0 && len(match) > rule.SecretGroup*2+1 {
			sgStart := match[rule.SecretGroup*2]
			sgEnd := match[rule.SecretGroup*2+1]
			if sgStart >= 0 && sgEnd >= 0 {
				secretStart = sgStart
				secretEnd = sgEnd
			}
		}

		secret := fragment.Raw[secretStart:secretEnd]
		fullMatch := fragment.Raw[match[0]:match[1]]

		// Entropy check
		var ent float64
		if rule.Entropy > 0 {
			ent = entropy.Shannon(secret)
			if ent < rule.Entropy {
				continue
			}
		} else {
			ent = entropy.Shannon(secret)
		}

		// Calculate location
		startLine, startCol := offsetToLineCol(fragment.Raw, match[0])
		endLine, endCol := offsetToLineCol(fragment.Raw, match[1])

		fp := GenerateFingerprint(fragment.FilePath, rule.ID, secret, startLine)

		// Check regex/stopword allowlists
		if d.isFindingAllowed(fullMatch, secret, &d.Config.Allowlist) {
			continue
		}
		if d.isFindingAllowed(fullMatch, secret, &rule.Allowlist) {
			continue
		}

		finding := Finding{
			RuleID:      rule.ID,
			Description: rule.Description,
			Severity:    rule.Severity,
			StartLine:   startLine,
			EndLine:     endLine,
			StartColumn: startCol,
			EndColumn:   endCol,
			Match:       fullMatch,
			Secret:      secret,
			File:        fragment.FilePath,
			Entropy:     ent,
			Tags:        rule.Tags,
			Fingerprint: fp,
			Commit:      fragment.CommitSHA,
			Author:      fragment.Author,
			Email:       fragment.Email,
			Date:        fragment.Date,
			Message:     fragment.Message,
		}

		if d.Redact > 0 {
			finding.Redact(d.Redact)
		}

		findings = append(findings, finding)
	}

	_ = lines // used conceptually for location

	return findings
}

// AddFindings adds findings to the detector's collection, deduplicating by fingerprint.
func (d *Detector) AddFindings(newFindings []Finding) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, f := range newFindings {
		if !d.fingerprint[f.Fingerprint] {
			d.fingerprint[f.Fingerprint] = true
			d.findings = append(d.findings, f)
		}
	}
}

// Findings returns all collected findings.
func (d *Detector) Findings() []Finding {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := make([]Finding, len(d.findings))
	copy(result, d.findings)
	return result
}

// Reset clears all findings.
func (d *Detector) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.findings = nil
	d.fingerprint = make(map[string]bool)
}

// offsetToLineCol converts a byte offset to 1-based line and column.
func offsetToLineCol(s string, offset int) (line, col int) {
	line = 1
	col = 1
	for i := 0; i < offset && i < len(s); i++ {
		if s[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

// isPathAllowed checks if a file path matches any allowlist path pattern.
func (d *Detector) isPathAllowed(path string, al *config.Allowlist) bool {
	if len(al.CompiledPaths) == 0 {
		return false
	}

	if al.Condition == "AND" {
		for _, re := range al.CompiledPaths {
			if !re.MatchString(path) {
				return false
			}
		}
		return true
	}

	// OR condition (default)
	for _, re := range al.CompiledPaths {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// isCommitAllowed checks if a commit SHA is in the allowlist.
func (d *Detector) isCommitAllowed(commitSHA string, al *config.Allowlist) bool {
	for _, c := range al.Commits {
		if c == commitSHA {
			return true
		}
	}
	return false
}

// isFindingAllowed checks if a match/secret passes regex or stopword allowlists.
func (d *Detector) isFindingAllowed(match, secret string, al *config.Allowlist) bool {
	// Check stopwords
	for _, sw := range al.StopWords {
		lower := strings.ToLower(secret)
		if strings.Contains(lower, strings.ToLower(sw)) {
			return true
		}
	}

	// Check regexes
	if len(al.CompiledRegexes) == 0 {
		return false
	}

	if al.Condition == "AND" {
		for _, re := range al.CompiledRegexes {
			if !re.MatchString(match) && !re.MatchString(secret) {
				return false
			}
		}
		return true
	}

	// OR condition
	for _, re := range al.CompiledRegexes {
		if re.MatchString(match) || re.MatchString(secret) {
			return true
		}
	}
	return false
}
