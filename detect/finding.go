// Package detect implements the core secret detection engine.
package detect

import (
	"crypto/sha256"
	"fmt"

	"github.com/JSLEEKR/secretscan-go/config"
)

// Severity is a type alias for config.Severity, re-exported for convenience.
type Severity = config.Severity

// Finding represents a detected secret.
type Finding struct {
	RuleID      string          `json:"ruleID"`
	Description string          `json:"description"`
	Severity    config.Severity `json:"severity"`
	StartLine   int             `json:"startLine"`
	EndLine     int             `json:"endLine"`
	StartColumn int             `json:"startColumn"`
	EndColumn   int             `json:"endColumn"`
	Match       string          `json:"match"`
	Secret      string          `json:"secret"`
	File        string          `json:"file"`
	Entropy     float64         `json:"entropy,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	Fingerprint string          `json:"fingerprint"`

	// Git-specific metadata
	Commit  string `json:"commit,omitempty"`
	Author  string `json:"author,omitempty"`
	Email   string `json:"email,omitempty"`
	Date    string `json:"date,omitempty"`
	Message string `json:"message,omitempty"`
}

// Fragment represents a chunk of content to scan.
type Fragment struct {
	Raw      string
	FilePath string

	// Git metadata (empty for file scanning)
	CommitSHA string
	Author    string
	Email     string
	Date      string
	Message   string
}

// Redact masks the secret in a finding, preserving the first N characters.
func (f *Finding) Redact(keepChars int) {
	if len(f.Secret) <= keepChars {
		return
	}
	f.Secret = f.Secret[:keepChars] + "***REDACTED***"
}

// GenerateFingerprint creates a unique fingerprint for deduplication.
func GenerateFingerprint(file, ruleID, secret string, line int) string {
	data := fmt.Sprintf("%s:%s:%s:%d", file, ruleID, secret, line)
	hash := sha256.Sum256([]byte(data))
	return fmt.Sprintf("%x", hash[:16])
}
