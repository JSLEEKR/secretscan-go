// Package rules provides built-in secret detection rules.
package rules

import (
	"fmt"

	"github.com/JSLEEKR/secretscan-go/config"
)

// BuiltinRules returns the default set of 25+ secret detection rules.
func BuiltinRules() []config.Rule {
	return []config.Rule{
		// AWS
		{
			ID:          "aws-access-key-id",
			Description: "AWS Access Key ID",
			Regex:       `(?:^|[^A-Z0-9])((A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})(?:[^A-Z0-9]|$)`,
			Keywords:    []string{"AKIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA", "A3T"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"aws", "key"},
			SecretGroup: 1,
		},
		{
			ID:          "aws-secret-access-key",
			Description: "AWS Secret Access Key",
			Regex:       `(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?`,
			Keywords:    []string{"aws_secret", "secret_access_key"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"aws", "secret"},
			SecretGroup: 1,
		},

		// GitHub
		{
			ID:          "github-pat",
			Description: "GitHub Personal Access Token",
			Regex:       `(ghp_[A-Za-z0-9]{36,})`,
			Keywords:    []string{"ghp_"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"github", "token"},
			SecretGroup: 1,
		},
		{
			ID:          "github-oauth",
			Description: "GitHub OAuth Access Token",
			Regex:       `(gho_[A-Za-z0-9]{36,})`,
			Keywords:    []string{"gho_"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"github", "oauth"},
			SecretGroup: 1,
		},
		{
			ID:          "github-app-token",
			Description: "GitHub App Token",
			Regex:       `(ghu_[A-Za-z0-9]{36,}|ghs_[A-Za-z0-9]{36,})`,
			Keywords:    []string{"ghu_", "ghs_"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"github", "app"},
			SecretGroup: 1,
		},
		{
			ID:          "github-fine-grained-pat",
			Description: "GitHub Fine-Grained Personal Access Token",
			Regex:       `(github_pat_[A-Za-z0-9_]{82,})`,
			Keywords:    []string{"github_pat_"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"github", "token"},
			SecretGroup: 1,
		},

		// GitLab
		{
			ID:          "gitlab-pat",
			Description: "GitLab Personal Access Token",
			Regex:       `(glpat-[A-Za-z0-9\-_]{20,})`,
			Keywords:    []string{"glpat-"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"gitlab", "token"},
			SecretGroup: 1,
		},

		// Google
		{
			ID:          "google-api-key",
			Description: "Google API Key",
			Regex:       `(AIza[0-9A-Za-z\-_]{35})`,
			Keywords:    []string{"AIza"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"google", "api"},
			SecretGroup: 1,
		},
		{
			ID:          "google-oauth-client-secret",
			Description: "Google OAuth Client Secret",
			Regex:       `(?i)client_secret.*?["']([A-Za-z0-9\-_]{24})["']`,
			Keywords:    []string{"client_secret"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"google", "oauth"},
			SecretGroup: 1,
		},

		// Slack
		{
			ID:          "slack-bot-token",
			Description: "Slack Bot Token",
			Regex:       `(xoxb-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{24,})`,
			Keywords:    []string{"xoxb-"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"slack", "token"},
			SecretGroup: 1,
		},
		{
			ID:          "slack-webhook",
			Description: "Slack Webhook URL",
			Regex:       `(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)`,
			Keywords:    []string{"hooks.slack.com"},
			Severity:    config.SeverityMedium,
			Tags:        []string{"slack", "webhook"},
			SecretGroup: 1,
		},

		// Stripe
		{
			ID:          "stripe-secret-key",
			Description: "Stripe Secret Key",
			Regex:       `(sk_live_[A-Za-z0-9]{24,})`,
			Keywords:    []string{"sk_live_"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"stripe", "key"},
			SecretGroup: 1,
		},
		{
			ID:          "stripe-publishable-key",
			Description: "Stripe Publishable Key",
			Regex:       `(pk_live_[A-Za-z0-9]{24,})`,
			Keywords:    []string{"pk_live_"},
			Severity:    config.SeverityLow,
			Tags:        []string{"stripe", "key"},
			SecretGroup: 1,
		},

		// Private Keys
		{
			ID:          "private-key",
			Description: "Private Key",
			Regex:       `-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`,
			Keywords:    []string{"BEGIN", "PRIVATE KEY"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"key", "private"},
		},

		// Generic Secrets
		{
			ID:          "generic-password",
			Description: "Generic Password Assignment",
			Regex:       `(?i)(?:password|passwd|pwd)\s*[=:]\s*['"]([^'"]{8,})['"]`,
			Keywords:    []string{"password", "passwd", "pwd"},
			Severity:    config.SeverityMedium,
			Tags:        []string{"password", "generic"},
			SecretGroup: 1,
			Entropy:     3.0,
		},
		{
			ID:          "generic-api-key",
			Description: "Generic API Key Assignment",
			Regex:       `(?i)(?:api_key|apikey|api[-_]?secret)\s*[=:]\s*['"]([A-Za-z0-9\-_]{16,})['"]`,
			Keywords:    []string{"api_key", "apikey", "api_secret", "api-secret"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"api", "key", "generic"},
			SecretGroup: 1,
			Entropy:     3.0,
		},
		{
			ID:          "generic-secret",
			Description: "Generic Secret Assignment",
			Regex:       `(?i)(?:secret|token|credential)\s*[=:]\s*['"]([A-Za-z0-9\-_./+=]{16,})['"]`,
			Keywords:    []string{"secret", "token", "credential"},
			Severity:    config.SeverityMedium,
			Tags:        []string{"secret", "generic"},
			SecretGroup: 1,
			Entropy:     3.5,
		},

		// Database Connection Strings
		{
			ID:          "database-url",
			Description: "Database Connection String with Password",
			Regex:       `(?i)(?:postgres|mysql|mongodb|redis|amqp)://[^:]+:([^@]+)@[^\s]+`,
			Keywords:    []string{"postgres://", "mysql://", "mongodb://", "redis://", "amqp://"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"database", "connection"},
			SecretGroup: 1,
		},

		// NPM
		{
			ID:          "npm-token",
			Description: "NPM Access Token",
			Regex:       `(npm_[A-Za-z0-9]{36,})`,
			Keywords:    []string{"npm_"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"npm", "token"},
			SecretGroup: 1,
		},

		// PyPI
		{
			ID:          "pypi-token",
			Description: "PyPI Upload Token",
			Regex:       `(pypi-[A-Za-z0-9\-_]{100,})`,
			Keywords:    []string{"pypi-"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"pypi", "token"},
			SecretGroup: 1,
		},

		// Heroku
		{
			ID:          "heroku-api-key",
			Description: "Heroku API Key",
			Regex:       `(?i)heroku.*?[=:]\s*['"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['"]?`,
			Keywords:    []string{"heroku"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"heroku", "api"},
			SecretGroup: 1,
		},

		// Twilio
		{
			ID:          "twilio-api-key",
			Description: "Twilio API Key",
			Regex:       `(SK[0-9a-fA-F]{32})`,
			Keywords:    []string{"SK"},
			Severity:    config.SeverityHigh,
			Tags:        []string{"twilio", "api"},
			SecretGroup: 1,
		},

		// SendGrid
		{
			ID:          "sendgrid-api-key",
			Description: "SendGrid API Key",
			Regex:       `(SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43})`,
			Keywords:    []string{"SG."},
			Severity:    config.SeverityHigh,
			Tags:        []string{"sendgrid", "api"},
			SecretGroup: 1,
		},

		// Mailgun
		{
			ID:          "mailgun-api-key",
			Description: "Mailgun API Key",
			Regex:       `(key-[A-Za-z0-9]{32})`,
			Keywords:    []string{"key-"},
			Severity:    config.SeverityMedium,
			Tags:        []string{"mailgun", "api"},
			SecretGroup: 1,
		},

		// JWT
		{
			ID:          "jwt-token",
			Description: "JSON Web Token",
			Regex:       `(eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+)`,
			Keywords:    []string{"eyJ"},
			Severity:    config.SeverityMedium,
			Tags:        []string{"jwt", "token"},
			SecretGroup: 1,
		},

		// Azure
		{
			ID:          "azure-storage-key",
			Description: "Azure Storage Account Key",
			Regex:       `(?i)(?:account_?key|storage_?key|azure_?key)\s*[=:]\s*['"]?([A-Za-z0-9+/]{86}==)['"]?`,
			Keywords:    []string{"account_key", "storage_key", "azure_key", "accountkey", "storagekey"},
			Severity:    config.SeverityCritical,
			Tags:        []string{"azure", "storage"},
			SecretGroup: 1,
		},
	}
}

// BuiltinConfig returns a Config with all built-in rules.
func BuiltinConfig() *config.Config {
	rules := BuiltinRules()
	cfg := &config.Config{
		Title:       "secretscan-go built-in rules",
		Description: "Default secret detection rules",
		Rules:       rules,
	}
	// Compile all rules (panics on bad builtin rules - they should always be valid)
	if err := cfg.Compile(); err != nil {
		panic(fmt.Sprintf("invalid built-in rule: %v", err))
	}
	return cfg
}
