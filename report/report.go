// Package report provides output formatting for scan findings.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/JSLEEKR/secretscan-go/detect"
)

// Format specifies the output format.
type Format string

const (
	FormatJSON Format = "json"
	FormatText Format = "text"
	FormatSARIF Format = "sarif"
)

// ParseFormat parses a format string.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "json":
		return FormatJSON, nil
	case "text", "":
		return FormatText, nil
	case "sarif":
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("unknown format: %q (valid: json, text, sarif)", s)
	}
}

// Write writes findings in the specified format.
func Write(w io.Writer, findings []detect.Finding, format Format) error {
	switch format {
	case FormatJSON:
		return writeJSON(w, findings)
	case FormatText:
		return writeText(w, findings)
	case FormatSARIF:
		return writeSARIF(w, findings)
	default:
		return fmt.Errorf("unknown format: %s", format)
	}
}

// writeJSON outputs findings as JSON.
func writeJSON(w io.Writer, findings []detect.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// writeText outputs findings as human-readable text.
func writeText(w io.Writer, findings []detect.Finding) error {
	// Sort by severity then file
	sorted := make([]detect.Finding, len(findings))
	copy(sorted, findings)
	sort.Slice(sorted, func(i, j int) bool {
		si := severityOrder(sorted[i].Severity)
		sj := severityOrder(sorted[j].Severity)
		if si != sj {
			return si < sj
		}
		return sorted[i].File < sorted[j].File
	})

	for i, f := range sorted {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "Finding #%d\n", i+1)
		fmt.Fprintf(w, "  Rule:     %s (%s)\n", f.RuleID, f.Severity)
		fmt.Fprintf(w, "  File:     %s\n", f.File)
		fmt.Fprintf(w, "  Line:     %d:%d\n", f.StartLine, f.StartColumn)
		fmt.Fprintf(w, "  Secret:   %s\n", f.Secret)
		if f.Entropy > 0 {
			fmt.Fprintf(w, "  Entropy:  %.2f\n", f.Entropy)
		}
		if f.Commit != "" {
			fmt.Fprintf(w, "  Commit:   %s\n", f.Commit)
			fmt.Fprintf(w, "  Author:   %s <%s>\n", f.Author, f.Email)
			fmt.Fprintf(w, "  Date:     %s\n", f.Date)
			fmt.Fprintf(w, "  Message:  %s\n", f.Message)
		}
	}
	return nil
}

func severityOrder(s detect.Severity) int {
	// This function is intentionally not referencing config.Severity
	// to keep the report package decoupled. We compare by string.
	switch string(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}
