// Package cmd implements the CLI for secretscan-go.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/JSLEEKR/secretscan-go/config"
	"github.com/JSLEEKR/secretscan-go/detect"
	"github.com/JSLEEKR/secretscan-go/report"
	"github.com/JSLEEKR/secretscan-go/rules"
	"github.com/JSLEEKR/secretscan-go/scanner"
)

// Version is set at build time.
var Version = "1.0.0"

// CLI holds the parsed command-line arguments.
type CLI struct {
	Command    string
	Args       []string
	ConfigPath string
	OutputPath string
	Format     string
	Workers    int
	Redact     int
	Verbose    bool
	Staged     bool
	MaxSizeMB  int
	Since      string
	Timeout    time.Duration
	ExitCode   int
}

// Run is the main entry point for the CLI.
func Run() int {
	cli := parseArgs(os.Args[1:])

	switch cli.Command {
	case "scan":
		return cli.runScan()
	case "scan-file":
		return cli.runScanFile()
	case "list-rules":
		return cli.runListRules()
	case "version":
		fmt.Printf("secretscan-go version %s\n", Version)
		return 0
	case "help", "":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cli.Command)
		printUsage()
		return 1
	}
}

func parseArgs(args []string) *CLI {
	cli := &CLI{
		Format:    "text",
		Workers:   4,
		MaxSizeMB: 10,
		ExitCode:  1,
		Timeout:   5 * time.Minute,
	}

	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--config" || arg == "-c":
			if i+1 < len(args) {
				i++
				cli.ConfigPath = args[i]
			}
		case arg == "--output" || arg == "-o":
			if i+1 < len(args) {
				i++
				cli.OutputPath = args[i]
			}
		case arg == "--format" || arg == "-f":
			if i+1 < len(args) {
				i++
				cli.Format = args[i]
			}
		case arg == "--workers" || arg == "-w":
			if i+1 < len(args) {
				i++
				fmt.Sscanf(args[i], "%d", &cli.Workers)
			}
		case arg == "--redact":
			if i+1 < len(args) {
				i++
				fmt.Sscanf(args[i], "%d", &cli.Redact)
			}
		case arg == "--since":
			if i+1 < len(args) {
				i++
				cli.Since = args[i]
			}
		case arg == "--max-size":
			if i+1 < len(args) {
				i++
				fmt.Sscanf(args[i], "%d", &cli.MaxSizeMB)
			}
		case arg == "--exit-code":
			if i+1 < len(args) {
				i++
				fmt.Sscanf(args[i], "%d", &cli.ExitCode)
			}
		case arg == "--timeout":
			if i+1 < len(args) {
				i++
				d, err := time.ParseDuration(args[i])
				if err == nil {
					cli.Timeout = d
				}
			}
		case arg == "--staged":
			cli.Staged = true
		case arg == "--verbose" || arg == "-v":
			cli.Verbose = true
		case arg == "--help" || arg == "-h":
			cli.Command = "help"
			return cli
		case arg == "--version":
			cli.Command = "version"
			return cli
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(os.Stderr, "Unknown flag: %s\n", arg)
		default:
			positional = append(positional, arg)
		}
	}

	if len(positional) > 0 {
		cli.Command = positional[0]
		cli.Args = positional[1:]
	}

	return cli
}

func (cli *CLI) loadConfig() (*config.Config, error) {
	cfg := rules.BuiltinConfig()

	if cli.ConfigPath != "" {
		custom, err := config.Load(cli.ConfigPath)
		if err != nil {
			return nil, fmt.Errorf("loading config: %w", err)
		}
		// Merge custom rules into built-in
		if err := cfg.MergeRules(custom.Rules); err != nil {
			return nil, err
		}
		// Use custom global allowlist if provided
		if len(custom.Allowlist.Paths) > 0 || len(custom.Allowlist.Regexes) > 0 {
			cfg.Allowlist = custom.Allowlist
			if err := cfg.Allowlist.Compile(); err != nil {
				return nil, err
			}
		}
	}

	return cfg, nil
}

func (cli *CLI) runScan() int {
	cfg, err := cli.loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	detector := detect.NewDetector(cfg)
	detector.Redact = cli.Redact
	detector.Verbose = cli.Verbose

	// Determine target path
	target := "."
	if len(cli.Args) > 0 {
		target = cli.Args[0]
	}
	target, _ = filepath.Abs(target)

	// Check if target is a git repo
	gitDir := filepath.Join(target, ".git")
	isGit := false
	if info, err := os.Stat(gitDir); err == nil && info.IsDir() {
		isGit = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), cli.Timeout)
	defer cancel()

	// Handle interrupt
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		cancel()
	}()

	start := time.Now()
	var result *scanner.ScanResult

	if isGit {
		gs := &scanner.GitScanner{
			Detector:    detector,
			RepoPath:    target,
			Workers:     cli.Workers,
			SinceCommit: cli.Since,
			Staged:      cli.Staged,
		}
		result, err = gs.Scan(ctx)
	} else {
		fs := scanner.NewFileScanner(detector)
		fs.Workers = cli.Workers
		fs.MaxFileSizeMB = cli.MaxSizeMB
		result, err = fs.ScanDir(ctx, target)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	elapsed := time.Since(start)

	return cli.outputResults(detector.Findings(), result, elapsed, isGit)
}

func (cli *CLI) runScanFile() int {
	cfg, err := cli.loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	if len(cli.Args) == 0 {
		fmt.Fprintf(os.Stderr, "Error: scan-file requires a file path\n")
		return 1
	}

	detector := detect.NewDetector(cfg)
	detector.Redact = cli.Redact

	ctx := context.Background()
	fs := scanner.NewFileScanner(detector)

	start := time.Now()
	var allFindings []detect.Finding

	for _, path := range cli.Args {
		absPath, _ := filepath.Abs(path)
		result, err := fs.ScanFile(ctx, absPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error scanning %s: %v\n", path, err)
			continue
		}
		allFindings = append(allFindings, result.Findings...)
	}

	elapsed := time.Since(start)

	return cli.outputResults(allFindings, &scanner.ScanResult{
		TotalFiles: len(cli.Args),
		Findings:   allFindings,
	}, elapsed, false)
}

func (cli *CLI) runListRules() int {
	cfg, err := cli.loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	type ruleInfo struct {
		ID          string          `json:"id"`
		Description string          `json:"description"`
		Severity    config.Severity `json:"severity"`
		Tags        []string        `json:"tags"`
		Keywords    []string        `json:"keywords"`
		HasEntropy  bool            `json:"hasEntropy"`
	}

	var ruleList []ruleInfo
	for _, r := range cfg.Rules {
		ruleList = append(ruleList, ruleInfo{
			ID:          r.ID,
			Description: r.Description,
			Severity:    r.Severity,
			Tags:        r.Tags,
			Keywords:    r.Keywords,
			HasEntropy:  r.Entropy > 0,
		})
	}

	if cli.Format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return boolToExit(enc.Encode(ruleList) != nil)
	}

	fmt.Printf("%-30s %-10s %s\n", "RULE ID", "SEVERITY", "DESCRIPTION")
	fmt.Printf("%-30s %-10s %s\n", strings.Repeat("-", 30), strings.Repeat("-", 10), strings.Repeat("-", 40))
	for _, r := range ruleList {
		fmt.Printf("%-30s %-10s %s\n", r.ID, r.Severity, r.Description)
	}
	fmt.Printf("\nTotal: %d rules\n", len(ruleList))
	return 0
}

func (cli *CLI) outputResults(findings []detect.Finding, result *scanner.ScanResult, elapsed time.Duration, isGit bool) int {
	format, err := report.ParseFormat(cli.Format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	// Determine output writer
	var w *os.File
	if cli.OutputPath != "" {
		w, err = os.Create(cli.OutputPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating output file: %v\n", err)
			return 1
		}
		defer w.Close()
	} else {
		w = os.Stdout
	}

	if err := report.Write(w, findings, format); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing report: %v\n", err)
		return 1
	}

	// Print summary to stderr
	if cli.Verbose || cli.OutputPath != "" {
		fmt.Fprintf(os.Stderr, "\n--- Scan Summary ---\n")
		fmt.Fprintf(os.Stderr, "Files scanned:  %d\n", result.TotalFiles)
		if isGit {
			fmt.Fprintf(os.Stderr, "Commits scanned: %d\n", result.TotalCommits)
		}
		fmt.Fprintf(os.Stderr, "Findings:       %d\n", len(findings))
		fmt.Fprintf(os.Stderr, "Duration:       %s\n", elapsed.Round(time.Millisecond))
	}

	if len(findings) > 0 {
		return cli.ExitCode
	}
	return 0
}

func printUsage() {
	fmt.Println(`secretscan-go - Secret detection for git repos and files

Usage:
  secretscan-go <command> [flags] [arguments]

Commands:
  scan [path]        Scan a git repository or directory for secrets
  scan-file <files>  Scan specific file(s) for secrets
  list-rules         List all detection rules
  version            Show version
  help               Show this help

Flags:
  -c, --config <path>    Custom rule config file (JSON)
  -o, --output <path>    Output file (default: stdout)
  -f, --format <fmt>     Output format: text, json, sarif (default: text)
  -w, --workers <n>      Number of parallel workers (default: 4)
  -v, --verbose          Verbose output
  --staged               Scan staged changes only (git)
  --since <commit>       Only scan commits after this SHA
  --redact <n>           Keep first N chars of secret, redact rest
  --max-size <MB>        Max file size in MB (default: 10)
  --exit-code <n>        Exit code when findings detected (default: 1)
  --timeout <duration>   Scan timeout (default: 5m)

Examples:
  secretscan-go scan                          # Scan current directory
  secretscan-go scan /path/to/repo            # Scan specific repo
  secretscan-go scan --staged                 # Scan staged changes
  secretscan-go scan -f json -o report.json   # JSON report to file
  secretscan-go scan -f sarif -o report.sarif # SARIF output
  secretscan-go scan-file config.yaml .env    # Scan specific files
  secretscan-go list-rules                    # Show all rules
  secretscan-go list-rules -f json            # Rules as JSON`)
}

func boolToExit(isErr bool) int {
	if isErr {
		return 1
	}
	return 0
}
