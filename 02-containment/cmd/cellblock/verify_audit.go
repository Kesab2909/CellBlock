package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kesab2909/cellblock/02-containment/telemetry"
)

func runVerifyAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		filePath     string
		jsonOut      bool
		allowSecrets bool
	)
	fs.StringVar(&filePath, "file", "", "path to hash-chained audit.jsonl file (required)")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON verification report")
	fs.BoolVar(&allowSecrets, "allow-secrets", false, "allow raw secret patterns in audit log (disabled by default)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		fs.Usage()
		return 2
	}
	if strings.TrimSpace(filePath) == "" {
		fmt.Fprintln(stderr, "error: --file is required")
		fs.Usage()
		return 2
	}

	f, err := os.Open(filePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: open audit file %s: %v\n", filePath, err)
		return 2
	}
	defer f.Close()

	report, err := telemetry.VerifyStream(f, telemetry.VerificationOptions{
		ForbidSecrets: !allowSecrets,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: audit verification failed: %v\n", err)
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "error: encode JSON report: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "ValidEntries: %d\n", report.ValidEntries)
	fmt.Fprintf(stdout, "FinalHash: %s\n", report.FinalHash)
	return 0
}
