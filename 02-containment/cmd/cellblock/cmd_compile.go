package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kesab2909/cellblock/02-containment/policy"
)

type compilePolicyOutput struct {
	RoleSessionName    string   `json:"role_session_name"`
	InlinePolicyBytes  int      `json:"inline_policy_bytes"`
	MaxSTSBytes        int      `json:"max_sts_bytes"`
	PolicySHA256       string   `json:"policy_sha256"`
	UsedFallbackARN    string   `json:"used_fallback_arn"`
	InlinePolicyJSON   string   `json:"inline_policy_json"`
	AllowDomains       []string `json:"allow_domains"`
	DNSRateLimitPerSec int      `json:"dns_rate_limit_per_sec"`
}

func runCompilePolicy(args []string, stdout, stderr io.Writer) int {
	defaultRepo := strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	if defaultRepo == "" {
		defaultRepo = "local/repo"
	}
	defaultRunID := strings.TrimSpace(os.Getenv("GITHUB_RUN_ID"))
	if defaultRunID == "" {
		defaultRunID = "local-0"
	}

	fs := flag.NewFlagSet("compile-policy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cageFile string
		repo     string
		runID    string
		jsonOut  bool
	)
	fs.StringVar(&cageFile, "cage-file", "", "path to cage.yml policy file (required)")
	fs.StringVar(&repo, "repo", defaultRepo, "repository name for policy interpolation")
	fs.StringVar(&runID, "run-id", defaultRunID, "run ID for policy interpolation")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON output")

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

	if strings.TrimSpace(cageFile) == "" {
		fmt.Fprintln(stderr, "error: --cage-file is required")
		fs.Usage()
		return 2
	}

	spec, err := policy.LoadFile(cageFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	registry := policy.LoadProfileRegistryFromEnv()
	compiled, err := policy.Compile(spec, policy.RuntimeContext{
		Repo:  repo,
		RunID: runID,
	}, registry)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if jsonOut {
		payload := compilePolicyOutput{
			RoleSessionName:    compiled.RoleSessionName,
			InlinePolicyBytes:  compiled.InlinePolicyBytes,
			MaxSTSBytes:        policy.MaxSTSInlinePolicyBytes,
			PolicySHA256:       compiled.PolicySHA256,
			UsedFallbackARN:    compiled.UsedFallbackARN,
			InlinePolicyJSON:   compiled.InlinePolicyJSON,
			AllowDomains:       spec.Network.AllowDomains,
			DNSRateLimitPerSec: spec.Network.DNSRateLimitPerSec,
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			fmt.Fprintf(stderr, "error: encode JSON output: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "RoleSessionName: %s\n", compiled.RoleSessionName)
	fmt.Fprintf(stdout, "PolicyBytes: %d / %d bytes\n", compiled.InlinePolicyBytes, policy.MaxSTSInlinePolicyBytes)
	fmt.Fprintf(stdout, "PolicySHA256: %s\n", compiled.PolicySHA256)
	if compiled.UsedFallbackARN != "" {
		fmt.Fprintf(stdout, "FallbackARN: %s\n", compiled.UsedFallbackARN)
	} else {
		fmt.Fprintf(stdout, "InlinePolicyJSON: %s\n", compiled.InlinePolicyJSON)
	}
	return 0
}
