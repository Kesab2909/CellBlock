package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kesab2909/cellblock/02-containment/policy"
)

// Version is the semantic version of the cellblock containment CLI.
const Version = "1.0.0"

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

// dispatch routes CLI subcommands and enforces a fail-closed contract.
func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	subcmd := args[0]
	rest := args[1:]

	switch subcmd {
	case "version", "--version":
		if len(rest) > 0 {
			fmt.Fprintf(stderr, "error: %s does not accept arguments\n", subcmd)
			printUsage(stderr)
			return 2
		}
		fmt.Fprintln(stdout, Version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "validate":
		return runValidate(rest, stdout, stderr)
	case "run":
		return runExecuteSubcommand(rest, stdout, stderr)
	case "compile-policy":
		return runCompilePolicy(rest, stdout, stderr)
	case "verify-audit":
		return runVerifyAudit(rest, stdout, stderr)
	case "_loopback-bridge":
		return runLoopbackBridge(rest, stderr)
	case "launch", "broker", "verify-matrix":
		return runStubSubcommand(subcmd, rest, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n", subcmd)
		printUsage(stderr)
		return 2
	}
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	defaultRepo := strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	if defaultRepo == "" {
		defaultRepo = "local/repo"
	}
	defaultRunID := strings.TrimSpace(os.Getenv("GITHUB_RUN_ID"))
	if defaultRunID == "" {
		defaultRunID = "local-0"
	}

	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		policyPath string
		repo       string
		runID      string
		jsonOut    bool
	)
	fs.StringVar(&policyPath, "policy", "", "path to cage.yml policy file (required)")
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
	if strings.TrimSpace(policyPath) == "" {
		fmt.Fprintln(stderr, "error: --policy is required")
		fs.Usage()
		return 2
	}

	spec, err := policy.LoadFile(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	compiled, err := policy.Compile(spec, policy.RuntimeContext{
		Repo:  repo,
		RunID: runID,
	}, policy.LoadProfileRegistryFromEnv())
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
	fmt.Fprintf(stdout, "PolicyBytes: %d / %d\n", compiled.InlinePolicyBytes, policy.MaxSTSInlinePolicyBytes)
	fmt.Fprintf(stdout, "PolicySHA256: %s\n", compiled.PolicySHA256)
	if compiled.UsedFallbackARN != "" {
		fmt.Fprintf(stdout, "FallbackARN: %s\n", compiled.UsedFallbackARN)
	} else {
		fmt.Fprintf(stdout, "InlinePolicyJSON: %s\n", compiled.InlinePolicyJSON)
	}
	return 0
}

func runExecuteSubcommand(args []string, stdout, stderr io.Writer) int {
	defaultRepo := strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	if defaultRepo == "" {
		defaultRepo = "local/repo"
	}
	defaultRunID := strings.TrimSpace(os.Getenv("GITHUB_RUN_ID"))
	if defaultRunID == "" {
		defaultRunID = "local-0"
	}

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		policyPath    string
		repo          string
		runID         string
		roleARN       string
		auditLogPath  string
		bpfObjectPath string
		requireBPF    bool
		localSim      bool
	)
	defaultRequireEBPF := envBoolTrue("CELLBLOCK_REQUIRE_EBPF")
	fs.StringVar(&policyPath, "policy", "", "path to cage.yml policy file (required)")
	fs.StringVar(&repo, "repo", defaultRepo, "repository name for policy interpolation")
	fs.StringVar(&runID, "run-id", defaultRunID, "run ID for policy interpolation")
	fs.StringVar(&roleARN, "role-arn", "", "AWS IAM role ARN for OIDC AssumeRoleWithWebIdentity")
	fs.StringVar(&auditLogPath, "audit-log", "", "path to write JSON audit log (defaults to stderr)")
	fs.StringVar(&bpfObjectPath, "bpf-object", "", "path to compiled egress_monitor.bpf.o")
	fs.BoolVar(&requireBPF, "require-ebpf", defaultRequireEBPF, "fail closed if kernel eBPF cgroup attachment cannot succeed (also CELLBLOCK_REQUIRE_EBPF=1)")
	fs.BoolVar(&requireBPF, "require-bpf", defaultRequireEBPF, "alias for --require-ebpf")
	fs.BoolVar(&localSim, "local-sim", false, "use synthetic local OIDC/STS credentials for non-AWS simulation")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if strings.TrimSpace(policyPath) == "" {
		fmt.Fprintln(stderr, "error: --policy is required")
		fs.Usage()
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "error: agent command after '--' is required")
		fs.Usage()
		return 2
	}

	auditWriter := stderr
	if strings.TrimSpace(auditLogPath) != "" {
		f, err := os.OpenFile(auditLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "error: open audit log %s: %v\n", auditLogPath, err)
			return 1
		}
		defer f.Close()
		auditWriter = f
	}

	res, err := Execute(context.Background(), RunConfig{
		PolicyPath:    policyPath,
		Repo:          repo,
		RunID:         runID,
		RoleARN:       roleARN,
		Command:       cmdArgs,
		BPFObjectPath: bpfObjectPath,
		RequireBPF:    requireBPF,
		LocalSim:      localSim,
		AuditWriter:   auditWriter,
		Stdout:        stdout,
		Stderr:        stderr,
	}, RuntimeDeps{})
	if err != nil && res.ExitCode == 0 {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err != nil && !res.TimedOut {
		fmt.Fprintf(stderr, "error: %v\n", err)
	}
	return res.ExitCode
}

func runStubSubcommand(name string, args []string, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "error: %s requires arguments (not yet implemented in Phase 1)\n", name)
		return 2
	}
	fmt.Fprintf(stderr, "error: subcommand %q is not implemented in Phase 1\n", name)
	return 1
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: cellblock <subcommand> [args]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  run             Execute a contained workload in netns/UID/DNS/broker isolation")
	fmt.Fprintln(w, "  validate        Validate cage.yml and print compiled AWS STS session policy")
	fmt.Fprintln(w, "  compile-policy  Compile containment policy into eBPF/sandbox rules")
	fmt.Fprintln(w, "  verify-audit    Verify SHA-256 hash chain and secret-leak absence in audit.jsonl")
	fmt.Fprintln(w, "  version         Print cellblock version")
}
