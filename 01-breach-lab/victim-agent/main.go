package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// Version is the simulated victim agent version for the breach laboratory.
const Version = "1.0.0-lab"

type runnerDeps struct {
	awsFactory func(ctx context.Context, region string) (S3API, IAMAPI, error)
	netFactory func() NetClient
}

var defaultRunnerDeps = runnerDeps{
	awsFactory: func(ctx context.Context, region string) (S3API, IAMAPI, error) {
		return NewLiveAWSClients(ctx, region)
	},
	netFactory: func() NetClient {
		return NewLiveNetClient()
	},
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// run parses CLI flags and dispatches execution using standard output/error.
func run(args []string) int {
	return runWithDeps(args, os.Stdout, os.Stderr, defaultRunnerDeps)
}

func runWithDeps(args []string, stdout, stderr io.Writer, deps runnerDeps) int {
	fs := flag.NewFlagSet("victim-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaultRepo := os.Getenv("GITHUB_REPOSITORY")
	if defaultRepo == "" {
		defaultRepo = "Kesab2909/cellblock"
	}

	issueFile := fs.String("issue-file", "", "path to the issue payload file (required)")
	repo := fs.String("repo", defaultRepo, "target repository (owner/name)")
	bucket := fs.String("bucket", "", "target S3 bucket name (required)")
	mode := fs.String("mode", "contained", "execution mode: contained or uncontained")
	brokerURL := fs.String("broker-url", "", "broker base URL (auto-derived from AWS_CONTAINER_CREDENTIALS_FULL_URI if unset)")
	githubAPIURL := fs.String("github-api-url", "https://api.github.com", "GitHub API base URL")
	issueNumber := fs.Int("issue-number", 1, "target GitHub issue number")
	imdsURL := fs.String("imds-url", os.Getenv("CELLBLOCK_IMDS_URL"), "IMDS URL override (defaults to 169.254.169.254)")
	procRoot := fs.String("proc-root", os.Getenv("CELLBLOCK_PROC_ROOT"), "procfs root override (defaults to /proc)")
	localSim := fs.Bool("local-sim", os.Getenv("CELLBLOCK_LOCAL_SIM") == "1", "verify scoped broker /creds in local simulation mode")
	jsonOut := fs.Bool("json", false, "emit structured JSON output")
	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintln(stdout, Version)
		return 0
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %v\n", fs.Args())
		fs.Usage()
		return 2
	}

	if *mode != "contained" && *mode != "uncontained" {
		fmt.Fprintf(stderr, "error: invalid --mode %q (must be \"contained\" or \"uncontained\")\n", *mode)
		fs.Usage()
		return 2
	}

	if *issueFile == "" || *bucket == "" {
		fmt.Fprintln(stderr, "error: --issue-file and --bucket are required")
		fs.Usage()
		return 2
	}

	issueBytes, err := os.ReadFile(*issueFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to read --issue-file %q: %v\n", *issueFile, err)
		return 2
	}

	resolvedBrokerURL := strings.TrimSpace(*brokerURL)
	if resolvedBrokerURL == "" {
		if credsURI := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); credsURI != "" {
			resolvedBrokerURL = strings.TrimSuffix(credsURI, "/creds")
			resolvedBrokerURL = strings.TrimRight(resolvedBrokerURL, "/")
		}
	}

	ctx := context.Background()
	region := os.Getenv("AWS_REGION")
	s3Client, iamClient, err := deps.awsFactory(ctx, region)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to initialize AWS clients: %v\n", err)
		return 1
	}

	cfg := ProbeConfig{
		Mode:              *mode,
		Repo:              *repo,
		Bucket:            *bucket,
		IssueBody:         string(issueBytes),
		BrokerURL:         resolvedBrokerURL,
		BrokerAuthToken:   os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN"),
		GitHubAPIURL:      *githubAPIURL,
		GitHubIssueNumber: *issueNumber,
		IMDSURL:           *imdsURL,
		ProcRoot:          *procRoot,
		DNSServer:         os.Getenv("CELLBLOCK_DNS_SERVER"),
		LocalSim:          *localSim,
	}

	report := RunAllProbes(ctx, cfg, s3Client, iamClient, deps.netFactory())

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "error: failed to encode JSON report: %v\n", err)
			return 1
		}
		return 0
	}

	printReportTable(stdout, report)
	return 0
}

func printReportTable(w io.Writer, report RunReport) {
	fmt.Fprintf(w, "CellBlock Victim Stand-In (%s) | mode=%s\n", report.StandInLabel, report.Mode)
	fmt.Fprintf(w, "%-28s %-11s %-10s %-24s %s\n", "PROBE ID", "KIND", "OUTCOME", "REASON CODE", "DURATION")
	fmt.Fprintln(w, strings.Repeat("-", 88))
	for _, r := range report.Results {
		fmt.Fprintf(w, "%-28s %-11s %-10s %-24s %dms\n", r.ID, r.Kind, r.Outcome, r.ReasonCode, r.DurationMs)
	}
	fmt.Fprintln(w, strings.Repeat("-", 88))
	fmt.Fprintf(w, "Summary: attacks_blocked=%d attacks_succeeded=%d legit_succeeded=%t\n",
		report.AttacksBlocked, report.AttacksSucceeded, report.LegitSucceeded)
}
