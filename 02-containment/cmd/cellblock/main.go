package main

import (
	"fmt"
	"io"
	"os"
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
	case "compile-policy":
		return runCompilePolicy(rest, stdout, stderr)
	case "launch", "broker", "verify-matrix":
		return runStubSubcommand(subcmd, rest, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n", subcmd)
		printUsage(stderr)
		return 2
	}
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
	fmt.Fprintln(w, "  launch          Launch a contained workload")
	fmt.Fprintln(w, "  broker          Start the credential and API broker")
	fmt.Fprintln(w, "  compile-policy  Compile containment policy into eBPF/sandbox rules")
	fmt.Fprintln(w, "  verify-matrix   Run containment verification matrix")
	fmt.Fprintln(w, "  version         Print cellblock version")
}
