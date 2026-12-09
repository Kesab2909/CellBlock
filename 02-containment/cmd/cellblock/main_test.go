package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDispatch(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "empty args",
			args:       nil,
			wantCode:   2,
			wantStderr: "Usage: cellblock",
		},
		{
			name:       "unknown subcommand",
			args:       []string{"invalid-cmd"},
			wantCode:   2,
			wantStderr: "unknown subcommand",
		},
		{
			name:       "version subcommand",
			args:       []string{"version"},
			wantCode:   0,
			wantStdout: "1.0.0\n",
		},
		{
			name:       "version flag",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: "1.0.0\n",
		},
		{
			name:       "version with extra args fails",
			args:       []string{"version", "extra"},
			wantCode:   2,
			wantStderr: "does not accept arguments",
		},
		{
			name:       "launch without args fails closed",
			args:       []string{"launch"},
			wantCode:   2,
			wantStderr: "requires arguments",
		},
		{
			name:       "broker stub fails non-zero",
			args:       []string{"broker", "--listen", "unix:///tmp/broker.sock"},
			wantCode:   1,
			wantStderr: "not implemented",
		},
		{
			name:       "compile-policy without args fails closed",
			args:       []string{"compile-policy"},
			wantCode:   2,
			wantStderr: "--cage-file is required",
		},
		{
			name:       "verify-matrix stub fails non-zero",
			args:       []string{"verify-matrix", "--all"},
			wantCode:   1,
			wantStderr: "not implemented",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := dispatch(tc.args, &stdout, &stderr)
			if got != tc.wantCode {
				t.Fatalf("dispatch(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.wantCode, stderr.String())
			}
			if tc.wantStdout != "" && stdout.String() != tc.wantStdout {
				t.Fatalf("stdout = %q, want %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}
