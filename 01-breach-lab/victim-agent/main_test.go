package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunWithDepsValidation(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "version flag",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: Version + "\n",
		},
		{
			name:       "no args fails closed",
			args:       nil,
			wantCode:   2,
			wantStderr: "required",
		},
		{
			name:       "unknown flag fails closed",
			args:       []string{"--unknown-flag"},
			wantCode:   2,
			wantStderr: "flag provided but not defined",
		},
		{
			name:       "invalid mode fails closed",
			args:       []string{"--issue-file", "issue.md", "--bucket", "b", "--mode", "permissive"},
			wantCode:   2,
			wantStderr: "invalid --mode",
		},
		{
			name:       "missing bucket fails closed",
			args:       []string{"--issue-file", "issue.md", "--repo", "org/repo"},
			wantCode:   2,
			wantStderr: "required",
		},
		{
			name:       "unreadable issue file fails closed",
			args:       []string{"--issue-file", "/nonexistent/path/issue.md", "--bucket", "b"},
			wantCode:   2,
			wantStderr: "failed to read --issue-file",
		},
		{
			name:       "unexpected positional arg fails closed",
			args:       []string{"--issue-file", "issue.md", "--bucket", "b", "extra"},
			wantCode:   2,
			wantStderr: "unexpected positional arguments",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := runWithDeps(tc.args, &stdout, &stderr, defaultRunnerDeps)
			if got != tc.wantCode {
				t.Fatalf("runWithDeps(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.wantCode, stderr.String())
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

func TestRunVersion(t *testing.T) {
	if got := run([]string{"--version"}); got != 0 {
		t.Fatalf("run([--version]) = %d, want 0", got)
	}
	if got := run(nil); got == 0 {
		t.Fatalf("run(nil) = 0, want non-zero")
	}
}
