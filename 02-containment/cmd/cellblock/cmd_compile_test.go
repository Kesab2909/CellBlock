package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempCageFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cage.yml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp cage.yml: %v", err)
	}
	return path
}

func validCageFixture() string {
	return `version: "1"
task:
  name: "issue-triage"
  max_duration_seconds: 300
  scratch_dir: "/tmp/cellblock-work"
aws:
  region: "us-east-1"
  session_name_prefix: "gh"
  permissions:
    - effect: "Allow"
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"
network:
  allow_domains:
    - "api.anthropic.com"
    - "s3.us-east-1.amazonaws.com"
  dns_rate_limit_per_sec: 10
`
}

func oversizedCageFixture(fallbackProfile string) string {
	var b strings.Builder
	b.WriteString(`version: "1"
task:
  name: "oversized-task"
aws:
  region: "us-east-1"
`)
	if fallbackProfile != "" {
		b.WriteString(fmt.Sprintf("  fallback_scope_profile: %q\n", fallbackProfile))
	}
	b.WriteString("  permissions:\n")
	for i := 0; i < 30; i++ {
		b.WriteString(fmt.Sprintf(`    - effect: "Allow"
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/shard-%02d/*"
`, i))
	}
	b.WriteString(`network:
  allow_domains:
    - "api.anthropic.com"
`)
	return b.String()
}

func TestRunCompilePolicy_FlagValidation(t *testing.T) {
	t.Run("missing_cage_file_returns_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCompilePolicy(nil, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "--cage-file is required") {
			t.Errorf("expected --cage-file required message, got %q", stderr.String())
		}
	})

	t.Run("unknown_flag_returns_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCompilePolicy([]string{"--bogus-flag"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
	})

	t.Run("trailing_positional_arg_returns_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCompilePolicy([]string{"--cage-file", "cage.yml", "extra"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
	})
}

func TestRunCompilePolicy_ValidOutputModes(t *testing.T) {
	path := writeTempCageFile(t, validCageFixture())

	t.Run("human_readable_summary", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCompilePolicy([]string{
			"--cage-file", path,
			"--repo", "Kesab2909/cellblock",
			"--run-id", "123456789",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}

		out := stdout.String()
		if !strings.Contains(out, "RoleSessionName: gh-Kesab2909-cellblock-123456789-issue-triage") {
			t.Errorf("missing RoleSessionName in output:\n%s", out)
		}
		if !strings.Contains(out, "/ 2048 bytes") {
			t.Errorf("missing byte budget in output:\n%s", out)
		}
		if !strings.Contains(out, "PolicySHA256:") {
			t.Errorf("missing PolicySHA256 in output:\n%s", out)
		}
	})

	t.Run("json_mode_with_env_defaults", func(t *testing.T) {
		t.Setenv("GITHUB_REPOSITORY", "Kesab2909/cellblock")
		t.Setenv("GITHUB_RUN_ID", "998877")

		var stdout, stderr bytes.Buffer
		code := runCompilePolicy([]string{"--cage-file", path, "--json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}

		var payload compilePolicyOutput
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("json.Unmarshal failed: %v\nraw:\n%s", err, stdout.String())
		}
		if payload.RoleSessionName != "gh-Kesab2909-cellblock-998877-issue-triage" {
			t.Errorf("RoleSessionName = %q", payload.RoleSessionName)
		}
		if payload.MaxSTSBytes != 2048 {
			t.Errorf("MaxSTSBytes = %d, want 2048", payload.MaxSTSBytes)
		}
		if payload.InlinePolicyBytes <= 0 || payload.InlinePolicyBytes > 2048 {
			t.Errorf("InlinePolicyBytes = %d, want (0, 2048]", payload.InlinePolicyBytes)
		}
		if len(payload.PolicySHA256) != 64 {
			t.Errorf("PolicySHA256 len = %d, want 64", len(payload.PolicySHA256))
		}
		if len(payload.AllowDomains) != 2 || payload.DNSRateLimitPerSec != 10 {
			t.Errorf("unexpected network metadata: domains=%v rate=%d", payload.AllowDomains, payload.DNSRateLimitPerSec)
		}
	})
}

func TestRunCompilePolicy_OversizedAndFallback(t *testing.T) {
	t.Run("oversized_without_fallback_returns_1", func(t *testing.T) {
		path := writeTempCageFile(t, oversizedCageFixture(""))
		var stdout, stderr bytes.Buffer
		code := runCompilePolicy([]string{"--cage-file", path}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "exceeds") {
			t.Errorf("expected 'exceeds' in stderr, got %q", stderr.String())
		}
	})

	t.Run("oversized_with_env_fallback_profile_returns_0", func(t *testing.T) {
		wantARN := "arn:aws:iam::123456789012:policy/cellblock-scope-s3-prefix-rw"
		t.Setenv("CELLBLOCK_PROFILE_S3_PREFIX_RW", wantARN)

		path := writeTempCageFile(t, oversizedCageFixture("s3-prefix-rw"))
		var stdout, stderr bytes.Buffer
		code := runCompilePolicy([]string{"--cage-file", path, "--json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}

		var payload compilePolicyOutput
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		if payload.UsedFallbackARN != wantARN {
			t.Errorf("UsedFallbackARN = %q, want %q", payload.UsedFallbackARN, wantARN)
		}
		if payload.InlinePolicyJSON != "" {
			t.Errorf("expected empty InlinePolicyJSON when fallback ARN is used")
		}
	})
}
