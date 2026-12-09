package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validMinimalYAML() string {
	return `version: "1"
task:
  name: "issue-triage"
aws:
  region: "us-east-1"
  permissions:
    - effect: "allow"
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"
network:
  allow_domains:
    - "API.Anthropic.COM"
    - "s3.us-east-1.amazonaws.com"
`
}

func TestParseAndValidate_ValidWithDefaults(t *testing.T) {
	spec, err := ParseAndValidate([]byte(validMinimalYAML()))
	if err != nil {
		t.Fatalf("expected valid YAML to parse, got error: %v", err)
	}

	if spec.Version != "1" {
		t.Errorf("Version = %q, want %q", spec.Version, "1")
	}
	if spec.Task.Name != "issue-triage" {
		t.Errorf("Task.Name = %q, want %q", spec.Task.Name, "issue-triage")
	}
	if spec.Task.MaxDurationSeconds != 900 {
		t.Errorf("Task.MaxDurationSeconds = %d, want 900", spec.Task.MaxDurationSeconds)
	}
	if spec.Task.ScratchDir != "/tmp/cellblock-work" {
		t.Errorf("Task.ScratchDir = %q, want %q", spec.Task.ScratchDir, "/tmp/cellblock-work")
	}
	if spec.AWS.SessionNamePrefix != "gh" {
		t.Errorf("AWS.SessionNamePrefix = %q, want %q", spec.AWS.SessionNamePrefix, "gh")
	}
	if spec.AWS.Permissions[0].Effect != "Allow" {
		t.Errorf("AWS.Permissions[0].Effect = %q, want %q", spec.AWS.Permissions[0].Effect, "Allow")
	}
	if spec.Network.DNSRateLimitPerSec != 10 {
		t.Errorf("Network.DNSRateLimitPerSec = %d, want 10", spec.Network.DNSRateLimitPerSec)
	}
	if spec.Network.AllowDomains[0] != "api.anthropic.com" {
		t.Errorf("AllowDomains[0] = %q, want normalized %q", spec.Network.AllowDomains[0], "api.anthropic.com")
	}
	if !spec.IsIPv6Blocked() {
		t.Errorf("IsIPv6Blocked() = false, want true by default")
	}
	if !spec.ShouldRedactSecrets() {
		t.Errorf("ShouldRedactSecrets() = false, want true by default")
	}
}

func TestParseAndValidate_FullExplicitSpec(t *testing.T) {
	yml := `version: "1"
task:
  name: "pr-review"
  max_duration_seconds: 300
  scratch_dir: "/var/tmp/cb-work"
aws:
  region: "us-gov-west-1"
  session_name_prefix: "cb"
  fallback_scope_profile: "s3-prefix-rw"
  permissions:
    - effect: "Allow"
      actions:
        - "s3:GetObject"
      resources:
        - "arn:aws:s3:::bucket/${repo}/${run_id}/*"
      conditions:
        StringEquals:
          "s3:prefix":
            - "${run_id}/"
network:
  allow_domains:
    - "api.anthropic.com"
  dns_rate_limit_per_sec: 25
  block_ipv6: false
github:
  allow_comment: true
  redact_secrets: true
`
	spec, err := ParseAndValidate([]byte(yml))
	if err != nil {
		t.Fatalf("expected valid full YAML to parse, got error: %v", err)
	}
	if spec.Task.MaxDurationSeconds != 300 {
		t.Errorf("MaxDurationSeconds = %d, want 300", spec.Task.MaxDurationSeconds)
	}
	if spec.Task.ScratchDir != "/var/tmp/cb-work" {
		t.Errorf("ScratchDir = %q, want /var/tmp/cb-work", spec.Task.ScratchDir)
	}
	if spec.IsIPv6Blocked() {
		t.Errorf("IsIPv6Blocked() = true, want false when explicitly set")
	}
	if !spec.GitHub.AllowComment || !spec.ShouldRedactSecrets() {
		t.Errorf("expected AllowComment=true and ShouldRedactSecrets=true")
	}
}

func TestParseAndValidate_RejectsUnknownField(t *testing.T) {
	yml := strings.Replace(validMinimalYAML(), "allow_domains:", "allow_domain:", 1)
	if _, err := ParseAndValidate([]byte(yml)); err == nil {
		t.Fatal("expected unknown field 'allow_domain' to fail closed, but got nil")
	}
}

func TestParseAndValidate_RejectsMultiDocumentYAML(t *testing.T) {
	yml := validMinimalYAML() + "\n---\nversion: \"1\"\n"
	if _, err := ParseAndValidate([]byte(yml)); err == nil {
		t.Fatal("expected multi-document YAML to fail closed, but got nil")
	}

	ymlEmptyTrailing := validMinimalYAML() + "\n---\n"
	if _, err := ParseAndValidate([]byte(ymlEmptyTrailing)); err == nil {
		t.Fatal("expected trailing empty YAML document to fail closed, but got nil")
	}
}

func TestParseAndValidate_RejectsOutOfBoundsDuration(t *testing.T) {
	tests := []struct {
		name     string
		duration string
	}{
		{"below_min", "30"},
		{"above_max", "901"},
		{"negative", "-10"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			yml := strings.Replace(validMinimalYAML(), "name: \"issue-triage\"", "name: \"issue-triage\"\n  max_duration_seconds: "+tc.duration, 1)
			if _, err := ParseAndValidate([]byte(yml)); err == nil {
				t.Fatalf("expected max_duration_seconds=%s to fail closed", tc.duration)
			}
		})
	}
}

func TestParseAndValidate_RejectsInvalidDomains(t *testing.T) {
	invalidDomains := []string{
		"*.amazonaws.com",
		"https://api.anthropic.com",
		"api.anthropic.com:443",
		"api.anthropic.com/v1/messages",
		"169.254.169.254",
		"127.0.0.1",
		"localhost",
		"api.anthropic.com.",
	}

	for _, dom := range invalidDomains {
		t.Run(dom, func(t *testing.T) {
			yml := strings.Replace(validMinimalYAML(), `"API.Anthropic.COM"`, `"`+dom+`"`, 1)
			if _, err := ParseAndValidate([]byte(yml)); err == nil {
				t.Fatalf("expected invalid domain %q to fail closed", dom)
			}
		})
	}
}

func TestParseAndValidate_RejectsUnsafeScratchDir(t *testing.T) {
	unsafePaths := []string{
		"/etc/cron.d",
		"/tmp/../etc",
		"/tmp",
		"/var/tmp",
		"/tmp/",
		"/usr/local/work",
		"/",
		"relative/path",
	}

	for _, p := range unsafePaths {
		t.Run(p, func(t *testing.T) {
			yml := strings.Replace(validMinimalYAML(), "name: \"issue-triage\"", "name: \"issue-triage\"\n  scratch_dir: \""+p+"\"", 1)
			if _, err := ParseAndValidate([]byte(yml)); err == nil {
				t.Fatalf("expected unsafe scratch_dir %q to fail closed", p)
			}
		})
	}

	t.Run("inside_github_workspace", func(t *testing.T) {
		t.Setenv("GITHUB_WORKSPACE", "/tmp/gh-workspace")
		yml := strings.Replace(validMinimalYAML(), "name: \"issue-triage\"", "name: \"issue-triage\"\n  scratch_dir: \"/tmp/gh-workspace/work\"", 1)
		if _, err := ParseAndValidate([]byte(yml)); err == nil {
			t.Fatal("expected scratch_dir inside GITHUB_WORKSPACE to fail closed")
		}
	})
}

func TestParseAndValidate_RejectsInvalidIAMStatements(t *testing.T) {
	t.Run("deny_effect", func(t *testing.T) {
		yml := strings.Replace(validMinimalYAML(), `effect: "allow"`, `effect: "Deny"`, 1)
		if _, err := ParseAndValidate([]byte(yml)); err == nil {
			t.Fatal("expected effect: Deny to fail closed")
		}
	})

	t.Run("malformed_action", func(t *testing.T) {
		yml := strings.Replace(validMinimalYAML(), `"s3:GetObject"`, `"s3"`, 1)
		if _, err := ParseAndValidate([]byte(yml)); err == nil {
			t.Fatal("expected malformed action 's3' to fail closed")
		}
	})

	t.Run("wildcard_resource", func(t *testing.T) {
		yml := strings.Replace(validMinimalYAML(), `"arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"`, `"*"`, 1)
		if _, err := ParseAndValidate([]byte(yml)); err == nil {
			t.Fatal("expected non-ARN resource '*' to fail closed")
		}
	})
}

func TestParseAndValidate_RejectsInsecureGitHubConfig(t *testing.T) {
	yml := validMinimalYAML() + `github:
  allow_comment: true
  redact_secrets: false
`
	if _, err := ParseAndValidate([]byte(yml)); err == nil {
		t.Fatal("expected allow_comment=true with redact_secrets=false to fail closed")
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cage.yml")
	if err := os.WriteFile(path, []byte(validMinimalYAML()), 0o600); err != nil {
		t.Fatalf("write temp cage.yml: %v", err)
	}

	spec, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile(%q) error = %v", path, err)
	}
	if spec.Task.Name != "issue-triage" {
		t.Errorf("Task.Name = %q, want %q", spec.Task.Name, "issue-triage")
	}

	if _, err := LoadFile(filepath.Join(dir, "missing.yml")); err == nil {
		t.Fatal("expected missing file to return error")
	}
}
