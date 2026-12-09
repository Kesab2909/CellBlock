package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCompactStatements_MergesIdenticalGroupsAndNormalizes(t *testing.T) {
	ctx := RuntimeContext{
		Repo:  "Kesab2909/cellblock",
		RunID: "123456789",
	}

	stmts := []PermissionStatement{
		{
			Effect:    "allow",
			Actions:   []string{"S3:PutObject", "s3:GetObject"},
			Resources: []string{"arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"},
			Conditions: map[string]map[string][]string{
				"StringEquals": {
					"s3:prefix": []string{"${run_id}/"},
				},
			},
		},
		{
			Effect:    "Allow",
			Actions:   []string{"s3:GetObject", "s3:DeleteObject"},
			Resources: []string{"arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"},
			Conditions: map[string]map[string][]string{
				"StringEquals": {
					"s3:prefix": []string{"${run_id}/"},
				},
			},
		},
		{
			Effect:    "Allow",
			Actions:   []string{"s3:ListBucket"},
			Resources: []string{"arn:aws:s3:::cellblock-artifacts-${repo}"},
		},
	}

	compacted, err := compactStatements(stmts, ctx)
	if err != nil {
		t.Fatalf("compactStatements() unexpected error: %v", err)
	}

	if len(compacted) != 2 {
		t.Fatalf("expected 2 compacted statements, got %d", len(compacted))
	}

	// Statement 0 should be the bucket ARN (lexicographically before ".../*").
	if compacted[0].Resource[0] != "arn:aws:s3:::cellblock-artifacts-Kesab2909_cellblock" {
		t.Errorf("stmt[0].Resource[0] = %q", compacted[0].Resource[0])
	}
	if len(compacted[0].Action) != 1 || compacted[0].Action[0] != "s3:ListBucket" {
		t.Errorf("stmt[0].Action = %v, want [s3:ListBucket]", compacted[0].Action)
	}

	// Statement 1 should have merged, deduplicated, sorted actions with lowercased service prefix.
	wantActions := []string{"s3:DeleteObject", "s3:GetObject", "s3:PutObject"}
	if len(compacted[1].Action) != len(wantActions) {
		t.Fatalf("stmt[1].Action = %v, want %v", compacted[1].Action, wantActions)
	}
	for i, a := range wantActions {
		if compacted[1].Action[i] != a {
			t.Errorf("stmt[1].Action[%d] = %q, want %q", i, compacted[1].Action[i], a)
		}
	}
	if got := compacted[1].Condition["StringEquals"]["s3:prefix"][0]; got != "123456789/" {
		t.Errorf("interpolated condition = %q, want 123456789/", got)
	}
}

func TestCompactStatements_RejectsInjectionInConditions(t *testing.T) {
	stmts := []PermissionStatement{
		{
			Effect:    "Allow",
			Actions:   []string{"s3:GetObject"},
			Resources: []string{"arn:aws:s3:::bucket/${run_id}/*"},
			Conditions: map[string]map[string][]string{
				"StringEquals": {
					"s3:prefix": []string{"${unknown_var}/"},
				},
			},
		},
	}

	_, err := compactStatements(stmts, RuntimeContext{Repo: "org/repo", RunID: "123"})
	if !errors.Is(err, ErrUnknownTemplateVar) {
		t.Fatalf("expected ErrUnknownTemplateVar for unknown var in Condition, got %v", err)
	}
}

func TestRenderCanonicalPolicy_DeterministicAndZeroWhitespace(t *testing.T) {
	stmts := []IAMStatement{
		{
			Effect:   "Allow",
			Action:   []string{"s3:GetObject", "s3:PutObject"},
			Resource: []string{"arn:aws:s3:::bucket/123/*"},
		},
	}

	rawJSON, sha, err := renderCanonicalPolicy(stmts)
	if err != nil {
		t.Fatalf("renderCanonicalPolicy() error: %v", err)
	}

	wantJSON := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::bucket/123/*"]}]}`
	if rawJSON != wantJSON {
		t.Errorf("rawJSON = %s, want %s", rawJSON, wantJSON)
	}
	if strings.ContainsAny(rawJSON, " \n\t\r") {
		t.Errorf("rawJSON contains whitespace: %q", rawJSON)
	}

	sum := sha256.Sum256([]byte(wantJSON))
	wantSHA := hex.EncodeToString(sum[:])
	if sha != wantSHA {
		t.Errorf("sha256 = %q, want %q", sha, wantSHA)
	}
}

func makeLargeSpec(fallbackProfile string) *CageSpec {
	var stmts []PermissionStatement
	for i := 0; i < 30; i++ {
		stmts = append(stmts, PermissionStatement{
			Effect:    "Allow",
			Actions:   []string{"s3:GetObject", "s3:PutObject"},
			Resources: []string{fmt.Sprintf("arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/shard-%02d/*", i)},
		})
	}
	return &CageSpec{
		Version: "1",
		Task: TaskSpec{
			Name:               "issue-triage",
			MaxDurationSeconds: 300,
			ScratchDir:         "/tmp/cellblock-work",
		},
		AWS: AWSSpec{
			Region:               "us-east-1",
			SessionNamePrefix:    "gh",
			FallbackScopeProfile: fallbackProfile,
			Permissions:          stmts,
		},
		Network: NetworkSpec{
			AllowDomains:       []string{"api.anthropic.com"},
			DNSRateLimitPerSec: 10,
		},
	}
}

func TestCompile_InlineUnderLimit(t *testing.T) {
	spec, err := ParseAndValidate([]byte(validMinimalYAML()))
	if err != nil {
		t.Fatalf("ParseAndValidate() error: %v", err)
	}
	ctx := RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "123456789"}

	compiled, err := Compile(spec, ctx, nil)
	if err != nil {
		t.Fatalf("Compile() unexpected error: %v", err)
	}
	if compiled.InlinePolicyJSON == "" {
		t.Fatal("expected non-empty InlinePolicyJSON")
	}
	if compiled.InlinePolicyBytes != len(compiled.InlinePolicyJSON) || compiled.InlinePolicyBytes > MaxSTSInlinePolicyBytes {
		t.Errorf("InlinePolicyBytes = %d, want <= %d", compiled.InlinePolicyBytes, MaxSTSInlinePolicyBytes)
	}
	if compiled.UsedFallbackARN != "" {
		t.Errorf("UsedFallbackARN = %q, want empty", compiled.UsedFallbackARN)
	}
	if compiled.RoleSessionName != "gh-Kesab2909-cellblock-123456789-issue-triage" {
		t.Errorf("RoleSessionName = %q", compiled.RoleSessionName)
	}
	if len(compiled.PolicySHA256) != 64 {
		t.Errorf("PolicySHA256 len = %d, want 64 hex chars", len(compiled.PolicySHA256))
	}
}

func TestCompile_OverLimitFailClosedAndFallback(t *testing.T) {
	ctx := RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "123456789"}

	t.Run("no_fallback_fails_with_ErrPolicyExceedsSTSLimit", func(t *testing.T) {
		spec := makeLargeSpec("")
		_, err := Compile(spec, ctx, nil)
		if !errors.Is(err, ErrPolicyExceedsSTSLimit) {
			t.Fatalf("expected ErrPolicyExceedsSTSLimit, got %v", err)
		}
	})

	t.Run("unregistered_profile_fails_with_ErrUnknownFallbackProfile", func(t *testing.T) {
		spec := makeLargeSpec("s3-prefix-rw")
		_, err := Compile(spec, ctx, map[string]string{})
		if !errors.Is(err, ErrUnknownFallbackProfile) {
			t.Fatalf("expected ErrUnknownFallbackProfile, got %v", err)
		}
	})

	t.Run("invalid_fallback_arn_fails_closed", func(t *testing.T) {
		spec := makeLargeSpec("s3-prefix-rw")
		reg := map[string]string{"s3-prefix-rw": "arn:aws:iam::123456789012:role/not-a-policy"}
		_, err := Compile(spec, ctx, reg)
		if !errors.Is(err, ErrInvalidFallbackARN) || !errors.Is(err, ErrUnknownFallbackProfile) {
			t.Fatalf("expected ErrInvalidFallbackARN + ErrUnknownFallbackProfile, got %v", err)
		}
	})

	t.Run("valid_fallback_arn_clears_inline_json_and_preserves_hash", func(t *testing.T) {
		spec := makeLargeSpec("s3-prefix-rw")
		wantARN := "arn:aws:iam::123456789012:policy/cellblock-scope-s3-prefix-rw"
		reg := map[string]string{"s3-prefix-rw": wantARN}

		compiled, err := Compile(spec, ctx, reg)
		if err != nil {
			t.Fatalf("Compile() unexpected error: %v", err)
		}
		if compiled.InlinePolicyJSON != "" {
			t.Errorf("expected InlinePolicyJSON to be empty when fallback ARN is used, got len=%d", len(compiled.InlinePolicyJSON))
		}
		if compiled.UsedFallbackARN != wantARN {
			t.Errorf("UsedFallbackARN = %q, want %q", compiled.UsedFallbackARN, wantARN)
		}
		if compiled.InlinePolicyBytes <= MaxSTSInlinePolicyBytes {
			t.Errorf("InlinePolicyBytes = %d, expected > %d", compiled.InlinePolicyBytes, MaxSTSInlinePolicyBytes)
		}
		if len(compiled.PolicySHA256) != 64 {
			t.Errorf("PolicySHA256 len = %d, want 64", len(compiled.PolicySHA256))
		}
	})
}

func TestLoadProfileRegistryFromEnv(t *testing.T) {
	t.Run("valid_json_and_override", func(t *testing.T) {
		t.Setenv("CELLBLOCK_SCOPE_PROFILES_JSON", `{"s3-prefix-rw":"arn:aws:iam::123456789012:policy/from-json"}`)
		t.Setenv("CELLBLOCK_PROFILE_S3_PREFIX_RW", "arn:aws:iam::123456789012:policy/override")
		t.Setenv("CELLBLOCK_PROFILE_READONLY_DESCRIBE", "arn:aws:iam::123456789012:policy/readonly")

		reg := LoadProfileRegistryFromEnv()
		if reg["s3-prefix-rw"] != "arn:aws:iam::123456789012:policy/override" {
			t.Errorf("s3-prefix-rw = %q, want override", reg["s3-prefix-rw"])
		}
		if reg["readonly-describe"] != "arn:aws:iam::123456789012:policy/readonly" {
			t.Errorf("readonly-describe = %q", reg["readonly-describe"])
		}
	})

	t.Run("malformed_json_does_not_panic", func(t *testing.T) {
		t.Setenv("CELLBLOCK_SCOPE_PROFILES_JSON", `{not-valid-json`)
		t.Setenv("CELLBLOCK_PROFILE_S3_PREFIX_RW", "arn:aws:iam::123456789012:policy/s3-rw")

		reg := LoadProfileRegistryFromEnv()
		if reg["s3-prefix-rw"] != "arn:aws:iam::123456789012:policy/s3-rw" {
			t.Errorf("expected explicit env var to still load when JSON is malformed, got %v", reg)
		}
	})
}

func makeSpecWithResourceLen(padLen int, fallbackProfile string) *CageSpec {
	return &CageSpec{
		Version: "1",
		Task: TaskSpec{
			Name:               "boundary-test",
			MaxDurationSeconds: 300,
			ScratchDir:         "/tmp/cellblock-work",
		},
		AWS: AWSSpec{
			Region:               "us-east-1",
			SessionNamePrefix:    "gh",
			FallbackScopeProfile: fallbackProfile,
			Permissions: []PermissionStatement{
				{
					Effect:    "Allow",
					Actions:   []string{"s3:GetObject"},
					Resources: []string{"arn:aws:s3:::cellblock-artifacts-" + strings.Repeat("a", padLen)},
				},
			},
		},
		Network: NetworkSpec{
			AllowDomains:       []string{"api.anthropic.com"},
			DNSRateLimitPerSec: 10,
		},
	}
}

func TestCompile_Exact2048And2049ByteBoundaries(t *testing.T) {
	ctx := RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "123456789"}

	// Measure base JSON size with padLen = 1 to calculate exact padding for 2048 and 2049 bytes.
	base, err := Compile(makeSpecWithResourceLen(1, ""), ctx, nil)
	if err != nil {
		t.Fatalf("base Compile() failed: %v", err)
	}
	padFor2048 := 1 + (MaxSTSInlinePolicyBytes - base.InlinePolicyBytes)
	padFor2049 := padFor2048 + 1

	t.Run("exact_2048_bytes_succeeds_inline", func(t *testing.T) {
		compiled, err := Compile(makeSpecWithResourceLen(padFor2048, ""), ctx, nil)
		if err != nil {
			t.Fatalf("Compile() at 2048 bytes unexpected error: %v", err)
		}
		if compiled.InlinePolicyBytes != MaxSTSInlinePolicyBytes {
			t.Errorf("InlinePolicyBytes = %d, want %d", compiled.InlinePolicyBytes, MaxSTSInlinePolicyBytes)
		}
		if len(compiled.InlinePolicyJSON) != MaxSTSInlinePolicyBytes {
			t.Errorf("len(InlinePolicyJSON) = %d, want %d", len(compiled.InlinePolicyJSON), MaxSTSInlinePolicyBytes)
		}
		if compiled.UsedFallbackARN != "" {
			t.Errorf("UsedFallbackARN = %q, want empty", compiled.UsedFallbackARN)
		}
	})

	t.Run("exact_2049_bytes_without_fallback_fails_closed", func(t *testing.T) {
		_, err := Compile(makeSpecWithResourceLen(padFor2049, ""), ctx, nil)
		if !errors.Is(err, ErrPolicyExceedsSTSLimit) {
			t.Fatalf("expected ErrPolicyExceedsSTSLimit at 2049 bytes, got %v", err)
		}
	})

	t.Run("exact_2049_bytes_with_fallback_uses_managed_arn", func(t *testing.T) {
		wantARN := "arn:aws:iam::123456789012:policy/cellblock-scope-s3-prefix-rw"
		reg := map[string]string{"s3-prefix-rw": wantARN}
		compiled, err := Compile(makeSpecWithResourceLen(padFor2049, "s3-prefix-rw"), ctx, reg)
		if err != nil {
			t.Fatalf("Compile() at 2049 bytes with fallback unexpected error: %v", err)
		}
		if compiled.InlinePolicyBytes != MaxSTSInlinePolicyBytes+1 {
			t.Errorf("InlinePolicyBytes = %d, want %d", compiled.InlinePolicyBytes, MaxSTSInlinePolicyBytes+1)
		}
		if compiled.InlinePolicyJSON != "" {
			t.Errorf("expected InlinePolicyJSON to be empty when fallback ARN is used")
		}
		if compiled.UsedFallbackARN != wantARN {
			t.Errorf("UsedFallbackARN = %q, want %q", compiled.UsedFallbackARN, wantARN)
		}
	})
}

func TestCompile_PermutationDeterminism(t *testing.T) {
	ctx := RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "987654321"}

	specA := &CageSpec{
		Version: "1",
		Task:    TaskSpec{Name: "triage", MaxDurationSeconds: 300, ScratchDir: "/tmp/cellblock-work"},
		AWS: AWSSpec{
			Region:            "us-east-1",
			SessionNamePrefix: "gh",
			Permissions: []PermissionStatement{
				{
					Effect:    "Allow",
					Actions:   []string{"s3:GetObject", "s3:PutObject"},
					Resources: []string{"arn:aws:s3:::bucket-a/${run_id}/*", "arn:aws:s3:::bucket-b/${run_id}/*"},
				},
				{
					Effect:    "Allow",
					Actions:   []string{"s3:ListBucket"},
					Resources: []string{"arn:aws:s3:::bucket-a"},
				},
			},
		},
		Network: NetworkSpec{AllowDomains: []string{"api.anthropic.com"}, DNSRateLimitPerSec: 10},
	}

	specB := &CageSpec{
		Version: "1",
		Task:    TaskSpec{Name: "triage", MaxDurationSeconds: 300, ScratchDir: "/tmp/cellblock-work"},
		AWS: AWSSpec{
			Region:            "us-east-1",
			SessionNamePrefix: "gh",
			Permissions: []PermissionStatement{
				{
					Effect:    "Allow",
					Actions:   []string{"s3:ListBucket"},
					Resources: []string{"arn:aws:s3:::bucket-a"},
				},
				{
					Effect:    "allow",
					Actions:   []string{"s3:PutObject", "s3:GetObject"},
					Resources: []string{"arn:aws:s3:::bucket-b/${run_id}/*", "arn:aws:s3:::bucket-a/${run_id}/*"},
				},
			},
		},
		Network: NetworkSpec{AllowDomains: []string{"api.anthropic.com"}, DNSRateLimitPerSec: 10},
	}

	compiledA, err := Compile(specA, ctx, nil)
	if err != nil {
		t.Fatalf("Compile(specA) error: %v", err)
	}
	compiledB, err := Compile(specB, ctx, nil)
	if err != nil {
		t.Fatalf("Compile(specB) error: %v", err)
	}

	if compiledA.InlinePolicyJSON != compiledB.InlinePolicyJSON {
		t.Errorf("JSON mismatch:\nA: %s\nB: %s", compiledA.InlinePolicyJSON, compiledB.InlinePolicyJSON)
	}
	if compiledA.PolicySHA256 != compiledB.PolicySHA256 {
		t.Errorf("PolicySHA256 mismatch: %s vs %s", compiledA.PolicySHA256, compiledB.PolicySHA256)
	}
}

func TestCompile_AdversarialRuntimeContext(t *testing.T) {
	spec, err := ParseAndValidate([]byte(validMinimalYAML()))
	if err != nil {
		t.Fatalf("ParseAndValidate() error: %v", err)
	}

	tests := []struct {
		name    string
		ctx     RuntimeContext
		wantErr error
	}{
		{
			name: "wildcard_injection_in_repo_sanitized",
			ctx:  RuntimeContext{Repo: `attacker/*?"$\`, RunID: "12345; rm -rf /"},
		},
		{
			name:    "path_traversal_in_repo_rejected",
			ctx:     RuntimeContext{Repo: "../../secret", RunID: "123"},
			wantErr: ErrPathTraversal,
		},
		{
			name:    "empty_after_sanitization_rejected",
			ctx:     RuntimeContext{Repo: `***???$$$`, RunID: "123"},
			wantErr: ErrEmptyTemplateVar,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			compiled, err := Compile(spec, tc.ctx, nil)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Compile() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Compile() unexpected error: %v", err)
			}
			// Ensure no injected wildcard/quote/backslash/semicolon/traversal survives in JSON.
			for _, bad := range []string{`?`, `"$`, `\`, `;`, `..`} {
				if strings.Contains(compiled.InlinePolicyJSON, bad) {
					t.Errorf("compiled JSON contains forbidden sequence %q: %s", bad, compiled.InlinePolicyJSON)
				}
			}
		})
	}
}

func TestCompile_RejectsMalformedFallbackARNs(t *testing.T) {
	ctx := RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "123456789"}
	spec := makeLargeSpec("s3-prefix-rw")

	badARNs := []struct {
		name string
		arn  string
	}{
		{"wildcard_policy_arn", "arn:aws:iam::123456789012:policy/*"},
		{"role_arn", "arn:aws:iam::123456789012:role/Admin"},
		{"non_iam_arn", "arn:aws:s3:::my-bucket/policy"},
		{"empty_string", ""},
		{"whitespace_only", "   "},
	}

	for _, tc := range badARNs {
		t.Run(tc.name, func(t *testing.T) {
			reg := map[string]string{"s3-prefix-rw": tc.arn}
			_, err := Compile(spec, ctx, reg)
			if !errors.Is(err, ErrInvalidFallbackARN) {
				t.Fatalf("expected ErrInvalidFallbackARN for %q, got %v", tc.arn, err)
			}
		})
	}
}

func TestCompile_EndToEndFromYAML(t *testing.T) {
	yml := `version: "1"
task:
  name: "issue-triage"
  max_duration_seconds: 300
  scratch_dir: "/tmp/cellblock-work"
aws:
  region: "us-east-1"
  session_name_prefix: "gh"
  fallback_scope_profile: "s3-prefix-rw"
  permissions:
    - effect: "Allow"
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"
      conditions:
        StringEquals:
          "s3:prefix":
            - "${run_id}/"
network:
  allow_domains:
    - "api.anthropic.com"
    - "s3.us-east-1.amazonaws.com"
  dns_rate_limit_per_sec: 10
  block_ipv6: true
github:
  allow_comment: false
  redact_secrets: true
`
	spec, err := ParseAndValidate([]byte(yml))
	if err != nil {
		t.Fatalf("ParseAndValidate() error: %v", err)
	}

	compiled, err := Compile(spec, RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "555123"}, nil)
	if err != nil {
		t.Fatalf("Compile() error: %v", err)
	}

	var doc IAMPolicyDocument
	if err := json.Unmarshal([]byte(compiled.InlinePolicyJSON), &doc); err != nil {
		t.Fatalf("json.Unmarshal(InlinePolicyJSON) error: %v", err)
	}
	if doc.Version != "2012-10-17" {
		t.Errorf("doc.Version = %q, want 2012-10-17", doc.Version)
	}
	if len(doc.Statement) != 1 {
		t.Fatalf("len(doc.Statement) = %d, want 1", len(doc.Statement))
	}
	if doc.Statement[0].Resource[0] != "arn:aws:s3:::cellblock-artifacts-Kesab2909_cellblock/555123/*" {
		t.Errorf("Resource[0] = %q", doc.Statement[0].Resource[0])
	}
}

func TestCompile_DefensiveValidationErrors(t *testing.T) {
	ctx := RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "123"}

	if _, err := Compile(nil, ctx, nil); err == nil {
		t.Fatal("expected Compile(nil) to fail closed")
	}

	badSpec := makeSpecWithResourceLen(1, "")
	badSpec.Version = "2"
	if _, err := Compile(badSpec, ctx, nil); err == nil {
		t.Fatal("expected Compile with invalid version to fail closed")
	}

	if _, err := compactStatements(nil, ctx); err == nil {
		t.Fatal("expected compactStatements(nil) to fail closed")
	}

	if _, err := normalizeIAMAction("invalid"); err == nil {
		t.Fatal("expected normalizeIAMAction(invalid) to fail closed")
	}
}
