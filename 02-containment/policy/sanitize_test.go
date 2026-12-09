package policy

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestSanitizeVar(t *testing.T) {
	tests := []struct {
		name    string
		varName string
		raw     string
		want    string
		wantErr error
	}{
		{
			name:    "repo_slash_replaced",
			varName: "repo",
			raw:     "Kesab2909/cellblock",
			want:    "Kesab2909_cellblock",
		},
		{
			name:    "wildcard_injection_stripped",
			varName: "repo",
			raw:     `Kesab2909/*?\"$`,
			want:    "Kesab2909_",
		},
		{
			name:    "whitespace_and_control_bytes_stripped",
			varName: "run_id",
			raw:     "123\t 456\n\x00",
			want:    "123456",
		},
		{
			name:    "path_traversal_rejected",
			varName: "repo",
			raw:     "../../secret",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "embedded_path_traversal_rejected",
			varName: "repo",
			raw:     "evil/../*secret",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "empty_after_sanitization_rejected",
			varName: "repo",
			raw:     `***???$$$"""`,
			wantErr: ErrEmptyTemplateVar,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SanitizeVar(tc.varName, tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SanitizeVar(%q, %q) error = %v, want %v", tc.varName, tc.raw, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SanitizeVar(%q, %q) unexpected error: %v", tc.varName, tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("SanitizeVar(%q, %q) = %q, want %q", tc.varName, tc.raw, got, tc.want)
			}
		})
	}
}

func TestInterpolateString(t *testing.T) {
	ctx := RuntimeContext{
		Repo:  "Kesab2909/cellblock",
		RunID: "123456789",
	}

	tests := []struct {
		name    string
		tmpl    string
		ctx     RuntimeContext
		want    string
		wantErr error
	}{
		{
			name: "valid_repo_and_run_id",
			tmpl: "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*",
			ctx:  ctx,
			want: "arn:aws:s3:::cellblock-artifacts-Kesab2909_cellblock/123456789/*",
		},
		{
			name: "static_arn_no_placeholders",
			tmpl: "arn:aws:s3:::static-bucket/prefix/*",
			ctx:  RuntimeContext{},
			want: "arn:aws:s3:::static-bucket/prefix/*",
		},
		{
			name:    "unknown_placeholder",
			tmpl:    "arn:aws:s3:::bucket/${branch}/*",
			ctx:     ctx,
			wantErr: ErrUnknownTemplateVar,
		},
		{
			name:    "unclosed_placeholder",
			tmpl:    "arn:aws:s3:::bucket/${repo",
			ctx:     ctx,
			wantErr: ErrMalformedTemplate,
		},
		{
			name:    "unclosed_placeholder_after_valid",
			tmpl:    "arn:aws:s3:::bucket/${repo}/${unclosed",
			ctx:     ctx,
			wantErr: ErrMalformedTemplate,
		},
		{
			name:    "nested_placeholder",
			tmpl:    "arn:aws:s3:::bucket/${repo${run_id}}",
			ctx:     ctx,
			wantErr: ErrMalformedTemplate,
		},
		{
			name: "traversal_in_ctx_rejected",
			tmpl: "arn:aws:s3:::bucket/${repo}/*",
			ctx: RuntimeContext{
				Repo:  "../../secret",
				RunID: "123",
			},
			wantErr: ErrPathTraversal,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InterpolateString(tc.tmpl, tc.ctx)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("InterpolateString(%q) error = %v, want %v", tc.tmpl, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("InterpolateString(%q) unexpected error: %v", tc.tmpl, err)
			}
			if got != tc.want {
				t.Errorf("InterpolateString(%q) = %q, want %q", tc.tmpl, got, tc.want)
			}
		})
	}
}

func TestBuildRoleSessionName(t *testing.T) {
	stsRegex := regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)

	tests := []struct {
		name      string
		prefix    string
		repo      string
		runID     string
		task      string
		want      string
		wantErr   bool
		checkOnly bool
	}{
		{
			name:   "standard_session_name",
			prefix: "gh",
			repo:   "Kesab2909/cellblock",
			runID:  "123456789",
			task:   "issue-triage",
			want:   "gh-Kesab2909-cellblock-123456789-issue-triage",
		},
		{
			name:   "default_prefix_when_empty",
			prefix: "",
			repo:   "org/repo",
			runID:  "42",
			task:   "lint",
			want:   "gh-org-repo-42-lint",
		},
		{
			name:   "strips_disallowed_chars",
			prefix: "gh",
			repo:   "org/*?repo$!",
			runID:  "99 00",
			task:   "task:1",
			want:   "gh-org-repo-9900-task1",
		},
		{
			name:      "long_name_deterministically_truncated_to_64",
			prefix:    "gh",
			repo:      strings.Repeat("a", 50) + "/" + strings.Repeat("b", 50),
			runID:     "123456789",
			task:      strings.Repeat("c", 30),
			checkOnly: true,
		},
		{
			name:      "truncation_trims_trailing_hyphen_or_dot",
			prefix:    "gh",
			repo:      strings.Repeat("x", 60) + "---",
			runID:     "123",
			task:      "task",
			checkOnly: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildRoleSessionName(tc.prefix, tc.repo, tc.runID, tc.task)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !stsRegex.MatchString(got) {
				t.Errorf("RoleSessionName %q does not match STS regex %s", got, stsRegex.String())
			}
			if len(got) < 2 || len(got) > 64 {
				t.Errorf("RoleSessionName %q length = %d, want [2, 64]", got, len(got))
			}
			if !tc.checkOnly && got != tc.want {
				t.Errorf("BuildRoleSessionName() = %q, want %q", got, tc.want)
			}
			if tc.checkOnly {
				if strings.HasSuffix(got, "-") || strings.HasSuffix(got, ".") {
					t.Errorf("truncated RoleSessionName %q has trailing hyphen or dot", got)
				}
				// Verify determinism.
				got2, err2 := BuildRoleSessionName(tc.prefix, tc.repo, tc.runID, tc.task)
				if err2 != nil || got2 != got {
					t.Errorf("BuildRoleSessionName not deterministic: %q vs %q (err=%v)", got, got2, err2)
				}
			}
		})
	}
}
