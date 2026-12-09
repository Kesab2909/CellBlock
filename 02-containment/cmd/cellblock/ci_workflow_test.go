package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type workflowDoc struct {
	Name        string                 `yaml:"name"`
	Permissions map[string]string      `yaml:"permissions"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	Name        string            `yaml:"name"`
	RunsOn      string            `yaml:"runs-on"`
	Permissions map[string]string `yaml:"permissions"`
	Steps       []workflowStep    `yaml:"steps"`
}

type workflowStep struct {
	Name string         `yaml:"name"`
	Uses string         `yaml:"uses"`
	With map[string]any `yaml:"with"`
	Run  string         `yaml:"run"`
}

var shaPinnedActionRE = regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)

func TestGitHubWorkflows_EnforceZeroTrustHardening(t *testing.T) {
	workflowsDir := filepath.Join("..", "..", "..", ".github", "workflows")
	requiredWorkflows := []string{"ci.yml", "proof-matrix.yml"}

	for _, wfName := range requiredWorkflows {
		t.Run(wfName, func(t *testing.T) {
			path := filepath.Join(workflowsDir, wfName)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read workflow %s: %v", path, err)
			}

			// Verify raw YAML does not contain dangerous write permissions anywhere.
			rawStr := string(raw)
			forbiddenPerms := []string{"contents: write", "write-all"}
			if wfName == "ci.yml" {
				forbiddenPerms = append(forbiddenPerms, "id-token: write")
			}
			for _, forbidden := range forbiddenPerms {
				if strings.Contains(rawStr, forbidden) {
					t.Fatalf("%s contains forbidden permission %q", wfName, forbidden)
				}
			}

			var doc workflowDoc
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("unmarshal %s: %v", wfName, err)
			}

			// Top-level permissions must be explicitly present and empty ({}).
			if doc.Permissions == nil || len(doc.Permissions) != 0 {
				t.Fatalf("%s must define top-level `permissions: {}` (got %#v)", wfName, doc.Permissions)
			}

			if len(doc.Jobs) == 0 {
				t.Fatalf("%s must define at least one job", wfName)
			}

			for jobID, job := range doc.Jobs {
				for scope, level := range job.Permissions {
					if level == "write" && !(wfName == "proof-matrix.yml" && scope == "id-token") {
						t.Fatalf("%s job %q grants write permission %s: %s", wfName, jobID, scope, level)
					}
				}

				checkoutCount := 0
				for idx, step := range job.Steps {
					if wfName == "proof-matrix.yml" {
						assertSudoPreservesPath(t, wfName, step.Name, step.Run)
					}
					if step.Uses == "" {
						continue
					}
					usesRef := strings.TrimSpace(strings.SplitN(step.Uses, "#", 2)[0])
					if !shaPinnedActionRE.MatchString(usesRef) {
						t.Fatalf("%s job %q step %d (%q) uses non-SHA-pinned action %q", wfName, jobID, idx, step.Name, step.Uses)
					}

					if strings.HasPrefix(usesRef, "actions/checkout@") {
						checkoutCount++
						val, ok := step.With["persist-credentials"]
						if !ok {
							t.Fatalf("%s job %q checkout step %d missing persist-credentials: false", wfName, jobID, idx)
						}
						b, isBool := val.(bool)
						if !isBool || b {
							t.Fatalf("%s job %q checkout step %d must set persist-credentials: false (got %#v)", wfName, jobID, idx, val)
						}
					}
				}
				if checkoutCount == 0 {
					t.Fatalf("%s job %q must include an actions/checkout step", wfName, jobID)
				}
			}
		})
	}
}

type compositeActionDoc struct {
	Name   string         `yaml:"name"`
	Inputs map[string]any `yaml:"inputs"`
	Runs   struct {
		Using string         `yaml:"using"`
		Steps []workflowStep `yaml:"steps"`
	} `yaml:"runs"`
}

func TestGitHubAction_CompositeHardening(t *testing.T) {
	actionPath := filepath.Join("..", "..", "..", "action.yml")
	raw, err := os.ReadFile(actionPath)
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var doc compositeActionDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal action.yml: %v", err)
	}
	if doc.Runs.Using != "composite" {
		t.Fatalf("expected runs.using=composite, got %q", doc.Runs.Using)
	}
	reqEBPF, ok := doc.Inputs["require-ebpf"].(map[string]any)
	if !ok {
		t.Fatalf("action.yml missing inputs.require-ebpf map")
	}
	if defVal, ok := reqEBPF["default"].(string); !ok || defVal != "false" {
		t.Fatalf("action.yml inputs.require-ebpf.default = %#v, want \"false\"", reqEBPF["default"])
	}
	if len(doc.Runs.Steps) == 0 {
		t.Fatal("action.yml must define at least one step")
	}
	for idx, step := range doc.Runs.Steps {
		if strings.Contains(step.Run, "${{ inputs.") || strings.Contains(step.Run, "${{inputs.") {
			t.Fatalf("action.yml step %d (%q) interpolates ${{ inputs.* }} directly in run: (use env: instead)", idx, step.Name)
		}
		assertSudoPreservesPath(t, "action.yml", step.Name, step.Run)
		if step.Uses == "" {
			continue
		}
		usesRef := strings.TrimSpace(strings.SplitN(step.Uses, "#", 2)[0])
		if !shaPinnedActionRE.MatchString(usesRef) {
			t.Fatalf("action.yml step %d (%q) uses unpinned action %q", idx, step.Name, step.Uses)
		}
	}
}

func assertSudoPreservesPath(t *testing.T, file, stepName, script string) {
	t.Helper()
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "sudo ") {
			continue
		}
		if !strings.Contains(trimmed, `env "PATH=$PATH"`) {
			t.Fatalf("%s step %q invokes sudo without preserving PATH via `env \"PATH=$PATH\"`: %s", file, stepName, trimmed)
		}
	}
}
