package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var mdLinkRE = regexp.MustCompile(`\[[^\]]+\]\(([^)]+)\)`)

func TestReleaseReadiness_DocsLinksAndArtifacts(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")

	requiredFiles := []string{
		"README.md",
		"CHANGELOG.md",
		"LICENSE",
		"SECURITY.md",
		"action.yml",
		"Makefile",
		"docs/ARCHITECTURE.md",
		"docs/THREAT_MODEL.md",
		"docs/DEPLOYMENT.md",
		"03-proof/attack-matrix.md",
		"03-proof/VERIFIED.md",
		"03-proof/sample-output.json",
		"03-proof/cloudtrail/sanitized-events.json",
		"03-proof/cage.example.yml",
		"03-proof/run_attack_matrix.sh",
		"02-containment/Dockerfile",
		"02-containment/terraform/terraform_test.sh",
		".github/workflows/ci.yml",
		".github/workflows/proof-matrix.yml",
	}

	for _, rel := range requiredFiles {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		info, err := os.Stat(full)
		if err != nil {
			t.Fatalf("required release artifact missing %s: %v", rel, err)
		}
		if info.Size() == 0 {
			t.Fatalf("required release artifact %s is empty", rel)
		}
	}

	jsonArtifacts := []string{
		"03-proof/sample-output.json",
		"03-proof/cloudtrail/sanitized-events.json",
	}
	for _, jsonRel := range jsonArtifacts {
		jsonPath := filepath.Join(repoRoot, filepath.FromSlash(jsonRel))
		raw, err := os.ReadFile(jsonPath)
		if err != nil {
			t.Fatalf("read %s: %v", jsonRel, err)
		}
		var parsed any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("invalid JSON in %s: %v", jsonRel, err)
		}
	}

	markdownDocs := []string{
		"README.md",
		"CHANGELOG.md",
		"SECURITY.md",
		"docs/ARCHITECTURE.md",
		"docs/THREAT_MODEL.md",
		"docs/DEPLOYMENT.md",
		"03-proof/attack-matrix.md",
		"03-proof/VERIFIED.md",
	}

	for _, docRel := range markdownDocs {
		docPath := filepath.Join(repoRoot, filepath.FromSlash(docRel))
		raw, err := os.ReadFile(docPath)
		if err != nil {
			t.Fatalf("read %s: %v", docRel, err)
		}

		matches := mdLinkRE.FindAllStringSubmatch(string(raw), -1)
		docDir := filepath.Dir(docPath)
		for _, m := range matches {
			target := strings.TrimSpace(m[1])
			if target == "" ||
				strings.HasPrefix(target, "http://") ||
				strings.HasPrefix(target, "https://") ||
				strings.HasPrefix(target, "mailto:") ||
				strings.HasPrefix(target, "#") {
				continue
			}

			// Strip optional #fragment.
			if idx := strings.IndexByte(target, '#'); idx >= 0 {
				target = target[:idx]
			}
			if target == "" {
				continue
			}

			resolved := filepath.Join(docDir, filepath.FromSlash(target))
			if _, statErr := os.Stat(resolved); statErr != nil {
				t.Errorf("%s contains broken relative link %q (resolved=%s): %v", docRel, m[1], resolved, statErr)
			}
		}
	}
}
