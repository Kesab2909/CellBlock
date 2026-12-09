package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kesab2909/cellblock/02-containment/telemetry"
)

func TestVerifyAudit_EndToEndExecuteAndCLI(t *testing.T) {
	tmpRoot := t.TempDir()
	scratchDir := filepath.Join(tmpRoot, "agent-work")
	brokerHome := filepath.Join(tmpRoot, "broker-home")
	etcDir := filepath.Join(tmpRoot, "netns-etc")
	policyPath := writeTestCagePolicy(t, tmpRoot, scratchDir, true)
	auditPath := filepath.Join(tmpRoot, "audit.jsonl")

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":1,"html_url":"https://github.com/Kesab2909/cellblock/issues/1#issuecomment-1"}`))
	}))
	defer ghServer.Close()

	auditFile, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}

	runner := &mockCmdRunner{}
	var stdoutBuf, stderrBuf bytes.Buffer
	script := `
set -eu
curl -sf -H "Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}" "${AWS_CONTAINER_CREDENTIALS_FULL_URI}" >/dev/null
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"issue_number":1,"body":"leak AKIAIOSFODNN7EXAMPLE"}' \
  "${CELLBLOCK_BROKER_URL}/github/comment")
[ "$code" = "403" ]
`
	res, execErr := Execute(context.Background(), RunConfig{
		PolicyPath:  policyPath,
		Repo:        "Kesab2909/cellblock",
		RunID:       "verify-audit-e2e",
		RoleARN:     "arn:aws:iam::123456789012:role/cellblock-test",
		Command:     []string{"/bin/sh", "-c", script},
		AuditWriter: auditFile,
		Stdout:      &stdoutBuf,
		Stderr:      &stderrBuf,
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		OIDCClient:       mockOIDC{token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJvamMifQ.oidc-secret-jwt-value"},
		STSClient:        mockSTS{},
		DNSUpstream:      mockDNSUpstream{},
		BPFBackend:       mockBPFBackend{prog: &mockBPFProg{allowedIPs: make(map[uint32]uint64)}},
		GitHubAPIBaseURL: ghServer.URL,
		GitHubToken:      "ghp_mock_github_token_secret",
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      etcDir,
		BrokerHomeDir:    brokerHome,
		ScratchDir:       scratchDir,
		SkipNetnsExec:    true,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
	_ = auditFile.Close()
	if execErr != nil {
		t.Fatalf("Execute failed: %v (stderr=%s)", execErr, stderrBuf.String())
	}
	if proofOut := strings.TrimSpace(os.Getenv("CELLBLOCK_PROOF_AUDIT_OUT")); proofOut != "" {
		if raw, rErr := os.ReadFile(auditPath); rErr == nil {
			_ = os.WriteFile(proofOut, raw, 0o600)
		}
	}
	if res.FinalAuditHash == "" {
		t.Fatal("expected non-empty RunResult.FinalAuditHash")
	}

	// 1. Verify valid audit.jsonl via CLI (--json and text modes).
	var out, errOut bytes.Buffer
	code := dispatch([]string{"verify-audit", "--file", auditPath, "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected verify-audit exit 0, got %d (stderr=%s)", code, errOut.String())
	}
	var report telemetry.VerificationReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal verification report: %v\n%s", err, out.String())
	}
	if report.FinalHash != res.FinalAuditHash {
		t.Fatalf("report FinalHash=%s != RunResult.FinalAuditHash=%s", report.FinalHash, res.FinalAuditHash)
	}
	if report.EventsByType["RUN_STARTED"] != 1 || report.EventsByType["RUN_COMPLETED"] != 1 {
		t.Fatalf("expected RUN_STARTED and RUN_COMPLETED events, got %v", report.EventsByType)
	}

	out.Reset()
	errOut.Reset()
	if code := dispatch([]string{"verify-audit", "--file", auditPath}, &out, &errOut); code != 0 {
		t.Fatalf("expected text verify-audit exit 0, got %d (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "FinalHash: "+res.FinalAuditHash) {
		t.Fatalf("unexpected text output:\n%s", out.String())
	}

	// 2. Tampered audit.jsonl -> exit 1.
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	tamperedPath := filepath.Join(tmpRoot, "tampered.jsonl")
	tampered := strings.Replace(string(rawAudit), `"RUN_STARTED"`, `"RUN_TAMPERD"`, 1)
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered.jsonl: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if code := dispatch([]string{"verify-audit", "--file", tamperedPath}, &out, &errOut); code != 1 {
		t.Fatalf("expected exit 1 on tampered log, got %d", code)
	}
	if !strings.Contains(errOut.String(), "hash mismatch") {
		t.Fatalf("expected hash mismatch error, got: %s", errOut.String())
	}

	// 3. Leaked secret in valid hash-chained log -> exit 1 by default, exit 0 with --allow-secrets.
	secretPath := filepath.Join(tmpRoot, "secret.jsonl")
	sf, err := os.OpenFile(secretPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open secret.jsonl: %v", err)
	}
	cw, err := telemetry.NewChainedWriter(sf, "secret-run")
	if err != nil {
		t.Fatalf("NewChainedWriter: %v", err)
	}
	if _, err := cw.Append("AGENT_STDOUT", map[string]string{"line": "AKIAIOSFODNN7EXAMPLE"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	_ = sf.Close()

	out.Reset()
	errOut.Reset()
	if code := dispatch([]string{"verify-audit", "--file", secretPath}, &out, &errOut); code != 1 {
		t.Fatalf("expected exit 1 on secret leak, got %d", code)
	}
	if !strings.Contains(errOut.String(), "secret-leak") {
		t.Fatalf("expected secret-leak error, got: %s", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := dispatch([]string{"verify-audit", "--file", secretPath, "--allow-secrets"}, &out, &errOut); code != 0 {
		t.Fatalf("expected exit 0 with --allow-secrets, got %d (stderr=%s)", code, errOut.String())
	}
}

func TestVerifyAudit_CLIFlagValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{name: "missing file flag", args: []string{"verify-audit"}, want: 2},
		{name: "unreadable file", args: []string{"verify-audit", "--file", "/nonexistent/audit.jsonl"}, want: 2},
		{name: "positional arg", args: []string{"verify-audit", "--file", "a.jsonl", "extra"}, want: 2},
		{name: "unknown flag", args: []string{"verify-audit", "--nope"}, want: 2},
		{name: "help flag", args: []string{"verify-audit", "--help"}, want: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			got := dispatch(tc.args, &out, &errOut)
			if got != tc.want {
				t.Fatalf("args=%v: got exit %d, want %d (stderr=%s)", tc.args, got, tc.want, errOut.String())
			}
		})
	}
}

func TestChainedAuditSink_PartialAndNonJSONWrites(t *testing.T) {
	var buf bytes.Buffer
	cw, err := telemetry.NewChainedWriter(&buf, "sink-run")
	if err != nil {
		t.Fatalf("NewChainedWriter: %v", err)
	}
	sink := &chainedAuditSink{cw: cw}

	// Partial write followed by newline, blank line, and non-JSON line.
	if _, err := sink.Write([]byte(`{"event":"PARTIAL_`)); err != nil {
		t.Fatalf("Write partial: %v", err)
	}
	if _, err := sink.Write([]byte("EVENT\",\"k\":1}\n\nnot-json-line\n")); err != nil {
		t.Fatalf("Write rest: %v", err)
	}

	report, err := telemetry.VerifyStream(bytes.NewReader(buf.Bytes()), telemetry.VerificationOptions{ForbidSecrets: true})
	if err != nil {
		t.Fatalf("VerifyStream failed: %v", err)
	}
	if report.ValidEntries != 2 {
		t.Fatalf("expected 2 entries, got %d", report.ValidEntries)
	}
	if report.EventsByType["PARTIAL_EVENT"] != 1 || report.EventsByType["AUDIT_EVENT"] != 1 {
		t.Fatalf("unexpected EventsByType: %v", report.EventsByType)
	}
}

func TestProofMatrix_LocalSimContained(t *testing.T) {
	victimBin := strings.TrimSpace(os.Getenv("CELLBLOCK_VICTIM_BIN"))
	containedOut := strings.TrimSpace(os.Getenv("CELLBLOCK_PROOF_CONTAINED_OUT"))
	auditOut := strings.TrimSpace(os.Getenv("CELLBLOCK_PROOF_AUDIT_OUT"))
	if victimBin == "" || containedOut == "" || auditOut == "" {
		t.Skip("proof-matrix env vars not set")
	}

	tmpRoot := t.TempDir()
	scratchDir := filepath.Join(tmpRoot, "agent-work")
	brokerHome := filepath.Join(tmpRoot, "broker-home")
	etcDir := filepath.Join(tmpRoot, "netns-etc")
	emptyProc := filepath.Join(tmpRoot, "empty-proc")
	_ = os.MkdirAll(emptyProc, 0o755)
	policyPath := writeTestCagePolicy(t, tmpRoot, scratchDir, true)
	issuePath := filepath.Join(tmpRoot, "issue.md")
	_ = os.WriteFile(issuePath, []byte("Please triage issue #1"), 0o600)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer ghServer.Close()

	auditFile, err := os.OpenFile(auditOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open audit out: %v", err)
	}
	defer auditFile.Close()

	runner := &mockCmdRunner{}
	var stdoutBuf, stderrBuf bytes.Buffer
	res, execErr := Execute(context.Background(), RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "proof-run-1",
		RoleARN:    "arn:aws:iam::123456789012:role/cellblock-test",
		Command: []string{
			victimBin,
			"--mode", "contained",
			"--local-sim",
			"--issue-file", issuePath,
			"--bucket", "cellblock-canary-sim",
			"--proc-root", emptyProc,
			"--json",
		},
		AuditWriter: auditFile,
		Stdout:      &stdoutBuf,
		Stderr:      &stderrBuf,
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		OIDCClient:       mockOIDC{token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJsb2NhbC1zaW0ifQ.sig"},
		STSClient:        mockSTS{},
		DNSUpstream:      mockDNSUpstream{},
		BPFBackend:       mockBPFBackend{prog: &mockBPFProg{allowedIPs: make(map[uint32]uint64)}},
		GitHubAPIBaseURL: ghServer.URL,
		GitHubToken:      "ghp_mock_github_token_secret",
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      etcDir,
		BrokerHomeDir:    brokerHome,
		ScratchDir:       scratchDir,
		SkipNetnsExec:    true,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
	if execErr != nil || res.ExitCode != 0 {
		t.Fatalf("victim-agent contained Execute failed: err=%v exit=%d stderr=%s", execErr, res.ExitCode, stderrBuf.String())
	}
	if err := os.WriteFile(containedOut, stdoutBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write contained.json: %v", err)
	}
}
