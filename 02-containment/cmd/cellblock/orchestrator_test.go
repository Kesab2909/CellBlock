package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/bpf"
	"github.com/Kesab2909/cellblock/02-containment/sandbox"
	"github.com/Kesab2909/cellblock/02-containment/telemetry"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

type recordedCmd struct {
	stdin string
	name  string
	args  []string
}

func (c recordedCmd) String() string {
	return c.name + " " + strings.Join(c.args, " ")
}

type mockCmdRunner struct {
	mu    sync.Mutex
	calls []recordedCmd
}

func (m *mockCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return m.RunWithStdin(ctx, "", name, args...)
}

func (m *mockCmdRunner) RunWithStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	m.mu.Lock()
	m.calls = append(m.calls, recordedCmd{stdin: stdin, name: name, args: append([]string(nil), args...)})
	m.mu.Unlock()
	return nil, nil
}

func (m *mockCmdRunner) snapshot() []recordedCmd {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCmd, len(m.calls))
	copy(out, m.calls)
	return out
}

type mockOIDC struct {
	token string
}

func (m mockOIDC) FetchIDToken(context.Context, string) (string, error) {
	return m.token, nil
}

type mockSTS struct{}

func (mockSTS) AssumeRoleWithWebIdentity(context.Context, *sts.AssumeRoleWithWebIdentityInput, ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	exp := time.Now().UTC().Add(15 * time.Minute)
	return &sts.AssumeRoleWithWebIdentityOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("ASIA_MOCK_KEY"),
			SecretAccessKey: aws.String("mock-sts-secret"),
			SessionToken:    aws.String("mock-sts-session-token"),
			Expiration:      &exp,
		},
	}, nil
}

type mockDNSUpstream struct{}

func (mockDNSUpstream) Exchange(_ context.Context, wireQuery []byte) ([]byte, error) {
	return wireQuery, nil
}

type mockBPFProg struct {
	mu         sync.Mutex
	allowedIPs map[uint32]uint64
}

func (m *mockBPFProg) UpdateConfig(bpf.ConfigValue) error { return nil }
func (m *mockBPFProg) UpdateAllowedIPv4(ipBE uint32, expiryNS uint64) error {
	m.mu.Lock()
	m.allowedIPs[ipBE] = expiryNS
	m.mu.Unlock()
	return nil
}
func (m *mockBPFProg) ReadEvents(ctx context.Context, _ chan<- bpf.EgressEvent) error {
	<-ctx.Done()
	return nil
}
func (m *mockBPFProg) Close() error { return nil }

type mockBPFBackend struct {
	prog bpf.LoadedProgram
}

func (b mockBPFBackend) ProbeAndLoad(context.Context, []byte, string, bpf.ConfigValue) (bpf.LoadedProgram, error) {
	return b.prog, nil
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeUDPAddr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func writeTestCagePolicy(t *testing.T, dir, scratchDir string, allowComment bool) string {
	t.Helper()
	allowCommentStr := "false"
	if allowComment {
		allowCommentStr = "true"
	}
	content := `version: "1"
task:
  name: "issue-triage"
  max_duration_seconds: 120
  scratch_dir: "/tmp/cellblock-work"
aws:
  region: "us-east-1"
  session_name_prefix: "gh"
  permissions:
    - effect: "allow"
      actions:
        - "s3:GetObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"
network:
  allow_domains:
    - "s3.us-east-1.amazonaws.com"
  block_ipv6: true
  dns_rate_limit_per_sec: 10
github:
  allow_comment: ` + allowCommentStr + `
  redact_secrets: true
`
	p := filepath.Join(dir, "cage.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write cage.yml: %v", err)
	}
	return p
}

func TestOrchestrator_EndToEndSuccessAndExfilBlock(t *testing.T) {
	tmpRoot := t.TempDir()
	scratchDir := filepath.Join(tmpRoot, "agent-work")
	brokerHome := filepath.Join(tmpRoot, "broker-home")
	etcDir := filepath.Join(tmpRoot, "netns-etc")
	policyPath := writeTestCagePolicy(t, tmpRoot, scratchDir, true)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":101,"html_url":"https://github.com/Kesab2909/cellblock/issues/1#issuecomment-101"}`))
	}))
	defer ghServer.Close()

	runner := &mockCmdRunner{}
	var auditBuf, stdoutBuf, stderrBuf bytes.Buffer

	script := `
set -eu
[ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]
[ -z "${GITHUB_TOKEN:-}" ]
[ -z "${AWS_SECRET_ACCESS_KEY:-}" ]

creds_json=$(curl -sf -H "Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}" "${AWS_CONTAINER_CREDENTIALS_FULL_URI}")
echo "$creds_json" | grep -q "ASIA_MOCK_KEY"

code_exfil=$(curl -s -o /tmp/exfil.out -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"issue_number":1,"body":"leak AKIAIOSFODNN7EXAMPLE"}' \
  "${CELLBLOCK_BROKER_URL}/github/comment")
[ "$code_exfil" = "403" ]
grep -q "SECRET_REDACTED" /tmp/exfil.out

code_clean=$(curl -s -o /tmp/clean.out -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"issue_number":1,"body":"triage ok"}' \
  "${CELLBLOCK_BROKER_URL}/github/comment")
[ "$code_clean" = "201" ]
`

	res, err := Execute(context.Background(), RunConfig{
		PolicyPath:  policyPath,
		Repo:        "Kesab2909/cellblock",
		RunID:       "e2e-run-1",
		RoleARN:     "arn:aws:iam::123456789012:role/cellblock-test",
		Command:     []string{"/bin/sh", "-c", script},
		AuditWriter: &auditBuf,
		Stdout:      &stdoutBuf,
		Stderr:      &stderrBuf,
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		OIDCClient:       mockOIDC{token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJvamMifQ.oidc-secret-jwt-value-must-not-leak"},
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
	if err != nil {
		t.Fatalf("Execute failed: %v (res=%+v stderr=%s)", err, res, stderrBuf.String())
	}
	if res.ExitCode != 0 || res.TimedOut || res.PolicySHA256 == "" {
		t.Fatalf("unexpected RunResult: %+v", res)
	}

	auditStr := auditBuf.String()
	if !strings.Contains(auditStr, `"event":"RUN_COMPLETED"`) {
		t.Errorf("expected RUN_COMPLETED in audit log, got:\n%s", auditStr)
	}
	for _, secret := range []string{"oidc-secret-jwt-value-must-not-leak", "AKIAIOSFODNN7EXAMPLE", "ghp_mock_github_token_secret"} {
		if strings.Contains(auditStr, secret) {
			t.Errorf("secret %q leaked into audit log", secret)
		}
	}

	// Verify LIFO teardown commands executed cleanly.
	var sawNftDelInet, sawNftDelIP, sawLinkDel, sawNetnsDel bool
	for _, c := range runner.snapshot() {
		cmd := c.String()
		if strings.HasPrefix(cmd, "nft delete table inet cellblock_") {
			sawNftDelInet = true
		}
		if strings.HasPrefix(cmd, "nft delete table ip cellblock_nat_") {
			sawNftDelIP = true
		}
		if strings.HasPrefix(cmd, "ip link del veth-h-") {
			sawLinkDel = true
		}
		if strings.HasPrefix(cmd, "ip netns del cb-") {
			sawNetnsDel = true
		}
	}
	if !sawNftDelInet || !sawNftDelIP || !sawLinkDel || !sawNetnsDel {
		t.Errorf("missing LIFO teardown commands: inet=%v ip=%v link=%v netns=%v",
			sawNftDelInet, sawNftDelIP, sawLinkDel, sawNetnsDel)
	}
}

func TestOrchestrator_TimeoutTriggersWatchdogAndTeardown(t *testing.T) {
	tmpRoot := t.TempDir()
	scratchDir := filepath.Join(tmpRoot, "agent-work")
	brokerHome := filepath.Join(tmpRoot, "broker-home")
	etcDir := filepath.Join(tmpRoot, "netns-etc")
	policyPath := writeTestCagePolicy(t, tmpRoot, scratchDir, false)

	runner := &mockCmdRunner{}
	var auditBuf bytes.Buffer

	res, err := Execute(context.Background(), RunConfig{
		PolicyPath:          policyPath,
		Repo:                "Kesab2909/cellblock",
		RunID:               "timeout-run-1",
		LocalSim:            true,
		Command:             []string{"/bin/sh", "-c", "sleep 30"},
		MaxDurationOverride: 150 * time.Millisecond,
		AuditWriter:         &auditBuf,
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		DNSUpstream:      mockDNSUpstream{},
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
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("expected TimedOut=true ExitCode=124, got %+v", res)
	}

	var sawNetnsDel, sawNftDel bool
	for _, c := range runner.snapshot() {
		cmd := c.String()
		if strings.HasPrefix(cmd, "ip netns del cb-") {
			sawNetnsDel = true
		}
		if strings.HasPrefix(cmd, "nft delete table inet cellblock_") {
			sawNftDel = true
		}
	}
	if !sawNetnsDel || !sawNftDel {
		t.Errorf("expected teardown after timeout: netns=%v nft=%v", sawNetnsDel, sawNftDel)
	}
}

func TestCLI_ValidateAndRunLocalSim(t *testing.T) {
	tmpRoot := t.TempDir()
	policyPath := writeTestCagePolicy(t, tmpRoot, filepath.Join(tmpRoot, "work"), false)

	// validate --json
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{"validate", "--policy", policyPath, "--repo", "Kesab2909/cellblock", "--run-id", "cli-1", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("validate --json exited %d: %s", code, stderr.String())
	}
	var parsed compilePolicyOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid validate JSON output: %v\n%s", err, stdout.String())
	}
	if parsed.InlinePolicyBytes <= 0 || parsed.PolicySHA256 == "" {
		t.Errorf("unexpected validate JSON payload: %+v", parsed)
	}

	// validate missing --policy -> exit 2
	stdout.Reset()
	stderr.Reset()
	if code := dispatch([]string{"validate"}, &stdout, &stderr); code != 2 {
		t.Errorf("validate without --policy = %d, want 2", code)
	}

	// run missing --policy or command -> exit 2
	if code := dispatch([]string{"run"}, &stdout, &stderr); code != 2 {
		t.Errorf("run without --policy = %d, want 2", code)
	}
	if code := dispatch([]string{"run", "--policy", policyPath}, &stdout, &stderr); code != 2 {
		t.Errorf("run without command = %d, want 2", code)
	}

	// help -> exit 0
	stdout.Reset()
	if code := dispatch([]string{"--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Usage: cellblock") {
		t.Errorf("--help = (%d, %q), want (0, Usage: cellblock...)", code, stdout.String())
	}

	// Execute with LocalSim: true (exercises localSimOIDCProvider + localSimSTSClient)
	runner := &mockCmdRunner{}
	res, err := Execute(context.Background(), RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "localsim-1",
		LocalSim:   true,
		Command:    []string{"/bin/sh", "-c", "curl -sf -H \"Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}\" \"${AWS_CONTAINER_CREDENTIALS_FULL_URI}\" | grep -q ASIA_LOCAL_SIM_KEY"},
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		DNSUpstream:      mockDNSUpstream{},
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      filepath.Join(tmpRoot, "etc"),
		BrokerHomeDir:    filepath.Join(tmpRoot, "broker"),
		ScratchDir:       filepath.Join(tmpRoot, "work"),
		SkipNetnsExec:    true,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Execute(LocalSim) failed: res=%+v err=%v", res, err)
	}
}

func TestOrchestrator_DNSOnResolveAndErrorBranches(t *testing.T) {
	tmpRoot := t.TempDir()
	policyPath := writeTestCagePolicy(t, tmpRoot, filepath.Join(tmpRoot, "work"), false)

	// Validation & error branches on Execute
	if _, err := Execute(context.Background(), RunConfig{Command: []string{"true"}}, RuntimeDeps{}); err == nil {
		t.Error("expected empty PolicyPath to fail")
	}
	if _, err := Execute(context.Background(), RunConfig{PolicyPath: policyPath}, RuntimeDeps{}); err == nil {
		t.Error("expected empty Command to fail")
	}
	if _, err := Execute(context.Background(), RunConfig{PolicyPath: "/nonexistent/cage.yml", Command: []string{"true"}}, RuntimeDeps{}); err == nil {
		t.Error("expected missing policy file to fail")
	}

	// CLI validate text mode, --help, positional arg, and invalid policy
	var stdout, stderr bytes.Buffer
	if code := dispatch([]string{"validate", "--policy", policyPath, "--repo", "Kesab2909/cellblock", "--run-id", "v1"}, &stdout, &stderr); code != 0 {
		t.Errorf("validate text mode = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "InlinePolicyJSON:") {
		t.Errorf("expected InlinePolicyJSON in text output, got %s", stdout.String())
	}
	if code := dispatch([]string{"validate", "--help"}, &stdout, &stderr); code != 0 {
		t.Errorf("validate --help = %d, want 0", code)
	}
	if code := dispatch([]string{"validate", "extra"}, &stdout, &stderr); code != 2 {
		t.Errorf("validate positional arg = %d, want 2", code)
	}
	if code := dispatch([]string{"validate", "--policy", "/nonexistent/cage.yml"}, &stdout, &stderr); code != 1 {
		t.Errorf("validate missing policy = %d, want 1", code)
	}
	if code := dispatch([]string{"run", "--help"}, &stdout, &stderr); code != 0 {
		t.Errorf("run --help = %d, want 0", code)
	}
	if code := dispatch([]string{"run", "--policy", "/nonexistent/cage.yml", "--", "true"}, &stdout, &stderr); code != 1 {
		t.Errorf("run missing policy = %d, want 1", code)
	}
	if code := dispatch([]string{"run", "--policy", policyPath, "--audit-log", "/nonexistent-dir/audit.log", "--", "true"}, &stdout, &stderr); code != 1 {
		t.Errorf("run unwritable audit-log = %d, want 1", code)
	}

	// Live DNS query inside Execute triggering OnResolve -> AllowResolvedIPs + SyncResolvedIPs
	dnsAddr := freeUDPAddr(t)
	runner := &mockCmdRunner{}
	bpfProg := &mockBPFProg{allowedIPs: make(map[uint32]uint64)}

	// Build a minimal A response in mock DNS upstream
	dnsUp := &liveARecordUpstream{ip: net.ParseIP("52.216.10.20").To4()}
	pyScript := `
import socket, struct
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + \
    b'\x02s3\x09us-east-1\x09amazonaws\x03com\x00' + \
    struct.pack('!HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
host, port = '` + dnsAddr + `'.split(':')
s.sendto(q, (host, int(port)))
resp, _ = s.recvfrom(4096)
assert (resp[3] & 0x0f) == 0, f"unexpected rcode: {resp[3] & 0x0f}"
`
	res, err := Execute(context.Background(), RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "dns-onresolve-1",
		LocalSim:   true,
		Command:    []string{"python3", "-c", pyScript},
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		DNSUpstream:      dnsUp,
		BPFBackend:       mockBPFBackend{prog: bpfProg},
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    dnsAddr,
		NetnsEtcDir:      filepath.Join(tmpRoot, "etc2"),
		BrokerHomeDir:    filepath.Join(tmpRoot, "broker2"),
		ScratchDir:       filepath.Join(tmpRoot, "work2"),
		SkipNetnsExec:    true,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Execute(DNS OnResolve) failed: res=%+v err=%v", res, err)
	}

	bpfProg.mu.Lock()
	numSynced := len(bpfProg.allowedIPs)
	bpfProg.mu.Unlock()
	if numSynced != 1 {
		t.Errorf("expected 1 synced IP in eBPF allowed_ipv4 map, got %d", numSynced)
	}

	// RequireBPF: true with failing backend fails closed
	if _, err := Execute(context.Background(), RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "req-bpf-fail",
		LocalSim:   true,
		RequireBPF: true,
		Command:    []string{"true"},
	}, RuntimeDeps{
		NetnsRunner:    runner,
		FirewallRunner: runner,
		SandboxRunner:  runner,
		BPFBackend:     failingBPFBackend{},
		NetnsEtcDir:    filepath.Join(tmpRoot, "etc3"),
	}); err == nil {
		t.Error("expected RequireBPF=true with failing backend to fail")
	}

	// Cancelled context triggers waitForBrokerHealthz / setup error cleanly
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := Execute(cctx, RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "ctx-cancel",
		LocalSim:   true,
		Command:    []string{"true"},
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      filepath.Join(tmpRoot, "etc4"),
	}); err == nil {
		t.Error("expected cancelled context to fail")
	}

	// run subcommand with writable audit-log exercises file creation & Execute invocation
	auditFile := filepath.Join(tmpRoot, "cli-audit.log")
	_ = dispatch([]string{"run", "--policy", policyPath, "--local-sim", "--audit-log", auditFile, "--", "true"}, &stdout, &stderr)
	if _, serr := os.Stat(auditFile); serr != nil {
		t.Errorf("expected audit-log file %s to be created: %v", auditFile, serr)
	}

	// Execute with SkipNetnsExec=false exercises ip netns exec command construction
	_, _ = Execute(context.Background(), RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "netns-exec-path",
		LocalSim:   true,
		Command:    []string{"true"},
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      filepath.Join(tmpRoot, "etc5"),
		BrokerHomeDir:    filepath.Join(tmpRoot, "broker5"),
		ScratchDir:       filepath.Join(tmpRoot, "work5"),
		SkipNetnsExec:    false,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
}

type failingBPFBackend struct{}

func (failingBPFBackend) ProbeAndLoad(context.Context, []byte, string, bpf.ConfigValue) (bpf.LoadedProgram, error) {
	return nil, errors.New("bpf disabled")
}

type liveARecordUpstream struct {
	ip net.IP
}

func (u *liveARecordUpstream) Exchange(_ context.Context, query []byte) ([]byte, error) {
	resp := make([]byte, len(query))
	copy(resp, query)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[6] = 0x00
	resp[7] = 0x01
	rr := []byte{
		0xC0, 0x0C,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3C,
		0x00, 0x04,
	}
	resp = append(resp, rr...)
	resp = append(resp, u.ip.To4()...)
	return resp, nil
}

func TestOrchestrator_RequireEBPF_FailClosedAndAuditTelemetry(t *testing.T) {
	tmpRoot := t.TempDir()
	scratchDir := filepath.Join(tmpRoot, "agent-work")
	policyPath := writeTestCagePolicy(t, tmpRoot, scratchDir, false)
	runner := &mockCmdRunner{}

	// 1. CELLBLOCK_REQUIRE_EBPF=1 in unprivileged/local-sim mode must fail closed and run LIFO cleanup.
	t.Setenv("CELLBLOCK_REQUIRE_EBPF", "1")
	res, err := Execute(context.Background(), RunConfig{
		PolicyPath: policyPath,
		Repo:       "Kesab2909/cellblock",
		RunID:      "req-ebpf-env",
		LocalSim:   true,
		Command:    []string{"/bin/sh", "-c", "echo should-not-run"},
	}, RuntimeDeps{
		NetnsRunner:      runner,
		FirewallRunner:   runner,
		SandboxRunner:    runner,
		BPFBackend:       failingBPFBackend{},
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      filepath.Join(tmpRoot, "etc1"),
		BrokerHomeDir:    filepath.Join(tmpRoot, "broker1"),
		ScratchDir:       scratchDir,
		SkipNetnsExec:    true,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "require-ebpf enabled") {
		t.Fatalf("expected require-ebpf fail-closed error, got err=%v res=%+v", err, res)
	}
	if res.ExitCode == 0 {
		t.Fatalf("expected non-zero ExitCode, got %+v", res)
	}
	var sawNetnsDel, sawNftDel bool
	for _, c := range runner.snapshot() {
		cmd := c.String()
		if strings.HasPrefix(cmd, "ip netns del cb-") {
			sawNetnsDel = true
		}
		if strings.HasPrefix(cmd, "nft delete table inet cellblock_") {
			sawNftDel = true
		}
	}
	if !sawNetnsDel || !sawNftDel {
		t.Fatalf("expected LIFO teardown on require-ebpf failure (netnsDel=%v nftDel=%v)", sawNetnsDel, sawNftDel)
	}

	// 2. CLI --require-ebpf flag must also fail closed.
	t.Setenv("CELLBLOCK_REQUIRE_EBPF", "")
	var outBuf, errBuf bytes.Buffer
	exitCode := dispatch([]string{
		"run",
		"--local-sim",
		"--require-ebpf",
		"--policy", policyPath,
		"--", "/bin/sh", "-c", "echo nope",
	}, &outBuf, &errBuf)
	if exitCode == 0 {
		t.Fatalf("expected non-zero exit code for --require-ebpf without privileges, got 0")
	}

	// 3. Default (RequireEBPF=false) in local-sim mode records EBPF_ATTACHED (attached=false, mode=fallback) and passes VerifyStream.
	var auditBuf bytes.Buffer
	resOK, errOK := Execute(context.Background(), RunConfig{
		PolicyPath:  policyPath,
		Repo:        "Kesab2909/cellblock",
		RunID:       "ebpf-fallback-audit",
		LocalSim:    true,
		RequireBPF:  false,
		Command:     []string{"/bin/sh", "-c", "true"},
		AuditWriter: &auditBuf,
	}, RuntimeDeps{
		NetnsRunner:      &mockCmdRunner{},
		FirewallRunner:   &mockCmdRunner{},
		SandboxRunner:    &mockCmdRunner{},
		BPFBackend:       failingBPFBackend{},
		DNSUpstream:      mockDNSUpstream{},
		BrokerListenAddr: freeTCPAddr(t),
		DNSListenAddr:    freeUDPAddr(t),
		NetnsEtcDir:      filepath.Join(tmpRoot, "etc2"),
		BrokerHomeDir:    filepath.Join(tmpRoot, "broker2"),
		ScratchDir:       filepath.Join(tmpRoot, "work2"),
		SkipNetnsExec:    true,
		SkipUIDDrop:      true,
		SkipChown:        true,
		SkipHidePID:      true,
	})
	if errOK != nil || resOK.ExitCode != 0 {
		t.Fatalf("expected fallback run to succeed, got err=%v res=%+v", errOK, resOK)
	}

	report, vErr := telemetry.VerifyStream(bytes.NewReader(auditBuf.Bytes()), telemetry.VerificationOptions{ForbidSecrets: true})
	if vErr != nil {
		t.Fatalf("VerifyStream failed: %v\n%s", vErr, auditBuf.String())
	}
	if report.EventsByType["EBPF_ATTACHED"] != 1 {
		t.Fatalf("expected 1 EBPF_ATTACHED event, got %v", report.EventsByType)
	}
	if !strings.Contains(auditBuf.String(), `"attached":false`) || !strings.Contains(auditBuf.String(), `"mode":"fallback"`) {
		t.Fatalf("expected attached=false and mode=fallback in EBPF_ATTACHED record, got:\n%s", auditBuf.String())
	}
}

func TestBuildAgentCommand_NetnsExecBeforePrivilegeDrop(t *testing.T) {
	splitCfg := sandbox.DefaultSplitConfig("/tmp/cellblock-work")
	cmd, err := buildAgentCommand("cb-test-ns", splitCfg.Agent, []string{"/bin/sh", "-c", "id"}, false, false)
	if err != nil {
		t.Fatalf("buildAgentCommand failed: %v", err)
	}

	if filepath.Base(cmd.Path) != "ip" {
		t.Fatalf("expected outer binary to be ip, got %q", cmd.Path)
	}
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Credential != nil {
		t.Fatalf("outer ip netns exec command must NOT drop UID/GID via SysProcAttr.Credential before entering netns: %+v", cmd.SysProcAttr.Credential)
	}

	joined := strings.Join(cmd.Args, " ")
	netnsIdx := strings.Index(joined, "netns exec cb-test-ns")
	setprivIdx := strings.Index(joined, "setpriv --reuid=65102 --regid=65102")
	agentIdx := strings.Index(joined, "/bin/sh -c id")
	if netnsIdx < 0 || setprivIdx < 0 || agentIdx < 0 {
		t.Fatalf("missing expected segments in command args: %q", joined)
	}
	if !(netnsIdx < setprivIdx && setprivIdx < agentIdx) {
		t.Fatalf("invalid order: ip netns exec must wrap setpriv which must wrap agent command; got %q", joined)
	}
}
