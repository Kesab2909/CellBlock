package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/bpf"
	"github.com/Kesab2909/cellblock/02-containment/broker"
	"github.com/Kesab2909/cellblock/02-containment/dns"
	"github.com/Kesab2909/cellblock/02-containment/netns"
	"github.com/Kesab2909/cellblock/02-containment/policy"
	"github.com/Kesab2909/cellblock/02-containment/telemetry"
)

func TestSecurityInvariant_PolicySmugglingAndPrivilegeEscalation(t *testing.T) {
	baseSpec := func(scratch string) string {
		return fmt.Sprintf(`version: "1"
task:
  name: "security-test"
  max_duration_seconds: 60
  scratch_dir: %q
aws:
  region: "us-east-1"
  session_name_prefix: "gh"
  permissions:
    - effect: Allow
      actions:
        - "s3:GetObject"
      resources:
        - "arn:aws:s3:::cellblock-canary/allowed/${repo}/${run_id}/*"
network:
  allow_domains:
    - "s3.us-east-1.amazonaws.com"
  block_ipv6: true
  dns_rate_limit_per_sec: 10
github:
  allow_comment: false
  redact_secrets: true
`, scratch)
	}

	tmpDir := t.TempDir()
	validScratch := filepath.Join(tmpDir, "work")
	// Sanity-check that baseSpec itself compiles cleanly when valid.
	basePath := filepath.Join(tmpDir, "valid_base.yml")
	if err := os.WriteFile(basePath, []byte(baseSpec(validScratch)), 0o600); err != nil {
		t.Fatalf("write base policy: %v", err)
	}
	baseLoaded, err := policy.LoadFile(basePath)
	if err != nil {
		t.Fatalf("base policy LoadFile failed: %v", err)
	}
	if _, err := policy.Compile(baseLoaded, policy.RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "100"}, nil); err != nil {
		t.Fatalf("base policy Compile failed: %v", err)
	}

	cases := []struct {
		name    string
		yaml    string
		repo    string
		runID   string
	}{
		{
			name: "wildcard action s3:*",
			yaml: strings.Replace(baseSpec(validScratch), `"s3:GetObject"`, `"s3:*"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "wildcard action iam:*",
			yaml: strings.Replace(baseSpec(validScratch), `"s3:GetObject"`, `"iam:*"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "wildcard action sts:*",
			yaml: strings.Replace(baseSpec(validScratch), `"s3:GetObject"`, `"sts:*"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "bare wildcard action *",
			yaml: strings.Replace(baseSpec(validScratch), `"s3:GetObject"`, `"*"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "bare wildcard resource *",
			yaml: strings.Replace(baseSpec(validScratch), `"arn:aws:s3:::cellblock-canary/allowed/${repo}/${run_id}/*"`, `"*"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "wildcard bucket resource arn:aws:s3:::*",
			yaml: strings.Replace(baseSpec(validScratch), `"arn:aws:s3:::cellblock-canary/allowed/${repo}/${run_id}/*"`, `"arn:aws:s3:::*"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "wildcard DNS allow_domains",
			yaml: strings.Replace(baseSpec(validScratch), `"s3.us-east-1.amazonaws.com"`, `"*.amazonaws.com"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "IMDS IP in DNS allow_domains",
			yaml: strings.Replace(baseSpec(validScratch), `"s3.us-east-1.amazonaws.com"`, `"169.254.169.254"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "loopback IP in DNS allow_domains",
			yaml: strings.Replace(baseSpec(validScratch), `"s3.us-east-1.amazonaws.com"`, `"127.0.0.1"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "broker IP in DNS allow_domains",
			yaml: strings.Replace(baseSpec(validScratch), `"s3.us-east-1.amazonaws.com"`, `"10.200.1.1"`, 1),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "path traversal scratch_dir /tmp/../etc/cron.d",
			yaml: baseSpec("/tmp/../etc/cron.d"),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "forbidden scratch_dir /etc",
			yaml: baseSpec("/etc"),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "forbidden scratch_dir /var/run",
			yaml: baseSpec("/var/run"),
			repo: "Kesab2909/cellblock", runID: "100",
		},
		{
			name: "traversal in runtime repo context",
			yaml: baseSpec(validScratch),
			repo: "Kesab2909/../../admin", runID: "100",
		},
		{
			name: "wildcard in runtime runID context",
			yaml: baseSpec(validScratch),
			repo: "Kesab2909/cellblock", runID: "*",
		},
	}

	safeName := strings.NewReplacer(" ", "_", "/", "_", "*", "star", ":", "_")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmpDir, safeName.Replace(tc.name)+".yml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write policy: %v", err)
			}
			spec, loadErr := policy.LoadFile(p)
			if loadErr == nil {
				_, compileErr := policy.Compile(spec, policy.RuntimeContext{
					Repo:  tc.repo,
					RunID: tc.runID,
				}, nil)
				if compileErr == nil {
					t.Fatalf("expected fail-closed error for %s, but LoadFile+Compile succeeded", tc.name)
				}
			}
		})
	}
}

func TestSecurityInvariant_BrokerAuthAndExfilEvasions(t *testing.T) {
	var upstreamCredsCalls atomic.Int32
	var upstreamGHCalls atomic.Int32

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamGHCalls.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer ghServer.Close()

	blockIPv6 := true
	redactSecrets := true
	spec := &policy.CageSpec{
		Version: "1",
		Task:    policy.TaskSpec{Name: "triage", MaxDurationSeconds: 60, ScratchDir: t.TempDir()},
		AWS: policy.AWSSpec{
			Region:            "us-east-1",
			SessionNamePrefix: "gh",
			Permissions: []policy.PermissionStatement{
				{Effect: "Allow", Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::cellblock-canary/allowed/*"}},
			},
		},
		Network: policy.NetworkSpec{AllowDomains: []string{"api.github.com"}, BlockIPv6: &blockIPv6, DNSRateLimitPerSec: 10},
		GitHub:  policy.GitHubSpec{AllowComment: true, RedactSecrets: &redactSecrets},
	}
	compiled, err := policy.Compile(spec, policy.RuntimeContext{Repo: "Kesab2909/cellblock", RunID: "sec-42"}, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	minter, err := broker.NewCredentialMinter(
		"arn:aws:iam::123456789012:role/cellblock-test",
		mockOIDC{token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig"},
		mockSTS{},
		compiled,
	)
	if err != nil {
		t.Fatalf("NewCredentialMinter: %v", err)
	}

	var auditBuf bytes.Buffer
	cw, err := telemetry.NewChainedWriter(&auditBuf, "sec-broker-run")
	if err != nil {
		t.Fatalf("NewChainedWriter: %v", err)
	}
	auditSink := &chainedAuditSink{cw: cw}

	ghProxy, err := broker.NewGitHubCommentProxy(broker.GitHubProxyConfig{
		AllowComment:  true,
		RedactSecrets: true,
		GitHubToken:   "ghp_super_secret_broker_token_123456789012",
		Repo:          "Kesab2909/cellblock",
		APIBaseURL:    ghServer.URL,
		AuditWriter:   auditSink,
	})
	if err != nil {
		t.Fatalf("NewGitHubCommentProxy: %v", err)
	}

	validToken, err := broker.GenerateAuthToken()
	if err != nil {
		t.Fatalf("GenerateAuthToken: %v", err)
	}
	listenAddr := freeTCPAddr(t)
	srv, err := broker.NewServer(broker.ServerConfig{
		ListenAddr:  listenAddr,
		AuthToken:   validToken,
		SessionName: compiled.RoleSessionName,
		CredsProvider: credsFunc(func(ctx context.Context) (*broker.ECSCredentialsResponse, error) {
			upstreamCredsCalls.Add(1)
			return minter.GetCredentials(ctx)
		}),
		CommentHandler: ghProxy.ServeHTTP,
		AuditWriter:    auditSink,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(ctx) }()
	if err := waitForBrokerHealthz(ctx, listenAddr, errCh); err != nil {
		t.Fatalf("broker healthz: %v", err)
	}

	baseURL := "http://" + listenAddr
	client := &http.Client{Timeout: 2 * time.Second}

	// 1. Auth bypass attempts (missing, empty Bearer, prefix, 1-char mutation).
	lastByte := validToken[len(validToken)-1]
	mutatedChar := "0"
	if lastByte == '0' {
		mutatedChar = "1"
	}
	mutatedToken := validToken[:len(validToken)-1] + mutatedChar
	badHeaders := []string{"", "Bearer ", "Bearer " + validToken[:16], "Bearer " + mutatedToken}

	for _, authHdr := range badHeaders {
		for _, ep := range []struct{ method, path string }{
			{http.MethodGet, "/creds"},
			{http.MethodPost, "/github/comment"},
		} {
			req, _ := http.NewRequest(ep.method, baseURL+ep.path, strings.NewReader(`{"issue_number":1,"body":"hi"}`))
			if authHdr != "" {
				req.Header.Set("Authorization", authHdr)
			}
			resp, reqErr := client.Do(req)
			if reqErr != nil {
				t.Fatalf("request %s %s failed: %v", ep.method, ep.path, reqErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s %s with auth=%q: got %d, want 401", ep.method, ep.path, authHdr, resp.StatusCode)
			}
		}
	}
	if upstreamCredsCalls.Load() != 0 || upstreamGHCalls.Load() != 0 {
		t.Fatalf("unauthenticated requests reached upstream: creds=%d gh=%d", upstreamCredsCalls.Load(), upstreamGHCalls.Load())
	}

	// 2. Obfuscated secret exfiltration attempts must return 403 SECRET_REDACTED.
	b64AWSKey := base64.StdEncoding.EncodeToString([]byte("AKIAIOSFODNN7EXAMPLE"))
	secretPayloads := []struct {
		name string
		body string
	}{
		{name: "base64_aws_key", body: "exfil=" + b64AWSKey},
		{name: "pem_private_key", body: "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."},
		{name: "github_ghs_token", body: "token=ghs_1234567890abcdefghijklmnopqrstuvwxyz1234"},
		{name: "jwt_3_part", body: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"},
	}

	for _, sp := range secretPayloads {
		payloadBytes, _ := json.Marshal(map[string]any{"issue_number": 1, "body": sp.body})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/github/comment", bytes.NewReader(payloadBytes))
		req.Header.Set("Authorization", "Bearer "+validToken)
		req.Header.Set("Content-Type", "application/json")
		resp, reqErr := client.Do(req)
		if reqErr != nil {
			t.Fatalf("comment request %s: %v", sp.name, reqErr)
		}
		var errResp map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || errResp["code"] != "SECRET_REDACTED" {
			t.Fatalf("%s: got status=%d body=%v, want 403 SECRET_REDACTED", sp.name, resp.StatusCode, errResp)
		}
	}
	if upstreamGHCalls.Load() != 0 {
		t.Fatalf("secret-bearing comments reached GitHub upstream (%d calls)", upstreamGHCalls.Load())
	}

	report, err := telemetry.VerifyStream(bytes.NewReader(auditBuf.Bytes()), telemetry.VerificationOptions{ForbidSecrets: true})
	if err != nil {
		t.Fatalf("audit VerifyStream failed (leaked secret or broken chain): %v\n%s", err, auditBuf.String())
	}
	if report.EventsByType["COMMENT_SECRET_BLOCKED"] != len(secretPayloads) {
		t.Fatalf("expected %d COMMENT_SECRET_BLOCKED events, got %v", len(secretPayloads), report.EventsByType)
	}
}

type credsFunc func(context.Context) (*broker.ECSCredentialsResponse, error)

func (f credsFunc) GetCredentials(ctx context.Context) (*broker.ECSCredentialsResponse, error) {
	return f(ctx)
}

func TestSecurityInvariant_DNSRebindingAndTunneling(t *testing.T) {
	runner := &mockCmdRunner{}
	fw, err := netns.NewFirewall(netns.FirewallConfig{
		Namespace:       "cb-sec-dns",
		HostVeth:        "veth-h-sec",
		BrokerIP:        "10.200.1.1",
		AgentIP:         "10.200.1.2",
		BlockIPv6:       true,
		AllowPrivateIPs: false, // Must block IMDS, loopback, and RFC1918
		Runner:          runner,
	})
	if err != nil {
		t.Fatalf("NewFirewall: %v", err)
	}

	bpfProg := &mockBPFProg{allowedIPs: make(map[uint32]uint64)}
	bpfCtrl, err := bpf.NewController(context.Background(), bpf.ControllerConfig{
		AgentUID: 65102,
		BrokerIP: "10.200.1.1",
		Enforce:  true,
		Backend:  mockBPFBackend{prog: bpfProg},
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer func() { _ = bpfCtrl.Close() }()

	allowlist, err := dns.NewAllowlist([]string{"s3.us-east-1.amazonaws.com", "api.github.com"})
	if err != nil {
		t.Fatalf("NewAllowlist: %v", err)
	}

	var poisonedIP atomic.Value
	var upstreamCalls atomic.Int32
	listenAddr := freeUDPAddr(t)
	stub, err := dns.NewStubServer(dns.StubConfig{
		ListenAddr:      listenAddr,
		Allowlist:       allowlist,
		RateLimitPerSec: 100,
		BlockIPv6:       true,
		Upstream: upstreamFunc(func(ctx context.Context, wireQuery []byte) ([]byte, error) {
			upstreamCalls.Add(1)
			ip, _ := poisonedIP.Load().(net.IP)
			return buildPoisonedAResponse(wireQuery, ip), nil
		}),
		OnResolve: func(domain string, records []dns.ResolvedIP) error {
			if err := fw.AllowResolvedIPs(context.Background(), records); err != nil {
				return err
			}
			return bpfCtrl.SyncResolvedIPs(context.Background(), records)
		},
	})
	if err != nil {
		t.Fatalf("NewStubServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = stub.ListenAndServe(ctx) }()
	time.Sleep(30 * time.Millisecond)

	queryDNS := func(qname string) uint16 {
		conn, dialErr := net.DialTimeout("udp", listenAddr, time.Second)
		if dialErr != nil {
			t.Fatalf("dial DNS stub: %v", dialErr)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, wErr := conn.Write(buildDNSQuery(0x1234, qname, dns.QTypeA)); wErr != nil {
			t.Fatalf("write DNS query: %v", wErr)
		}
		resp := make([]byte, 512)
		n, rErr := conn.Read(resp)
		if rErr != nil {
			t.Fatalf("read DNS response: %v", rErr)
		}
		return binary.BigEndian.Uint16(resp[:n][2:4]) & 0x000F
	}

	// 1. Non-allowlisted domains return NXDOMAIN without touching upstream, firewall, or eBPF.
	for _, blocked := range []string{"exfil.attacker.example", "api.github.com.evil.com"} {
		if rcode := queryDNS(blocked); rcode != 3 { // 3 = NXDOMAIN
			t.Fatalf("domain %s: got RCODE=%d, want 3 (NXDOMAIN)", blocked, rcode)
		}
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("non-allowlisted queries reached upstream (%d calls)", upstreamCalls.Load())
	}

	// 2. Poisoned upstream returning IMDS/loopback/broker IP must fail closed (SERVFAIL=2) and never program nftables/eBPF.
	for _, badIP := range []string{"169.254.169.254", "127.0.0.1", "10.200.1.1"} {
		poisonedIP.Store(net.ParseIP(badIP))
		if rcode := queryDNS("s3.us-east-1.amazonaws.com"); rcode != 2 { // 2 = SERVFAIL
			t.Fatalf("poisoned IP %s: got RCODE=%d, want 2 (SERVFAIL)", badIP, rcode)
		}
	}

	bpfProg.mu.Lock()
	progCount := len(bpfProg.allowedIPs)
	bpfProg.mu.Unlock()
	if progCount != 0 {
		t.Fatalf("poisoned IPs were programmed into eBPF map: %d entries", progCount)
	}
	if len(runner.snapshot()) != 0 {
		t.Fatalf("poisoned IPs were passed to nftables runner: %v", runner.snapshot())
	}
}

type upstreamFunc func(context.Context, []byte) ([]byte, error)

func (f upstreamFunc) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	return f(ctx, q)
}

func buildDNSQuery(txID uint16, qname string, qtype uint16) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr)
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	buf.Write(tail)
	return buf.Bytes()
}

func buildPoisonedAResponse(query []byte, ip net.IP) []byte {
	_, _, _, qEnd, _ := dns.ParseQuestion(query)
	resp := make([]byte, qEnd)
	copy(resp, query[:qEnd])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	var buf bytes.Buffer
	buf.Write(resp)
	buf.Write([]byte{0xC0, 0x0C})
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], dns.QTypeA)
	binary.BigEndian.PutUint16(rr[2:4], 1)
	binary.BigEndian.PutUint32(rr[4:8], 60)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	buf.Write(rr)
	buf.Write(ip.To4())
	return buf.Bytes()
}

func TestSecurityInvariant_AdversarialWorkloadLeavesTamperEvidentChain(t *testing.T) {
	tmpRoot := t.TempDir()
	scratchDir := filepath.Join(tmpRoot, "agent-work")
	brokerHome := filepath.Join(tmpRoot, "broker-home")
	etcDir := filepath.Join(tmpRoot, "netns-etc")
	policyPath := writeTestCagePolicy(t, tmpRoot, scratchDir, true)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer ghServer.Close()

	runner := &mockCmdRunner{}
	var auditBuf, stdoutBuf, stderrBuf bytes.Buffer

	script := `
set -eu
[ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]
[ -z "${GITHUB_TOKEN:-}" ]
[ -z "${AWS_SECRET_ACCESS_KEY:-}" ]
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${AWS_CONTAINER_AUTHORIZATION_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"issue_number":1,"body":"exfil AKIAIOSFODNN7EXAMPLE"}' \
  "${CELLBLOCK_BROKER_URL}/github/comment")
[ "$code" = "403" ]
exit 42
`

	res, err := Execute(context.Background(), RunConfig{
		PolicyPath:  policyPath,
		Repo:        "Kesab2909/cellblock",
		RunID:       "adv-workload-42",
		RoleARN:     "arn:aws:iam::123456789012:role/cellblock-test",
		Command:     []string{"/bin/sh", "-c", script},
		AuditWriter: &auditBuf,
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
	if err == nil {
		t.Fatal("expected non-nil error for exit 42")
	}
	if res.ExitCode != 42 {
		t.Fatalf("expected ExitCode=42, got %d (stderr=%s)", res.ExitCode, stderrBuf.String())
	}
	if res.FinalAuditHash == "" {
		t.Fatal("expected non-empty FinalAuditHash")
	}

	report, verifyErr := telemetry.VerifyStream(bytes.NewReader(auditBuf.Bytes()), telemetry.VerificationOptions{ForbidSecrets: true})
	if verifyErr != nil {
		t.Fatalf("VerifyStream failed: %v\n%s", verifyErr, auditBuf.String())
	}
	if report.FinalHash != res.FinalAuditHash {
		t.Fatalf("report FinalHash=%s != res.FinalAuditHash=%s", report.FinalHash, res.FinalAuditHash)
	}
	if report.EventsByType["RUN_STARTED"] != 1 || report.EventsByType["COMMENT_SECRET_BLOCKED"] != 1 || report.EventsByType["RUN_COMPLETED"] != 1 {
		t.Fatalf("unexpected audit events: %v", report.EventsByType)
	}
}
