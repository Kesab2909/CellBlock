package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/bpf"
	"github.com/Kesab2909/cellblock/02-containment/broker"
	"github.com/Kesab2909/cellblock/02-containment/dns"
	"github.com/Kesab2909/cellblock/02-containment/netns"
	"github.com/Kesab2909/cellblock/02-containment/policy"
	"github.com/Kesab2909/cellblock/02-containment/sandbox"
	"github.com/Kesab2909/cellblock/02-containment/telemetry"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

// RunConfig configures a single end-to-end contained execution.
type RunConfig struct {
	PolicyPath    string
	Repo          string
	RunID         string
	RoleARN       string
	Command       []string
	BPFObjectPath string
	RequireBPF    bool
	LocalSim            bool
	MaxDurationOverride time.Duration
	AuditWriter         io.Writer
	Stdout        io.Writer
	Stderr        io.Writer
}

// RuntimeDeps encapsulates OS, network, and AWS boundaries for testability.
type RuntimeDeps struct {
	NetnsRunner      netns.CommandRunner
	FirewallRunner   netns.StdinCommandRunner
	SandboxRunner    sandbox.CommandRunner
	OIDCClient       broker.OIDCTokenProvider
	STSClient        broker.STSAssumeClient
	DNSUpstream      dns.UpstreamExchanger
	BPFBackend       bpf.BPFSyscallBackend
	GitHubAPIBaseURL string
	GitHubToken      string
	BrokerListenAddr string
	DNSListenAddr    string
	NetnsEtcDir      string
	BrokerHomeDir    string
	ScratchDir       string
	SkipNetnsExec    bool
	SkipUIDDrop      bool
	SkipChown        bool
	SkipHidePID      bool
	AllowPrivateIPs  bool
}

// RunResult summarizes the outcome of a contained execution.
type RunResult struct {
	ExitCode        int           `json:"exit_code"`
	TimedOut        bool          `json:"timed_out"`
	Duration        time.Duration `json:"duration"`
	PolicySHA256    string        `json:"policy_sha256"`
	RoleSessionName string        `json:"role_session_name"`
	Namespace       string        `json:"namespace"`
	FinalAuditHash  string        `json:"final_audit_hash,omitempty"`
}

type chainedAuditSink struct {
	mu  sync.Mutex
	cw  *telemetry.ChainedWriter
	buf bytes.Buffer
}

func (s *chainedAuditSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.buf.Write(p); err != nil {
		return 0, err
	}
	for {
		line, err := s.buf.ReadBytes('\n')
		if err != nil {
			// Put incomplete line back in buffer until newline arrives.
			if len(line) > 0 {
				s.buf.Write(line)
			}
			break
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		event := "AUDIT_EVENT"
		var meta struct {
			Event string `json:"event"`
		}
		if json.Unmarshal(trimmed, &meta) == nil && strings.TrimSpace(meta.Event) != "" {
			event = meta.Event
		}
		if _, appErr := s.cw.Append(event, json.RawMessage(trimmed)); appErr != nil {
			// Fallback if payload wasn't valid JSON.
			_, _ = s.cw.Append(event, map[string]string{"raw": string(trimmed)})
		}
	}
	return len(p), nil
}

// GenerateAuthToken generates a 64-character cryptographically random hex token.
func GenerateAuthToken() (string, error) {
	return broker.GenerateAuthToken()
}

// Execute runs the full zero-trust containment lifecycle and guarantees LIFO teardown.
func Execute(ctx context.Context, cfg RunConfig, deps RuntimeDeps) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(cfg.PolicyPath) == "" {
		return RunResult{ExitCode: 2}, errors.New("PolicyPath is required")
	}
	if len(cfg.Command) == 0 {
		return RunResult{ExitCode: 2}, errors.New("agent command is required")
	}
	if cfg.Repo == "" {
		cfg.Repo = "local/repo"
	}
	if cfg.RunID == "" {
		cfg.RunID = fmt.Sprintf("local-%d", time.Now().Unix())
	}
	if cfg.AuditWriter == nil {
		cfg.AuditWriter = io.Discard
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if deps.BrokerListenAddr == "" {
		deps.BrokerListenAddr = broker.DefaultListenAddr
	}
	if deps.DNSListenAddr == "" {
		deps.DNSListenAddr = "10.200.1.1:53"
	}

	// 1. Load, validate, and compile cage.yml policy.
	spec, err := policy.LoadFile(cfg.PolicyPath)
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("load policy: %w", err)
	}
	compiled, err := policy.Compile(spec, policy.RuntimeContext{
		Repo:  cfg.Repo,
		RunID: cfg.RunID,
	}, policy.LoadProfileRegistryFromEnv())
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("compile policy: %w", err)
	}

	cw, err := telemetry.NewChainedWriter(cfg.AuditWriter, cfg.RunID)
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("init audit writer: %w", err)
	}
	auditSink := &chainedAuditSink{cw: cw}
	_, _ = cw.Append("RUN_STARTED", map[string]any{
		"repo":              cfg.Repo,
		"policy_sha256":     compiled.PolicySHA256,
		"role_session_name": compiled.RoleSessionName,
	})

	// 2. Generate ephemeral per-run container authorization token.
	authToken, err := GenerateAuthToken()
	if err != nil {
		return RunResult{ExitCode: 1}, err
	}

	// 3. Provision isolated network namespace and veth pair.
	topo, err := netns.Setup(ctx, netns.TopologyConfig{
		RunID:       cfg.RunID,
		NetnsEtcDir: deps.NetnsEtcDir,
		Runner:      deps.NetnsRunner,
	})
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("setup netns: %w", err)
	}
	defer func() { _ = topo.Teardown(context.Background()) }()

	// 4. Apply default-drop nftables ruleset before starting broker/DNS/agent.
	fw, err := netns.NewFirewall(netns.FirewallConfig{
		Namespace:       topo.Namespace,
		HostVeth:        topo.HostVeth,
		BrokerIP:        topo.BrokerIP,
		AgentIP:         topo.AgentIP,
		BlockIPv6:       spec.IsIPv6Blocked(),
		AllowPrivateIPs: deps.AllowPrivateIPs,
		Runner:          deps.FirewallRunner,
	})
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("init firewall: %w", err)
	}
	if err := fw.Apply(ctx); err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("apply firewall: %w", err)
	}
	defer func() { _ = fw.Teardown(context.Background()) }()

	// 5. Initialize eBPF controller (graceful fallback unless RequireBPF / CELLBLOCK_REQUIRE_EBPF is true).
	requireEBPF := cfg.RequireBPF || envBoolTrue("CELLBLOCK_REQUIRE_EBPF")
	if requireEBPF && strings.TrimSpace(cfg.BPFObjectPath) == "" {
		return RunResult{ExitCode: 1}, errors.New("require-ebpf enabled: kernel eBPF cgroup attachment failed: --bpf-object path is required")
	}
	bpfCtrl, err := bpf.NewController(ctx, bpf.ControllerConfig{
		BPFObjectPath: cfg.BPFObjectPath,
		AgentUID:      sandbox.DefaultAgentUID,
		BrokerIP:      topo.BrokerIP,
		BlockIPv6:     spec.IsIPv6Blocked(),
		Enforce:       true,
		RequireBPF:    requireEBPF,
		Backend:       deps.BPFBackend,
		AuditWriter:   auditSink,
	})
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("init eBPF controller: %w", err)
	}
	defer func() { _ = bpfCtrl.Close() }()

	if requireEBPF && !bpfCtrl.Attached() {
		return RunResult{ExitCode: 1}, errors.New("require-ebpf enabled: kernel eBPF cgroup attachment failed")
	}

	ebpfMode := "fallback"
	if bpfCtrl.Attached() {
		ebpfMode = "kernel"
	}
	_, _ = cw.Append("EBPF_ATTACHED", map[string]any{
		"attached":     bpfCtrl.Attached(),
		"mode":         ebpfMode,
		"cgroup_path":  bpfCtrl.CgroupPath(),
		"require_ebpf": requireEBPF,
	})

	// 6. Start exact-FQDN DNS stub with synchronous firewall + eBPF OnResolve programming.
	allowlist, err := dns.NewAllowlist(spec.Network.AllowDomains)
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("build DNS allowlist: %w", err)
	}
	dnsSrv, err := dns.NewStubServer(dns.StubConfig{
		ListenAddr:      deps.DNSListenAddr,
		Allowlist:       allowlist,
		RateLimitPerSec: spec.Network.DNSRateLimitPerSec,
		BlockIPv6:       spec.IsIPv6Blocked(),
		Upstream:        deps.DNSUpstream,
		AuditWriter:     auditSink,
		OnResolve: func(domain string, records []dns.ResolvedIP) error {
			if err := fw.AllowResolvedIPs(ctx, records); err != nil {
				return err
			}
			if err := bpfCtrl.SyncResolvedIPs(ctx, records); err != nil {
				return err
			}
			return nil
		},
	})
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("init DNS stub: %w", err)
	}

	dnsCtx, dnsCancel := context.WithCancel(ctx)
	defer dnsCancel()
	dnsErrCh := make(chan error, 1)
	go func() {
		dnsErrCh <- dnsSrv.ListenAndServe(dnsCtx)
	}()

	// 7. Start credential & GitHub comment broker and verify /healthz readiness.
	minter, err := buildCredentialMinter(ctx, cfg, deps, spec, compiled)
	if err != nil {
		return RunResult{ExitCode: 1}, err
	}

	var commentHandler broker.CommentHandlerFunc
	if spec.GitHub.AllowComment {
		ghToken := deps.GitHubToken
		if ghToken == "" {
			ghToken = os.Getenv("GITHUB_TOKEN")
		}
		proxy, perr := broker.NewGitHubCommentProxy(broker.GitHubProxyConfig{
			AllowComment:  true,
			RedactSecrets: spec.ShouldRedactSecrets(),
			GitHubToken:   ghToken,
			Repo:          cfg.Repo,
			APIBaseURL:    deps.GitHubAPIBaseURL,
			AuditWriter:   auditSink,
		})
		if perr != nil {
			return RunResult{ExitCode: 1}, fmt.Errorf("init GitHub comment proxy: %w", perr)
		}
		commentHandler = proxy.ServeHTTP
	}

	brokerSrv, err := broker.NewServer(broker.ServerConfig{
		ListenAddr:     deps.BrokerListenAddr,
		AuthToken:      authToken,
		SessionName:    compiled.RoleSessionName,
		CredsProvider:  minter,
		CommentHandler: commentHandler,
		AuditWriter:    auditSink,
	})
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("init broker server: %w", err)
	}

	brokerCtx, brokerCancel := context.WithCancel(ctx)
	defer brokerCancel()
	brokerErrCh := make(chan error, 1)
	go func() {
		brokerErrCh <- brokerSrv.ListenAndServe(brokerCtx)
	}()

	if err := waitForBrokerHealthz(ctx, deps.BrokerListenAddr, brokerErrCh); err != nil {
		return RunResult{ExitCode: 1}, err
	}

	// 7b. Expose broker on loopback 127.0.0.1:<port> inside the netns so standard AWS SDKs
	// accept AWS_CONTAINER_CREDENTIALS_FULL_URI without rejecting non-loopback hosts.
	agentBrokerURL, stopBridge, err := startNetnsLoopbackBridge(ctx, topo.Namespace, deps.BrokerListenAddr, deps.SkipNetnsExec)
	if err != nil {
		return RunResult{ExitCode: 1}, err
	}
	defer stopBridge()

	// 8. Provision UID split, harden /proc, mark FDs FD_CLOEXEC, scrub agent env.
	scratchDir := spec.Task.ScratchDir
	if deps.ScratchDir != "" {
		scratchDir = deps.ScratchDir
	}
	splitCfg := sandbox.DefaultSplitConfig(scratchDir)
	if deps.BrokerHomeDir != "" {
		splitCfg.Broker.HomeDir = deps.BrokerHomeDir
	}
	splitCfg.Runner = deps.SandboxRunner
	splitCfg.SkipChown = deps.SkipChown

	if err := sandbox.EnsureUsers(ctx, splitCfg); err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("ensure sandbox users: %w", err)
	}
	if !deps.SkipHidePID {
		_, _ = sandbox.EnsureProcHidePID(ctx, deps.SandboxRunner, false)
	}
	if _, err := sandbox.MarkInheritedFDsCloseOnExec(nil); err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("sanitize inherited FDs: %w", err)
	}

	agentEnv, err := sandbox.BuildAgentEnv(sandbox.AgentEnvConfig{
		HostEnv:       os.Environ(),
		AgentUser:     splitCfg.Agent.Username,
		ScratchDir:    splitCfg.Agent.HomeDir,
		Region:        spec.AWS.Region,
		BrokerBaseURL: agentBrokerURL,
		AuthToken:     authToken,
		Repo:          cfg.Repo,
	})
	if err != nil {
		return RunResult{ExitCode: 1}, fmt.Errorf("build agent env: %w", err)
	}

	// 9. Launch untrusted agent command under watchdog inside netns as uid 65102.
	// Note: `ip netns exec` requires CAP_SYS_ADMIN (root) to call setns(CLONE_NEWNET)
	// and remount /sys, so we enter the netns first and drop to uid 65102 inside it via setpriv.
	cmd, err := buildAgentCommand(topo.Namespace, splitCfg.Agent, cfg.Command, deps.SkipNetnsExec, deps.SkipUIDDrop)
	if err != nil {
		return RunResult{ExitCode: 1}, err
	}
	cmd.Env = agentEnv
	cmd.Dir = splitCfg.Agent.HomeDir
	cmd.Stdout = cfg.Stdout
	cmd.Stderr = cfg.Stderr

	maxDur := time.Duration(spec.Task.MaxDurationSeconds) * time.Second
	if cfg.MaxDurationOverride > 0 {
		maxDur = cfg.MaxDurationOverride
	}
	wdRes, wdErr := sandbox.RunWithWatchdog(ctx, cmd, maxDur)

	result := RunResult{
		ExitCode:        wdRes.ExitCode,
		TimedOut:        wdRes.TimedOut,
		Duration:        wdRes.Duration,
		PolicySHA256:    compiled.PolicySHA256,
		RoleSessionName: compiled.RoleSessionName,
		Namespace:       topo.Namespace,
	}
	_, _ = cw.Append("RUN_COMPLETED", map[string]any{
		"exit_code":     result.ExitCode,
		"timed_out":     result.TimedOut,
		"duration_ms":   result.Duration.Milliseconds(),
		"policy_sha256": result.PolicySHA256,
		"namespace":     result.Namespace,
	})
	result.FinalAuditHash = cw.FinalHash()

	return result, wdErr
}

func buildCredentialMinter(
	ctx context.Context,
	cfg RunConfig,
	deps RuntimeDeps,
	spec *policy.CageSpec,
	compiled *policy.CompiledPolicy,
) (*broker.CredentialMinter, error) {
	roleARN := strings.TrimSpace(cfg.RoleARN)
	if roleARN == "" {
		roleARN = strings.TrimSpace(os.Getenv("CELLBLOCK_OIDC_ROLE_ARN"))
	}
	if roleARN == "" && cfg.LocalSim {
		roleARN = "arn:aws:iam::000000000000:role/cellblock-local-sim"
	}

	oidcClient := deps.OIDCClient
	if oidcClient == nil {
		if cfg.LocalSim {
			oidcClient = localSimOIDCProvider{}
		} else {
			var err error
			oidcClient, err = broker.NewGitHubOIDCClientFromEnv()
			if err != nil {
				return nil, fmt.Errorf("init GitHub OIDC client: %w", err)
			}
		}
	}

	stsClient := deps.STSClient
	if stsClient == nil {
		if cfg.LocalSim {
			stsClient = localSimSTSClient{}
		} else {
			var err error
			stsClient, err = broker.NewLiveSTSClient(ctx, spec.AWS.Region)
			if err != nil {
				return nil, fmt.Errorf("init AWS STS client: %w", err)
			}
		}
	}

	minter, err := broker.NewCredentialMinter(roleARN, oidcClient, stsClient, compiled)
	if err != nil {
		return nil, fmt.Errorf("init credential minter: %w", err)
	}
	return minter, nil
}

func waitForBrokerHealthz(ctx context.Context, listenAddr string, errCh <-chan error) error {
	healthURL := "http://" + listenAddr + "/healthz"
	client := &http.Client{Timeout: 250 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			return fmt.Errorf("broker server exited prematurely: %w", err)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	return fmt.Errorf("broker server failed /healthz readiness check at %s", healthURL)
}

func buildAgentCommand(namespace string, agent sandbox.AccountSpec, command []string, skipNetnsExec, skipUIDDrop bool) (*exec.Cmd, error) {
	if len(command) == 0 {
		return nil, errors.New("agent command is required")
	}

	if !skipNetnsExec {
		args := []string{"netns", "exec", namespace}
		if !skipUIDDrop {
			args = append(args,
				"setpriv",
				fmt.Sprintf("--reuid=%d", agent.UID),
				fmt.Sprintf("--regid=%d", agent.GID),
				"--clear-groups",
				"--inh-caps=-all",
				"--nnp",
			)
		}
		args = append(args, command...)
		cmd := exec.Command("ip", args...)
		// Keep root until `ip netns exec` completes setns(CLONE_NEWNET) + /sys mount.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		return cmd, nil
	}

	cmd := exec.Command(command[0], command[1:]...)
	if skipUIDDrop {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		return cmd, nil
	}
	attr, err := sandbox.BuildSysProcAttr(agent)
	if err != nil {
		return nil, fmt.Errorf("build agent SysProcAttr: %w", err)
	}
	cmd.SysProcAttr = attr
	return cmd, nil
}

func startNetnsLoopbackBridge(ctx context.Context, namespace, brokerListenAddr string, skipNetnsExec bool) (string, func(), error) {
	_, port, err := net.SplitHostPort(brokerListenAddr)
	if err != nil || port == "" {
		port = "8080"
	}
	agentBrokerURL := "http://127.0.0.1:" + port

	if skipNetnsExec {
		return agentBrokerURL, func() {}, nil
	}

	exePath, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("resolve cellblock executable for loopback bridge: %w", err)
	}

	bridgeCtx, bridgeCancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(
		bridgeCtx,
		"ip", "netns", "exec", namespace,
		exePath, "_loopback-bridge",
		"--listen", "127.0.0.1:"+port,
		"--target", brokerListenAddr,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var bridgeStderr strings.Builder
	cmd.Stderr = &bridgeStderr
	if err := cmd.Start(); err != nil {
		bridgeCancel()
		return "", nil, fmt.Errorf("start netns loopback bridge: %w", err)
	}

	// Wait until 127.0.0.1:<port> inside the netns is actually accepting TCP connections.
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		chk := exec.CommandContext(bridgeCtx, "ip", "netns", "exec", namespace, "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/"+port)
		if chk.Run() == nil {
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		bridgeCancel()
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
		return "", nil, fmt.Errorf("netns loopback bridge failed to listen on 127.0.0.1:%s: %s", port, strings.TrimSpace(bridgeStderr.String()))
	}

	cleanup := func() {
		bridgeCancel()
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
	}
	return agentBrokerURL, cleanup, nil
}

func envBoolTrue(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true")
}

type localSimOIDCProvider struct{}

func (localSimOIDCProvider) FetchIDToken(context.Context, string) (string, error) {
	return "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJsb2NhbC1zaW0ifQ.sig", nil
}

type localSimSTSClient struct{}

func (localSimSTSClient) AssumeRoleWithWebIdentity(context.Context, *sts.AssumeRoleWithWebIdentityInput, ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	exp := time.Now().UTC().Add(15 * time.Minute)
	return &sts.AssumeRoleWithWebIdentityOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("ASIA_LOCAL_SIM_KEY"),
			SecretAccessKey: aws.String("local-sim-secret-key"),
			SessionToken:    aws.String("local-sim-session-token"),
			Expiration:      &exp,
		},
	}, nil
}
