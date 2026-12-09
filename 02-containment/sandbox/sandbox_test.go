package sandbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSandbox_SubprocessDoesNotInheritSecretFD(t *testing.T) {
	secretPath := filepath.Join(t.TempDir(), "secret-oidc-token.txt")
	f, err := os.OpenFile(secretPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open secret file: %v", err)
	}
	defer f.Close()

	if _, err := f.WriteString("super-secret-oidc-jwt"); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	secretFD := int(f.Fd())
	if secretFD < 3 {
		t.Fatalf("expected secretFD >= 3, got %d", secretFD)
	}

	if _, err := MarkInheritedFDsCloseOnExec(nil); err != nil {
		t.Fatalf("MarkInheritedFDsCloseOnExec error: %v", err)
	}

	agentEnv, err := BuildAgentEnv(AgentEnvConfig{
		HostEnv: []string{
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN=secret-oidc-token",
			"GITHUB_TOKEN=ghs_secret_github_token",
			"LD_PRELOAD=/tmp/evil.so",
		},
		ScratchDir: t.TempDir(),
		AuthToken:  "0123456789abcdef0123456789abcdef",
		Repo:       "Kesab2909/cellblock",
	})
	if err != nil {
		t.Fatalf("BuildAgentEnv error: %v", err)
	}

	var stdout bytes.Buffer
	cmd := exec.Command("/bin/sh", "-c", "echo FD_START; ls -1 /proc/self/fd; echo FD_END; env")
	cmd.Env = agentEnv
	cmd.Stdout = &stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	res, err := RunWithWatchdog(context.Background(), cmd, 5*time.Second)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("subprocess failed: res=%+v err=%v output=%s", res, err, stdout.String())
	}

	out := stdout.String()
	startIdx := strings.Index(out, "FD_START\n")
	endIdx := strings.Index(out, "\nFD_END\n")
	if startIdx < 0 || endIdx < 0 || endIdx <= startIdx {
		t.Fatalf("unexpected subprocess output format:\n%s", out)
	}

	fdSection := out[startIdx+len("FD_START\n") : endIdx]
	secretFDStr := strconv.Itoa(secretFD)
	for _, line := range strings.Split(fdSection, "\n") {
		if strings.TrimSpace(line) == secretFDStr {
			t.Fatalf("secret FD %s leaked into child /proc/self/fd:\n%s", secretFDStr, fdSection)
		}
	}

	envSection := out[endIdx+len("\nFD_END\n"):]
	if !strings.Contains(envSection, "AWS_CONTAINER_CREDENTIALS_FULL_URI=http://10.200.1.1:8080/creds") {
		t.Errorf("expected AWS_CONTAINER_CREDENTIALS_FULL_URI in child env, got:\n%s", envSection)
	}
	for _, leaked := range []string{"ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN", "LD_PRELOAD"} {
		if strings.Contains(envSection, leaked) {
			t.Errorf("secret env var %s leaked into child env:\n%s", leaked, envSection)
		}
	}
}

func TestSandbox_WatchdogKillsBackgroundGrandchild(t *testing.T) {
	var stdout bytes.Buffer
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & pid=$!; echo $pid; wait")
	cmd.Stdout = &stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	res, err := RunWithWatchdog(context.Background(), cmd, 150*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if !res.TimedOut || res.ExitCode != TimeoutExitCode {
		t.Fatalf("RunWithWatchdog = %+v, want TimedOut=true ExitCode=%d", res, TimeoutExitCode)
	}

	pidStr := strings.TrimSpace(stdout.String())
	childPID, convErr := strconv.Atoi(pidStr)
	if convErr != nil || childPID <= 0 {
		t.Fatalf("failed to parse background grandchild PID from %q: %v", pidStr, convErr)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		killErr := syscall.Kill(childPID, 0)
		if errors.Is(killErr, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
			t.Fatalf("background grandchild PID %d survived watchdog SIGKILL (kill 0 err=%v)", childPID, killErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSandbox_FullSplitPreparation(t *testing.T) {
	ctx := context.Background()
	tmpRoot := t.TempDir()
	agentScratch := filepath.Join(tmpRoot, "agent-work")
	brokerHome := filepath.Join(tmpRoot, "broker-home")

	runner := &mockRunner{}
	splitCfg := DefaultSplitConfig(agentScratch)
	splitCfg.Broker.HomeDir = brokerHome
	splitCfg.Runner = runner
	splitCfg.SkipChown = true

	if err := ValidateSplit(splitCfg.Broker, splitCfg.Agent); err != nil {
		t.Fatalf("ValidateSplit error: %v", err)
	}
	if err := EnsureUsers(ctx, splitCfg); err != nil {
		t.Fatalf("EnsureUsers error: %v", err)
	}

	brokerAttr, err := BuildSysProcAttr(splitCfg.Broker)
	if err != nil {
		t.Fatalf("BuildSysProcAttr(broker) error: %v", err)
	}
	agentAttr, err := BuildSysProcAttr(splitCfg.Agent)
	if err != nil {
		t.Fatalf("BuildSysProcAttr(agent) error: %v", err)
	}
	if brokerAttr.Credential.Uid == agentAttr.Credential.Uid {
		t.Fatalf("broker and agent must have distinct UIDs, both got %d", brokerAttr.Credential.Uid)
	}

	hostEnv := []string{
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://oidc.example.com",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=oidc-secret-token",
		"GITHUB_TOKEN=ghs_secret",
		"GITHUB_REPOSITORY=Kesab2909/cellblock",
		"AWS_SECRET_ACCESS_KEY=ambient-key-must-be-stripped",
	}

	brokerEnv, err := BuildBrokerEnv(BrokerEnvConfig{
		HostEnv:            hostEnv,
		BrokerUser:         splitCfg.Broker.Username,
		HomeDir:            splitCfg.Broker.HomeDir,
		AllowGitHubComment: false,
	})
	if err != nil {
		t.Fatalf("BuildBrokerEnv error: %v", err)
	}
	brokerMap := envSliceToMap(brokerEnv)
	if brokerMap["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] != "oidc-secret-token" {
		t.Errorf("broker missing OIDC token")
	}
	if _, ok := brokerMap["GITHUB_TOKEN"]; ok {
		t.Errorf("broker should not receive GITHUB_TOKEN when AllowGitHubComment=false")
	}
	if _, ok := brokerMap["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Errorf("broker should not receive ambient AWS_SECRET_ACCESS_KEY")
	}

	agentEnv, err := BuildAgentEnv(AgentEnvConfig{
		HostEnv:    hostEnv,
		AgentUser:  splitCfg.Agent.Username,
		ScratchDir: splitCfg.Agent.HomeDir,
		AuthToken:  "fedcba9876543210fedcba9876543210",
		Repo:       "Kesab2909/cellblock",
	})
	if err != nil {
		t.Fatalf("BuildAgentEnv error: %v", err)
	}
	agentMap := envSliceToMap(agentEnv)
	if _, ok := agentMap["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]; ok {
		t.Errorf("agent must never receive ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	}
	if agentMap["HOME"] != agentScratch {
		t.Errorf("agent HOME = %q, want %q", agentMap["HOME"], agentScratch)
	}

	// DefaultSplitConfig("") uses /tmp/cellblock-work
	defCfg := DefaultSplitConfig("")
	if defCfg.Agent.HomeDir != "/tmp/cellblock-work" {
		t.Errorf("DefaultSplitConfig(\"\").Agent.HomeDir = %q", defCfg.Agent.HomeDir)
	}

	// ExecRunner.Run
	if _, err := (ExecRunner{}).Run(ctx, "true"); err != nil {
		t.Errorf("ExecRunner.Run(true) error: %v", err)
	}
	if _, err := (ExecRunner{}).Run(ctx, "false"); err == nil {
		t.Error("expected ExecRunner.Run(false) to fail")
	}

	// Watchdog edge cases: nil cmd and nonexistent binary
	if _, err := RunWithWatchdog(ctx, nil, time.Second); err == nil {
		t.Error("expected RunWithWatchdog(nil) to fail")
	}
	if _, err := RunWithWatchdog(ctx, exec.Command("/nonexistent-cellblock-binary"), time.Second); err == nil {
		t.Error("expected RunWithWatchdog(nonexistent) to fail")
	}

	// BuildBrokerEnv newline injection check
	if _, err := BuildBrokerEnv(BrokerEnvConfig{BrokerUser: "bad\nuser"}); err == nil {
		t.Error("expected BuildBrokerEnv newline in BrokerUser to fail")
	}
}
