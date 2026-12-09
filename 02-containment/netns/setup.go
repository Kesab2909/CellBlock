package netns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	defaultBrokerCIDR  = "10.200.1.1/30"
	defaultAgentCIDR   = "10.200.1.2/30"
	defaultBrokerIP    = "10.200.1.1"
	defaultNetnsEtcDir = "/etc/netns"
	maxIfNameLen       = 15
)

var validNetNameRe = regexp.MustCompile(`^[a-z0-9-]{3,15}$`)

// CommandRunner abstracts OS command execution for network namespace provisioning.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner executes commands via os/exec.
type ExecRunner struct{}

// Run executes name with args under ctx and returns combined stdout/stderr.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// TopologyConfig configures the isolated network namespace and veth pair.
type TopologyConfig struct {
	RunID       string
	BrokerCIDR  string
	AgentCIDR   string
	BrokerIP    string
	NetnsEtcDir string
	Runner      CommandRunner
}

// Topology describes an active isolated network namespace and veth pair.
type Topology struct {
	Namespace      string
	HostVeth       string
	AgentVeth      string
	BrokerIP       string
	AgentIP        string
	ResolvConfPath string
	netnsEtcDir    string
	runner         CommandRunner
}

// DeriveNames deterministically derives Linux-safe (<= 15 chars, ^[a-z0-9-]{3,15}$)
// namespace and veth interface names from runID.
func DeriveNames(runID string) (nsName, hostVeth, agentVeth string, err error) {
	trimmed := strings.TrimSpace(runID)
	if trimmed == "" {
		return "", "", "", errors.New("runID must not be empty")
	}

	sum := sha256.Sum256([]byte(trimmed))
	short := hex.EncodeToString(sum[:])

	nsName = "cb-" + short[:10]
	hostVeth = "veth-h-" + short[:7]
	agentVeth = "veth-c-" + short[:7]

	for _, candidate := range []string{nsName, hostVeth, agentVeth} {
		if len(candidate) > maxIfNameLen || !validNetNameRe.MatchString(candidate) {
			return "", "", "", fmt.Errorf("derived invalid interface/netns name %q", candidate)
		}
	}
	return nsName, hostVeth, agentVeth, nil
}

// Setup provisions the isolated network namespace, /30 veth pair, routing, sysctls,
// and /etc/netns/<ns>/resolv.conf override. On any intermediate failure it rolls back
// partial state via Teardown before returning the error.
func Setup(ctx context.Context, cfg TopologyConfig) (*Topology, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.BrokerCIDR == "" {
		cfg.BrokerCIDR = defaultBrokerCIDR
	}
	if cfg.AgentCIDR == "" {
		cfg.AgentCIDR = defaultAgentCIDR
	}
	if cfg.BrokerIP == "" {
		cfg.BrokerIP = defaultBrokerIP
	}
	if cfg.NetnsEtcDir == "" {
		cfg.NetnsEtcDir = defaultNetnsEtcDir
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}

	if _, _, err := net.ParseCIDR(cfg.BrokerCIDR); err != nil {
		return nil, fmt.Errorf("invalid BrokerCIDR %q: %w", cfg.BrokerCIDR, err)
	}
	agentIP, _, err := net.ParseCIDR(cfg.AgentCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid AgentCIDR %q: %w", cfg.AgentCIDR, err)
	}
	if net.ParseIP(cfg.BrokerIP) == nil {
		return nil, fmt.Errorf("invalid BrokerIP %q", cfg.BrokerIP)
	}

	nsName, hostVeth, agentVeth, err := DeriveNames(cfg.RunID)
	if err != nil {
		return nil, err
	}

	resolvPath := filepath.Join(cfg.NetnsEtcDir, nsName, "resolv.conf")
	topo := &Topology{
		Namespace:      nsName,
		HostVeth:       hostVeth,
		AgentVeth:      agentVeth,
		BrokerIP:       cfg.BrokerIP,
		AgentIP:        agentIP.String(),
		ResolvConfPath: resolvPath,
		netnsEtcDir:    cfg.NetnsEtcDir,
		runner:         cfg.Runner,
	}

	rollback := func(cause error) (*Topology, error) {
		_ = topo.Teardown(ctx)
		return nil, cause
	}

	if err := os.MkdirAll(filepath.Dir(resolvPath), 0o755); err != nil {
		return rollback(fmt.Errorf("create netns resolv.conf dir: %w", err))
	}
	resolvContent := fmt.Sprintf("nameserver %s\noptions edns0 single-request-reopen\n", cfg.BrokerIP)
	if err := os.WriteFile(resolvPath, []byte(resolvContent), 0o644); err != nil {
		return rollback(fmt.Errorf("write netns resolv.conf: %w", err))
	}

	steps := []struct {
		name string
		args []string
	}{
		{"ip", []string{"netns", "add", nsName}},
		{"ip", []string{"link", "add", hostVeth, "type", "veth", "peer", "name", agentVeth}},
		{"ip", []string{"link", "set", agentVeth, "netns", nsName}},
		{"ip", []string{"addr", "add", cfg.BrokerCIDR, "dev", hostVeth}},
		{"ip", []string{"link", "set", hostVeth, "up"}},
		{"sysctl", []string{"-w", fmt.Sprintf("net.ipv4.conf.%s.rp_filter=1", hostVeth)}},
		{"sysctl", []string{"-w", "net.ipv4.ip_forward=1"}},
		{"ip", []string{"netns", "exec", nsName, "ip", "link", "set", "lo", "up"}},
		{"ip", []string{"netns", "exec", nsName, "ip", "addr", "add", cfg.AgentCIDR, "dev", agentVeth}},
		{"ip", []string{"netns", "exec", nsName, "ip", "link", "set", agentVeth, "up"}},
		{"ip", []string{"netns", "exec", nsName, "ip", "route", "add", "default", "via", cfg.BrokerIP, "dev", agentVeth}},
	}

	for _, step := range steps {
		if _, err := cfg.Runner.Run(ctx, step.name, step.args...); err != nil {
			return rollback(err)
		}
	}

	return topo, nil
}

// Teardown idempotently removes /etc/netns/<ns>, the host veth device, and the network namespace.
func (t *Topology) Teardown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var errs []error

	if t.netnsEtcDir != "" && t.Namespace != "" {
		nsDir := filepath.Join(t.netnsEtcDir, t.Namespace)
		if err := os.RemoveAll(nsDir); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", nsDir, err))
		}
	}

	if t.runner != nil {
		if t.HostVeth != "" {
			if out, err := t.runner.Run(ctx, "ip", "link", "del", t.HostVeth); err != nil && !isBenignTeardownErr(err, out) {
				errs = append(errs, fmt.Errorf("delete host veth %s: %w", t.HostVeth, err))
			}
		}
		if t.Namespace != "" {
			if out, err := t.runner.Run(ctx, "ip", "netns", "del", t.Namespace); err != nil && !isBenignTeardownErr(err, out) {
				errs = append(errs, fmt.Errorf("delete netns %s: %w", t.Namespace, err))
			}
		}
	}

	return errors.Join(errs...)
}

func isBenignTeardownErr(err error, out []byte) bool {
	msg := strings.ToLower(err.Error() + " " + string(out))
	return strings.Contains(msg, "cannot find device") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "no such device") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "cannot remove namespace file")
}
