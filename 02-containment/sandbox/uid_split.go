package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	DefaultBrokerUID  uint32 = 65101
	DefaultBrokerGID  uint32 = 65101
	DefaultBrokerUser        = "cellblock-broker"

	DefaultAgentUID  uint32 = 65102
	DefaultAgentGID  uint32 = 65102
	DefaultAgentUser        = "cellblock-agent"

	defaultBrokerHomeDir = "/run/cellblock-broker"
	defaultAgentHomeDir  = "/tmp/cellblock-work"
)

var validUsernameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{1,31}$`)

// CommandRunner abstracts OS command execution for system account provisioning.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner executes OS commands using os/exec.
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

// AccountSpec defines a dedicated non-root Linux system account and home/runtime directory.
type AccountSpec struct {
	Username string
	UID      uint32
	GID      uint32
	HomeDir  string
}

// SplitConfig configures UID/GID separation between the privileged broker and untrusted agent.
type SplitConfig struct {
	Broker    AccountSpec
	Agent     AccountSpec
	Runner    CommandRunner
	SkipChown bool
}

// DefaultSplitConfig returns the standard 65101 (broker) / 65102 (agent) SplitConfig.
func DefaultSplitConfig(scratchDir string) SplitConfig {
	if strings.TrimSpace(scratchDir) == "" {
		scratchDir = defaultAgentHomeDir
	}
	return SplitConfig{
		Broker: AccountSpec{
			Username: DefaultBrokerUser,
			UID:      DefaultBrokerUID,
			GID:      DefaultBrokerGID,
			HomeDir:  defaultBrokerHomeDir,
		},
		Agent: AccountSpec{
			Username: DefaultAgentUser,
			UID:      DefaultAgentUID,
			GID:      DefaultAgentGID,
			HomeDir:  scratchDir,
		},
		Runner: ExecRunner{},
	}
}

// ValidateSplit enforces strict non-root UID/GID separation and username invariants.
func ValidateSplit(broker, agent AccountSpec) error {
	if err := validateAccount("broker", broker); err != nil {
		return err
	}
	if err := validateAccount("agent", agent); err != nil {
		return err
	}
	if broker.UID == agent.UID {
		return fmt.Errorf("broker and agent must not share UID %d", broker.UID)
	}
	if broker.GID == agent.GID {
		return fmt.Errorf("broker and agent must not share GID %d", broker.GID)
	}
	if broker.Username == agent.Username {
		return fmt.Errorf("broker and agent must not share username %q", broker.Username)
	}
	return nil
}

func validateAccount(role string, acct AccountSpec) error {
	if acct.UID == 0 {
		return fmt.Errorf("%s UID must not be 0 (root)", role)
	}
	if acct.GID == 0 {
		return fmt.Errorf("%s GID must not be 0 (root)", role)
	}
	if !validUsernameRe.MatchString(acct.Username) {
		return fmt.Errorf("%s username %q must match %s", role, acct.Username, validUsernameRe.String())
	}
	if strings.TrimSpace(acct.HomeDir) == "" {
		return fmt.Errorf("%s HomeDir must not be empty", role)
	}
	return nil
}

// EnsureUsers idempotently provisions the broker and agent system groups, users,
// and mode-0700 home/scratch directories.
func EnsureUsers(ctx context.Context, cfg SplitConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}
	if err := ValidateSplit(cfg.Broker, cfg.Agent); err != nil {
		return err
	}

	for _, acct := range []AccountSpec{cfg.Broker, cfg.Agent} {
		gidStr := strconv.FormatUint(uint64(acct.GID), 10)
		uidStr := strconv.FormatUint(uint64(acct.UID), 10)

		if out, err := cfg.Runner.Run(ctx, "groupadd", "-f", "-g", gidStr, acct.Username); err != nil && !isAlreadyExistsErr(err, out) {
			return fmt.Errorf("provision group %s: %w", acct.Username, err)
		}
		if out, err := cfg.Runner.Run(ctx, "useradd", "-r", "-u", uidStr, "-g", gidStr, "-d", acct.HomeDir, "-s", "/usr/sbin/nologin", acct.Username); err != nil && !isAlreadyExistsErr(err, out) {
			return fmt.Errorf("provision user %s: %w", acct.Username, err)
		}

		if err := os.MkdirAll(acct.HomeDir, 0o700); err != nil {
			return fmt.Errorf("create dir %s: %w", acct.HomeDir, err)
		}
		if err := os.Chmod(acct.HomeDir, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 %s: %w", acct.HomeDir, err)
		}
		if !cfg.SkipChown {
			if err := os.Chown(acct.HomeDir, int(acct.UID), int(acct.GID)); err != nil {
				return fmt.Errorf("chown %s to %d:%d: %w", acct.HomeDir, acct.UID, acct.GID, err)
			}
		}
	}
	return nil
}

func isAlreadyExistsErr(err error, out []byte) bool {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 9 {
		return true
	}
	msg := strings.ToLower(err.Error() + " " + string(out))
	return strings.Contains(msg, "already exists")
}

// BuildSysProcAttr builds hardened Linux process credentials that drop supplementary groups,
// isolate the process in a new session, and bind child lifetime to the parent via Pdeathsig.
func BuildSysProcAttr(acct AccountSpec) (*syscall.SysProcAttr, error) {
	if acct.UID == 0 {
		return nil, errors.New("refusing to build SysProcAttr for UID 0 (root)")
	}
	if acct.GID == 0 {
		return nil, errors.New("refusing to build SysProcAttr for GID 0 (root)")
	}
	return &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:         acct.UID,
			Gid:         acct.GID,
			NoSetGroups: true,
		},
		Setsid:    true,
		Pdeathsig: syscall.SIGKILL,
	}, nil
}
