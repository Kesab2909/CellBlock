package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
)

type recordedCall struct {
	name string
	args []string
}

func (c recordedCall) String() string {
	return c.name + " " + strings.Join(c.args, " ")
}

type mockRunner struct {
	mu    sync.Mutex
	calls []recordedCall
	fn    func(call recordedCall) ([]byte, error)
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	call := recordedCall{name: name, args: append([]string(nil), args...)}
	m.mu.Lock()
	m.calls = append(m.calls, call)
	m.mu.Unlock()
	if m.fn != nil {
		return m.fn(call)
	}
	return nil, nil
}

func TestValidateSplit_RejectsUnsafeAccounts(t *testing.T) {
	validBroker := AccountSpec{Username: DefaultBrokerUser, UID: DefaultBrokerUID, GID: DefaultBrokerGID, HomeDir: "/run/cellblock-broker"}
	validAgent := AccountSpec{Username: DefaultAgentUser, UID: DefaultAgentUID, GID: DefaultAgentGID, HomeDir: "/tmp/cellblock-work"}

	if err := ValidateSplit(validBroker, validAgent); err != nil {
		t.Fatalf("ValidateSplit(valid) unexpected error: %v", err)
	}

	tests := []struct {
		name   string
		broker AccountSpec
		agent  AccountSpec
	}{
		{
			name:   "broker_uid_zero",
			broker: AccountSpec{Username: DefaultBrokerUser, UID: 0, GID: DefaultBrokerGID, HomeDir: "/run/cellblock-broker"},
			agent:  validAgent,
		},
		{
			name:   "agent_uid_zero",
			broker: validBroker,
			agent:  AccountSpec{Username: DefaultAgentUser, UID: 0, GID: DefaultAgentGID, HomeDir: "/tmp/cellblock-work"},
		},
		{
			name:   "broker_gid_zero",
			broker: AccountSpec{Username: DefaultBrokerUser, UID: DefaultBrokerUID, GID: 0, HomeDir: "/run/cellblock-broker"},
			agent:  validAgent,
		},
		{
			name:   "agent_gid_zero",
			broker: validBroker,
			agent:  AccountSpec{Username: DefaultAgentUser, UID: DefaultAgentUID, GID: 0, HomeDir: "/tmp/cellblock-work"},
		},
		{
			name:   "shared_uid",
			broker: validBroker,
			agent:  AccountSpec{Username: DefaultAgentUser, UID: DefaultBrokerUID, GID: DefaultAgentGID, HomeDir: "/tmp/cellblock-work"},
		},
		{
			name:   "shared_gid",
			broker: validBroker,
			agent:  AccountSpec{Username: DefaultAgentUser, UID: DefaultAgentUID, GID: DefaultBrokerGID, HomeDir: "/tmp/cellblock-work"},
		},
		{
			name:   "malformed_username_uppercase",
			broker: AccountSpec{Username: "CellblockBroker", UID: DefaultBrokerUID, GID: DefaultBrokerGID, HomeDir: "/run/cellblock-broker"},
			agent:  validAgent,
		},
		{
			name:   "malformed_username_digit_prefix",
			broker: validBroker,
			agent:  AccountSpec{Username: "1agent", UID: DefaultAgentUID, GID: DefaultAgentGID, HomeDir: "/tmp/cellblock-work"},
		},
		{
			name:   "malformed_username_shell_metachar",
			broker: validBroker,
			agent:  AccountSpec{Username: "agent;id", UID: DefaultAgentUID, GID: DefaultAgentGID, HomeDir: "/tmp/cellblock-work"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSplit(tc.broker, tc.agent); err == nil {
				t.Fatalf("expected ValidateSplit(%s) to fail closed", tc.name)
			}
		})
	}
}

func TestEnsureUsers_CommandsDirsAndIdempotency(t *testing.T) {
	tmpRoot := t.TempDir()
	brokerDir := filepath.Join(tmpRoot, "broker")
	agentDir := filepath.Join(tmpRoot, "agent-work")

	runner := &mockRunner{}
	cfg := DefaultSplitConfig(agentDir)
	cfg.Broker.HomeDir = brokerDir
	cfg.Runner = runner
	cfg.SkipChown = true

	if err := EnsureUsers(context.Background(), cfg); err != nil {
		t.Fatalf("EnsureUsers unexpected error: %v", err)
	}

	wantCmds := []string{
		"groupadd -f -g 65101 cellblock-broker",
		"useradd -r -u 65101 -g 65101 -d " + brokerDir + " -s /usr/sbin/nologin cellblock-broker",
		"groupadd -f -g 65102 cellblock-agent",
		"useradd -r -u 65102 -g 65102 -d " + agentDir + " -s /usr/sbin/nologin cellblock-agent",
	}
	gotCmds := make([]string, len(runner.calls))
	for i, c := range runner.calls {
		gotCmds[i] = c.String()
	}
	if !reflect.DeepEqual(gotCmds, wantCmds) {
		t.Fatalf("EnsureUsers commands mismatch:\ngot:  %v\nwant: %v", gotCmds, wantCmds)
	}

	for _, dir := range []string{brokerDir, agentDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("%s mode = %o, want 0700", dir, perm)
		}
	}

	// Second call simulating "already exists" must succeed idempotently.
	runner.fn = func(call recordedCall) ([]byte, error) {
		return []byte("useradd: user '" + call.args[len(call.args)-1] + "' already exists"), errors.New("exit status 9")
	}
	if err := EnsureUsers(context.Background(), cfg); err != nil {
		t.Fatalf("EnsureUsers idempotent call failed: %v", err)
	}
}

func TestBuildSysProcAttr(t *testing.T) {
	if _, err := BuildSysProcAttr(AccountSpec{Username: "root", UID: 0, GID: 65101}); err == nil {
		t.Fatal("expected BuildSysProcAttr with UID 0 to fail")
	}
	if _, err := BuildSysProcAttr(AccountSpec{Username: "cellblock-agent", UID: 65102, GID: 0}); err == nil {
		t.Fatal("expected BuildSysProcAttr with GID 0 to fail")
	}

	attr, err := BuildSysProcAttr(AccountSpec{
		Username: DefaultAgentUser,
		UID:      DefaultAgentUID,
		GID:      DefaultAgentGID,
		HomeDir:  "/tmp/cellblock-work",
	})
	if err != nil {
		t.Fatalf("BuildSysProcAttr unexpected error: %v", err)
	}
	if attr.Credential == nil {
		t.Fatal("expected non-nil Credential")
	}
	if attr.Credential.Uid != DefaultAgentUID || attr.Credential.Gid != DefaultAgentGID {
		t.Errorf("Credential UID:GID = %d:%d, want %d:%d",
			attr.Credential.Uid, attr.Credential.Gid, DefaultAgentUID, DefaultAgentGID)
	}
	if !attr.Credential.NoSetGroups {
		t.Error("expected Credential.NoSetGroups == true")
	}
	if !attr.Setsid {
		t.Error("expected Setsid == true")
	}
	if attr.Pdeathsig != syscall.SIGKILL {
		t.Errorf("Pdeathsig = %v, want SIGKILL", attr.Pdeathsig)
	}
}
