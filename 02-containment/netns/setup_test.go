package netns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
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

func TestDeriveNames(t *testing.T) {
	if _, _, _, err := DeriveNames("   "); err == nil {
		t.Fatal("expected empty runID to fail")
	}

	longRunID := strings.Repeat("github-run-1234567890-", 10) // > 200 chars
	ns, hostVeth, agentVeth, err := DeriveNames(longRunID)
	if err != nil {
		t.Fatalf("DeriveNames(longRunID) unexpected error: %v", err)
	}

	for _, name := range []string{ns, hostVeth, agentVeth} {
		if len(name) > maxIfNameLen {
			t.Errorf("derived name %q exceeds IFNAMSIZ limit (%d > %d)", name, len(name), maxIfNameLen)
		}
		if !validNetNameRe.MatchString(name) {
			t.Errorf("derived name %q does not match %s", name, validNetNameRe.String())
		}
	}

	// Deterministic across calls
	ns2, h2, a2, err := DeriveNames(longRunID)
	if err != nil || ns != ns2 || hostVeth != h2 || agentVeth != a2 {
		t.Errorf("DeriveNames not deterministic: (%s,%s,%s) vs (%s,%s,%s)", ns, hostVeth, agentVeth, ns2, h2, a2)
	}
}

func TestSetup_SequenceResolvConfAndIdempotentTeardown(t *testing.T) {
	etcDir := t.TempDir()
	runner := &mockRunner{}

	topo, err := Setup(context.Background(), TopologyConfig{
		RunID:       "run-98765",
		NetnsEtcDir: etcDir,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Setup unexpected error: %v", err)
	}

	if topo.BrokerIP != "10.200.1.1" || topo.AgentIP != "10.200.1.2" {
		t.Errorf("unexpected IPs: broker=%s agent=%s", topo.BrokerIP, topo.AgentIP)
	}

	wantCmds := []string{
		"ip netns add " + topo.Namespace,
		"ip link add " + topo.HostVeth + " type veth peer name " + topo.AgentVeth,
		"ip link set " + topo.AgentVeth + " netns " + topo.Namespace,
		"ip addr add 10.200.1.1/30 dev " + topo.HostVeth,
		"ip link set " + topo.HostVeth + " up",
		"sysctl -w net.ipv4.conf." + topo.HostVeth + ".rp_filter=1",
		"sysctl -w net.ipv4.ip_forward=1",
		"ip netns exec " + topo.Namespace + " ip link set lo up",
		"ip netns exec " + topo.Namespace + " ip addr add 10.200.1.2/30 dev " + topo.AgentVeth,
		"ip netns exec " + topo.Namespace + " ip link set " + topo.AgentVeth + " up",
		"ip netns exec " + topo.Namespace + " ip route add default via 10.200.1.1 dev " + topo.AgentVeth,
	}
	gotCmds := make([]string, len(runner.calls))
	for i, c := range runner.calls {
		gotCmds[i] = c.String()
	}
	if !reflect.DeepEqual(gotCmds, wantCmds) {
		t.Fatalf("Setup commands mismatch:\ngot:  %v\nwant: %v", gotCmds, wantCmds)
	}

	// Verify /etc/netns/<ns>/resolv.conf contents and permissions.
	rawResolv, err := os.ReadFile(topo.ResolvConfPath)
	if err != nil {
		t.Fatalf("read resolv.conf: %v", err)
	}
	wantResolv := "nameserver 10.200.1.1\noptions edns0 single-request-reopen\n"
	if string(rawResolv) != wantResolv {
		t.Errorf("resolv.conf = %q, want %q", string(rawResolv), wantResolv)
	}
	info, err := os.Stat(topo.ResolvConfPath)
	if err != nil {
		t.Fatalf("stat resolv.conf: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Errorf("resolv.conf mode = %o, want 0644", perm)
	}

	// Teardown cleans up resolv.conf dir and issues ip link del + ip netns del.
	// Second Teardown simulates benign already-deleted device/netns errors.
	callIdx := 0
	runner.fn = func(call recordedCall) ([]byte, error) {
		callIdx++
		if callIdx > 2 {
			if strings.Contains(call.String(), "ip link del") {
				return []byte("Cannot find device"), errors.New("exit status 1")
			}
			if strings.Contains(call.String(), "ip netns del") {
				return []byte("No such file or directory"), errors.New("exit status 1")
			}
		}
		return nil, nil
	}

	if err := topo.Teardown(context.Background()); err != nil {
		t.Fatalf("first Teardown error: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(topo.ResolvConfPath)); !os.IsNotExist(err) {
		t.Errorf("expected netns resolv.conf dir to be removed, stat err = %v", err)
	}
	if err := topo.Teardown(context.Background()); err != nil {
		t.Fatalf("second idempotent Teardown returned unexpected error: %v", err)
	}
}

func TestSetup_TransactionalRollbackOnFailure(t *testing.T) {
	etcDir := t.TempDir()
	runner := &mockRunner{
		fn: func(call recordedCall) ([]byte, error) {
			// Fail midway on adding the default route inside netns.
			if strings.Contains(call.String(), "ip route add default") {
				return []byte("RTNETLINK answers: Network is unreachable"), errors.New("exit status 2")
			}
			return nil, nil
		},
	}

	topo, err := Setup(context.Background(), TopologyConfig{
		RunID:       "run-rollback-1",
		NetnsEtcDir: etcDir,
		Runner:      runner,
	})
	if err == nil {
		t.Fatal("expected Setup to fail when ip route add fails")
	}
	if topo != nil {
		t.Fatal("expected nil Topology on Setup failure")
	}

	ns, hostVeth, _, _ := DeriveNames("run-rollback-1")
	if _, statErr := os.Stat(filepath.Join(etcDir, ns)); !os.IsNotExist(statErr) {
		t.Errorf("expected rollback to remove %s, statErr = %v", filepath.Join(etcDir, ns), statErr)
	}

	var sawLinkDel, sawNetnsDel bool
	for _, c := range runner.calls {
		if c.String() == "ip link del "+hostVeth {
			sawLinkDel = true
		}
		if c.String() == "ip netns del "+ns {
			sawNetnsDel = true
		}
	}
	if !sawLinkDel || !sawNetnsDel {
		t.Errorf("expected rollback to call ip link del (%v) and ip netns del (%v)", sawLinkDel, sawNetnsDel)
	}
}

func TestSetup_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  TopologyConfig
	}{
		{"empty_run_id", TopologyConfig{RunID: ""}},
		{"invalid_broker_cidr", TopologyConfig{RunID: "r1", BrokerCIDR: "not-a-cidr"}},
		{"invalid_agent_cidr", TopologyConfig{RunID: "r1", AgentCIDR: "bad"}},
		{"invalid_broker_ip", TopologyConfig{RunID: "r1", BrokerIP: "999.999.999.999"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.NetnsEtcDir = t.TempDir()
			tc.cfg.Runner = &mockRunner{}
			if _, err := Setup(context.Background(), tc.cfg); err == nil {
				t.Fatalf("expected Setup(%s) to fail", tc.name)
			}
		})
	}
}
