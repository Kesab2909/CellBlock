package netns

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kesab2909/cellblock/02-containment/dns"
)

type recordingCommandRunner struct {
	mu    sync.Mutex
	calls []stdinCall
	fn    func(call stdinCall) ([]byte, error)
}

func (r *recordingCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunWithStdin(ctx, "", name, args...)
}

func (r *recordingCommandRunner) RunWithStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	call := stdinCall{
		stdin: stdin,
		name:  name,
		args:  append([]string(nil), args...),
	}
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
	if r.fn != nil {
		return r.fn(call)
	}
	return nil, nil
}

func (r *recordingCommandRunner) snapshot() []stdinCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]stdinCall, len(r.calls))
	copy(out, r.calls)
	return out
}

type stubUpstream struct {
	fn func(ctx context.Context, wireQuery []byte) ([]byte, error)
}

func (s *stubUpstream) Exchange(ctx context.Context, wireQuery []byte) ([]byte, error) {
	return s.fn(ctx, wireQuery)
}

func buildDNSAQuery(txID uint16, domain string) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr)

	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)

	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], dns.QTypeA)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	buf.Write(tail)
	return buf.Bytes()
}

func buildDNSAResponse(query []byte, ipStr string, ttl uint32) []byte {
	resp := make([]byte, len(query))
	copy(resp, query)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 1)

	var buf bytes.Buffer
	buf.Write(resp)
	buf.Write([]byte{0xC0, 0x0C})
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], dns.QTypeA)
	binary.BigEndian.PutUint16(rr[2:4], 1)
	binary.BigEndian.PutUint32(rr[4:8], ttl)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	buf.Write(rr)
	buf.Write(net.ParseIP(ipStr).To4())
	return buf.Bytes()
}

func TestNetnsFirewallAndDNSStub_EndToEnd(t *testing.T) {
	ctx := context.Background()
	runner := &recordingCommandRunner{}

	topo, err := Setup(ctx, TopologyConfig{
		RunID:       "gh-run-987654321",
		NetnsEtcDir: t.TempDir(),
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Setup error: %v", err)
	}
	defer func() { _ = topo.Teardown(ctx) }()

	fw, err := NewFirewall(FirewallConfig{
		Namespace:       topo.Namespace,
		HostVeth:        topo.HostVeth,
		BrokerIP:        topo.BrokerIP,
		AgentIP:         topo.AgentIP,
		BlockIPv6:       true,
		AllowPrivateIPs: false,
		Runner:          runner,
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}
	if err := fw.Apply(ctx); err != nil {
		t.Fatalf("fw.Apply error: %v", err)
	}
	defer func() { _ = fw.Teardown(ctx) }()

	al, err := dns.NewAllowlist([]string{"s3.us-east-1.amazonaws.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	stub, err := dns.NewStubServer(dns.StubConfig{
		Allowlist:       al,
		RateLimitPerSec: 10,
		BlockIPv6:       true,
		Upstream: &stubUpstream{
			fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
				return buildDNSAResponse(wireQuery, "52.216.200.44", 120), nil
			},
		},
		OnResolve: func(domain string, records []dns.ResolvedIP) error {
			return fw.AllowResolvedIPs(ctx, records)
		},
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	resp := stub.HandlePacket(ctx, buildDNSAQuery(0x4242, "s3.us-east-1.amazonaws.com"))
	if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0F; rcode != dns.RCodeNoError {
		t.Fatalf("DNS RCODE = %d, want %d (NOERROR)", rcode, dns.RCodeNoError)
	}

	recs, err := dns.ParseARecords(resp)
	if err != nil {
		t.Fatalf("ParseARecords error: %v", err)
	}
	if len(recs) != 1 || recs[0].IP.String() != "52.216.200.44" || recs[0].TTL != 120 {
		t.Fatalf("unexpected DNS A records: %+v", recs)
	}

	wantAdd := "nft add element inet " + fw.FilterTable + " allowed_egress_v4 { 52.216.200.44 timeout 120s }"
	var sawAdd bool
	for _, c := range runner.snapshot() {
		cmd := c.name + " " + strings.Join(c.args, " ")
		if cmd == wantAdd {
			sawAdd = true
			break
		}
	}
	if !sawAdd {
		t.Fatalf("expected %q to be executed synchronously before DNS reply returned", wantAdd)
	}
}

func TestNetnsFirewallAndDNSStub_BlocksDNSRebinding(t *testing.T) {
	ctx := context.Background()

	for _, rebindIP := range []string{"169.254.169.254", "127.0.0.1"} {
		t.Run("rebind_"+rebindIP, func(t *testing.T) {
			runner := &recordingCommandRunner{}
			topo, err := Setup(ctx, TopologyConfig{
				RunID:       "gh-run-rebind-" + rebindIP,
				NetnsEtcDir: t.TempDir(),
				Runner:      runner,
			})
			if err != nil {
				t.Fatalf("Setup error: %v", err)
			}
			defer func() { _ = topo.Teardown(ctx) }()

			fw, err := NewFirewall(FirewallConfig{
				Namespace:       topo.Namespace,
				HostVeth:        topo.HostVeth,
				BlockIPv6:       true,
				AllowPrivateIPs: false,
				Runner:          runner,
			})
			if err != nil {
				t.Fatalf("NewFirewall error: %v", err)
			}
			if err := fw.Apply(ctx); err != nil {
				t.Fatalf("fw.Apply error: %v", err)
			}
			defer func() { _ = fw.Teardown(ctx) }()

			al, err := dns.NewAllowlist([]string{"s3.us-east-1.amazonaws.com"})
			if err != nil {
				t.Fatalf("NewAllowlist error: %v", err)
			}

			stub, err := dns.NewStubServer(dns.StubConfig{
				Allowlist:       al,
				RateLimitPerSec: 10,
				BlockIPv6:       true,
				Upstream: &stubUpstream{
					fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
						return buildDNSAResponse(wireQuery, rebindIP, 60), nil
					},
				},
				OnResolve: func(domain string, records []dns.ResolvedIP) error {
					return fw.AllowResolvedIPs(ctx, records)
				},
			})
			if err != nil {
				t.Fatalf("NewStubServer error: %v", err)
			}

			resp := stub.HandlePacket(ctx, buildDNSAQuery(0x9001, "s3.us-east-1.amazonaws.com"))
			if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0F; rcode != dns.RCodeServFail {
				t.Fatalf("DNS RCODE = %d, want %d (SERVFAIL)", rcode, dns.RCodeServFail)
			}

			for _, c := range runner.snapshot() {
				if c.name == "nft" && len(c.args) >= 2 && c.args[0] == "add" && c.args[1] == "element" {
					t.Fatalf("unexpected nft add element on DNS rebinding attempt: %s %v", c.name, c.args)
				}
			}
		})
	}
}

func TestNetnsFullStackTeardown(t *testing.T) {
	ctx := context.Background()
	etcDir := t.TempDir()
	runner := &recordingCommandRunner{}

	topo, err := Setup(ctx, TopologyConfig{
		RunID:       "gh-run-teardown-1",
		NetnsEtcDir: etcDir,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Setup error: %v", err)
	}

	fw, err := NewFirewall(FirewallConfig{
		Namespace: topo.Namespace,
		HostVeth:  topo.HostVeth,
		BlockIPv6: true,
		Runner:    runner,
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}
	if err := fw.Apply(ctx); err != nil {
		t.Fatalf("fw.Apply error: %v", err)
	}

	// Clear recorded setup/apply calls so we can inspect LIFO teardown calls directly.
	runner.mu.Lock()
	runner.calls = nil
	runner.mu.Unlock()

	if err := fw.Teardown(ctx); err != nil {
		t.Fatalf("first fw.Teardown error: %v", err)
	}
	if err := topo.Teardown(ctx); err != nil {
		t.Fatalf("first topo.Teardown error: %v", err)
	}

	// Second teardown must remain idempotent with zero errors.
	if err := fw.Teardown(ctx); err != nil {
		t.Fatalf("second fw.Teardown error: %v", err)
	}
	if err := topo.Teardown(ctx); err != nil {
		t.Fatalf("second topo.Teardown error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(etcDir, topo.Namespace, "resolv.conf")); !os.IsNotExist(err) {
		t.Errorf("expected resolv.conf to be removed, stat err = %v", err)
	}

	var sawDeleteFilter, sawDeleteNAT, sawLinkDel, sawNetnsDel bool
	for _, c := range runner.snapshot() {
		cmd := c.name + " " + strings.Join(c.args, " ")
		switch cmd {
		case "nft delete table inet " + fw.FilterTable:
			sawDeleteFilter = true
		case "nft delete table ip " + fw.NATTable:
			sawDeleteNAT = true
		case "ip link del " + topo.HostVeth:
			sawLinkDel = true
		case "ip netns del " + topo.Namespace:
			sawNetnsDel = true
		}
	}

	if !sawDeleteFilter || !sawDeleteNAT || !sawLinkDel || !sawNetnsDel {
		t.Errorf("missing teardown commands: filter=%v nat=%v link=%v netns=%v",
			sawDeleteFilter, sawDeleteNAT, sawLinkDel, sawNetnsDel)
	}
}

func TestNetns_EdgeCasesAndExecRunner(t *testing.T) {
	ctx := context.Background()

	// nil receivers for Teardown must be safe no-ops
	var nilTopo *Topology
	if err := nilTopo.Teardown(ctx); err != nil {
		t.Errorf("nil Topology.Teardown error: %v", err)
	}
	var nilFW *Firewall
	if err := nilFW.Teardown(ctx); err != nil {
		t.Errorf("nil Firewall.Teardown error: %v", err)
	}

	// NewFirewall IP/CIDR validation branches
	for _, cfg := range []FirewallConfig{
		{Namespace: "cb-1234567890", HostVeth: "veth-h-1234567", BrokerIP: "bad"},
		{Namespace: "cb-1234567890", HostVeth: "veth-h-1234567", AgentIP: "bad"},
		{Namespace: "cb-1234567890", HostVeth: "veth-h-1234567", AgentCIDR: "bad"},
	} {
		if _, err := NewFirewall(cfg); err == nil {
			t.Errorf("expected NewFirewall(%+v) to fail", cfg)
		}
	}

	// Non-benign Teardown errors propagate
	failRunner := &recordingCommandRunner{
		fn: func(call stdinCall) ([]byte, error) {
			return []byte("permission denied"), context.DeadlineExceeded
		},
	}
	fw, err := NewFirewall(FirewallConfig{
		Namespace: "cb-1234567890",
		HostVeth:  "veth-h-1234567",
		Runner:    failRunner,
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}
	if err := fw.Teardown(ctx); err == nil {
		t.Error("expected non-benign Firewall.Teardown error")
	}

	// ExecRunner Run and RunWithStdin
	var er ExecRunner
	out, err := er.Run(ctx, "true")
	if err != nil {
		t.Fatalf("ExecRunner.Run(true) error: %v (%s)", err, string(out))
	}
	out, err = er.RunWithStdin(ctx, "hello", "cat")
	if err != nil || string(out) != "hello" {
		t.Fatalf("ExecRunner.RunWithStdin(cat) = %q, %v; want %q, nil", string(out), err, "hello")
	}
}
