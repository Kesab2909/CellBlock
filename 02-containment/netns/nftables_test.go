package netns

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/Kesab2909/cellblock/02-containment/dns"
)

type stdinCall struct {
	stdin string
	name  string
	args  []string
}

type mockStdinRunner struct {
	mu    sync.Mutex
	calls []stdinCall
	fn    func(call stdinCall) ([]byte, error)
}

func (m *mockStdinRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return m.RunWithStdin(ctx, "", name, args...)
}

func (m *mockStdinRunner) RunWithStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	c := stdinCall{stdin: stdin, name: name, args: append([]string(nil), args...)}
	m.mu.Lock()
	m.calls = append(m.calls, c)
	m.mu.Unlock()
	if m.fn != nil {
		return m.fn(c)
	}
	return nil, nil
}

func TestNewFirewall_ValidationAndTableNames(t *testing.T) {
	if _, err := NewFirewall(FirewallConfig{Namespace: "", HostVeth: "veth-h-1234567"}); err == nil {
		t.Fatal("expected empty Namespace to fail")
	}
	if _, err := NewFirewall(FirewallConfig{Namespace: "cb-1234567890", HostVeth: "too-long-interface-name"}); err == nil {
		t.Fatal("expected oversized HostVeth to fail")
	}

	fw, err := NewFirewall(FirewallConfig{
		Namespace: "cb-1a2b3c4d5e",
		HostVeth:  "veth-h-1a2b3c4",
		BlockIPv6: true,
		Runner:    &mockStdinRunner{},
	})
	if err != nil {
		t.Fatalf("NewFirewall unexpected error: %v", err)
	}
	if fw.FilterTable != "cellblock_cb_1a2b3c4d5e" {
		t.Errorf("FilterTable = %q, want cellblock_cb_1a2b3c4d5e", fw.FilterTable)
	}
	if fw.NATTable != "cellblock_nat_cb_1a2b3c4d5e" {
		t.Errorf("NATTable = %q, want cellblock_nat_cb_1a2b3c4d5e", fw.NATTable)
	}
}

func TestFirewall_RenderRulesetAndApply(t *testing.T) {
	runner := &mockStdinRunner{
		fn: func(c stdinCall) ([]byte, error) {
			if c.name == "nft" && len(c.args) >= 2 && c.args[0] == "delete" {
				return []byte("Error: No such file or directory"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}

	fw, err := NewFirewall(FirewallConfig{
		Namespace: "cb-1a2b3c4d5e",
		HostVeth:  "veth-h-1a2b3c4",
		BlockIPv6: true,
		Runner:    runner,
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}

	if err := fw.Apply(context.Background()); err != nil {
		t.Fatalf("Apply error: %v", err)
	}

	if len(runner.calls) != 3 {
		t.Fatalf("expected 3 nft calls (2 teardown + 1 apply), got %d", len(runner.calls))
	}
	applyCall := runner.calls[2]
	if applyCall.name != "nft" || strings.Join(applyCall.args, " ") != "-f -" {
		t.Fatalf("unexpected apply call: %s %v", applyCall.name, applyCall.args)
	}

	ruleset := applyCall.stdin
	requiredSnippets := []string{
		"table inet cellblock_cb_1a2b3c4d5e",
		"set allowed_egress_v4",
		"flags timeout",
		`iifname "veth-h-1a2b3c4" ip daddr 169.254.169.254 counter drop`,
		`iifname "veth-h-1a2b3c4" meta nfproto ipv6 counter drop`,
		`iifname "veth-h-1a2b3c4" ip saddr 10.200.1.2 ip daddr @allowed_egress_v4 tcp dport 443 counter accept`,
		`iifname "veth-h-1a2b3c4" counter drop`,
		`iifname "veth-h-1a2b3c4" ip saddr 10.200.1.2 ip daddr 10.200.1.1 udp dport 53 counter accept`,
		`iifname "veth-h-1a2b3c4" ip saddr 10.200.1.2 ip daddr 10.200.1.1 tcp dport { 53, 8080 } counter accept`,
		"table ip cellblock_nat_cb_1a2b3c4d5e",
		`ip saddr 10.200.1.2/30 oifname != "veth-h-1a2b3c4" masquerade`,
	}
	for _, snippet := range requiredSnippets {
		if !strings.Contains(ruleset, snippet) {
			t.Errorf("rendered ruleset missing %q:\n%s", snippet, ruleset)
		}
	}

	// Verify BlockIPv6: false omits the ipv6 drop rule.
	fwNoV6, err := NewFirewall(FirewallConfig{
		Namespace: "cb-1a2b3c4d5e",
		HostVeth:  "veth-h-1a2b3c4",
		BlockIPv6: false,
		Runner:    &mockStdinRunner{},
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}
	if strings.Contains(fwNoV6.RenderRuleset(), "meta nfproto ipv6") {
		t.Error("expected BlockIPv6=false to omit ipv6 drop rule")
	}
}

func TestFirewall_AllowResolvedIPs_And_RebindProtection(t *testing.T) {
	runner := &mockStdinRunner{}
	fw, err := NewFirewall(FirewallConfig{
		Namespace: "cb-1a2b3c4d5e",
		HostVeth:  "veth-h-1a2b3c4",
		Runner:    runner,
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}

	// Empty slice is a no-op.
	if err := fw.AllowResolvedIPs(context.Background(), nil); err != nil {
		t.Fatalf("AllowResolvedIPs(nil) error: %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected 0 runner calls for empty records, got %d", len(runner.calls))
	}

	// Public IPs succeed with TTL clamped to [30, 300] and duplicates collapsed.
	err = fw.AllowResolvedIPs(context.Background(), []dns.ResolvedIP{
		{IP: net.ParseIP("52.216.10.20"), TTL: 5},
		{IP: net.ParseIP("52.216.10.20"), TTL: 90},
		{IP: net.ParseIP("160.79.104.10"), TTL: 900},
	})
	if err != nil {
		t.Fatalf("AllowResolvedIPs(public) unexpected error: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("expected 1 nft add element call, got %d", len(runner.calls))
	}
	gotArgs := strings.Join(runner.calls[0].args, " ")
	wantArgs := "add element inet cellblock_cb_1a2b3c4d5e allowed_egress_v4 { 52.216.10.20 timeout 30s, 160.79.104.10 timeout 300s }"
	if gotArgs != wantArgs {
		t.Errorf("nft args = %q, want %q", gotArgs, wantArgs)
	}

	// Rebinding targets & non-IPv4 addresses must be rejected fail-closed.
	disallowed := []string{
		"127.0.0.1",
		"169.254.169.254",
		"10.200.1.1",
		"172.16.0.1",
		"192.168.1.10",
		"2001:db8::1",
	}
	for _, rawIP := range disallowed {
		t.Run("reject_"+rawIP, func(t *testing.T) {
			if err := fw.AllowResolvedIPs(context.Background(), []dns.ResolvedIP{{IP: net.ParseIP(rawIP), TTL: 60}}); err == nil {
				t.Fatalf("expected DNS rebinding IP %s to be rejected", rawIP)
			}
		})
	}

	// AllowPrivateIPs=true permits private IPv4 for local tests.
	fwPriv, err := NewFirewall(FirewallConfig{
		Namespace:       "cb-1a2b3c4d5e",
		HostVeth:        "veth-h-1a2b3c4",
		AllowPrivateIPs: true,
		Runner:          &mockStdinRunner{},
	})
	if err != nil {
		t.Fatalf("NewFirewall error: %v", err)
	}
	if err := fwPriv.AllowResolvedIPs(context.Background(), []dns.ResolvedIP{{IP: net.ParseIP("127.0.0.1"), TTL: 60}}); err != nil {
		t.Fatalf("expected AllowPrivateIPs=true to permit 127.0.0.1, got: %v", err)
	}
}
