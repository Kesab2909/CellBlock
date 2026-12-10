package netns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"

	"github.com/Kesab2909/cellblock/02-containment/dns"
)

const (
	minNftTTLSeconds = 30
	maxNftTTLSeconds = 300
)

var (
	_, cidrLoopback, _  = net.ParseCIDR("127.0.0.0/8")
	_, cidrLinkLocal, _ = net.ParseCIDR("169.254.0.0/16")
	_, cidrRFC1918A, _  = net.ParseCIDR("10.0.0.0/8")
	_, cidrRFC1918B, _  = net.ParseCIDR("172.16.0.0/12")
	_, cidrRFC1918C, _  = net.ParseCIDR("192.168.0.0/16")
)

// StdinCommandRunner abstracts command execution with optional standard input.
type StdinCommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	RunWithStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)
}

// RunWithStdin executes name with args and pipes stdin to the command.
func (ExecRunner) RunWithStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// FirewallConfig configures the per-run nftables default-drop firewall and NAT ruleset.
type FirewallConfig struct {
	Namespace       string
	HostVeth        string
	BrokerIP        string
	AgentIP         string
	AgentCIDR       string
	BlockIPv6       bool
	AllowPrivateIPs bool
	Runner          StdinCommandRunner
}

// Firewall manages isolated per-run nftables filter and NAT tables.
type Firewall struct {
	FilterTable string
	NATTable    string
	cfg         FirewallConfig
}

// NewFirewall validates cfg and constructs a Firewall manager for the run.
func NewFirewall(cfg FirewallConfig) (*Firewall, error) {
	ns := strings.TrimSpace(cfg.Namespace)
	if !validNetNameRe.MatchString(ns) {
		return nil, fmt.Errorf("invalid Namespace %q", cfg.Namespace)
	}
	veth := strings.TrimSpace(cfg.HostVeth)
	if !validNetNameRe.MatchString(veth) {
		return nil, fmt.Errorf("invalid HostVeth %q", cfg.HostVeth)
	}

	if cfg.BrokerIP == "" {
		cfg.BrokerIP = defaultBrokerIP
	}
	if net.ParseIP(cfg.BrokerIP) == nil {
		return nil, fmt.Errorf("invalid BrokerIP %q", cfg.BrokerIP)
	}
	if cfg.AgentIP == "" {
		cfg.AgentIP = "10.200.1.2"
	}
	if net.ParseIP(cfg.AgentIP) == nil {
		return nil, fmt.Errorf("invalid AgentIP %q", cfg.AgentIP)
	}
	if cfg.AgentCIDR == "" {
		cfg.AgentCIDR = defaultAgentCIDR
	}
	if _, _, err := net.ParseCIDR(cfg.AgentCIDR); err != nil {
		return nil, fmt.Errorf("invalid AgentCIDR %q: %w", cfg.AgentCIDR, err)
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}

	cfg.Namespace = ns
	cfg.HostVeth = veth
	sanitizedNS := strings.ReplaceAll(ns, "-", "_")

	return &Firewall{
		FilterTable: "cellblock_" + sanitizedNS,
		NATTable:    "cellblock_nat_" + sanitizedNS,
		cfg:         cfg,
	}, nil
}

// RenderRuleset returns the deterministic atomic nft -f - script for this run.
func (f *Firewall) RenderRuleset() string {
	var b strings.Builder

	fmt.Fprintf(&b, "table inet %s {\n", f.FilterTable)
	b.WriteString("\tset allowed_egress_v4 {\n")
	b.WriteString("\t\ttype ipv4_addr\n")
	b.WriteString("\t\tflags timeout\n")
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority filter; policy accept;\n")
	b.WriteString("\t\tct state established,related accept\n")
	fmt.Fprintf(&b, "\t\tiifname %q ip daddr 169.254.169.254 counter drop\n", f.cfg.HostVeth)
	if f.cfg.BlockIPv6 {
		fmt.Fprintf(&b, "\t\tiifname %q meta nfproto ipv6 counter drop\n", f.cfg.HostVeth)
	}
	fmt.Fprintf(&b, "\t\tiifname %q ip saddr %s ip daddr @allowed_egress_v4 tcp dport 443 counter accept\n", f.cfg.HostVeth, f.cfg.AgentIP)
	fmt.Fprintf(&b, "\t\tiifname %q counter drop\n", f.cfg.HostVeth)
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority filter; policy accept;\n")
	b.WriteString("\t\tct state established,related accept\n")
	fmt.Fprintf(&b, "\t\tiifname %q ip saddr %s ip daddr %s udp dport 53 counter accept\n", f.cfg.HostVeth, f.cfg.AgentIP, f.cfg.BrokerIP)
	fmt.Fprintf(&b, "\t\tiifname %q ip saddr %s ip daddr %s tcp dport { 53, 8080 } counter accept\n", f.cfg.HostVeth, f.cfg.AgentIP, f.cfg.BrokerIP)
	fmt.Fprintf(&b, "\t\tiifname %q counter drop\n", f.cfg.HostVeth)
	b.WriteString("\t}\n")
	b.WriteString("}\n\n")

	fmt.Fprintf(&b, "table ip %s {\n", f.NATTable)
	b.WriteString("\tchain postrouting {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "\t\tip saddr %s oifname != %q masquerade\n", f.cfg.AgentCIDR, f.cfg.HostVeth)
	b.WriteString("\t}\n")
	b.WriteString("}\n")

	return b.String()
}

// Apply clears any stale same-name tables and atomically applies the rendered nftables ruleset.
func (f *Firewall) Apply(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := f.Teardown(ctx); err != nil {
		return fmt.Errorf("clear stale nftables tables: %w", err)
	}
	if _, err := f.cfg.Runner.RunWithStdin(ctx, f.RenderRuleset(), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("apply nftables ruleset: %w", err)
	}
	// GitHub Actions Ubuntu runners run Docker, which sets ip filter FORWARD policy to DROP.
	// Ensure packets already permitted by our inet filter table can traverse FORWARD.
	_, _ = exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput()
	_, _ = exec.CommandContext(ctx, "iptables", "-I", "FORWARD", "1", "-i", f.cfg.HostVeth, "-j", "ACCEPT").CombinedOutput()
	_, _ = exec.CommandContext(ctx, "iptables", "-I", "FORWARD", "1", "-o", f.cfg.HostVeth, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT").CombinedOutput()
	return nil
}

// AllowResolvedIPs validates resolved IPv4 addresses against DNS-rebinding ranges,
// clamps TTLs to [30, 300]s, and inserts them into the allowed_egress_v4 dynamic set.
func (f *Firewall) AllowResolvedIPs(ctx context.Context, records []dns.ResolvedIP) error {
	if len(records) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	elems := make([]string, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, rec := range records {
		ip4 := rec.IP.To4()
		if ip4 == nil {
			return fmt.Errorf("resolved IP %v is not a valid IPv4 address", rec.IP)
		}
		if !f.cfg.AllowPrivateIPs && isDisallowedRebindIP(ip4) {
			return fmt.Errorf("DNS rebinding blocked for non-public IPv4 %s", ip4.String())
		}

		ttl := clampNftTTL(rec.TTL)
		ipStr := ip4.String()
		if _, dup := seen[ipStr]; dup {
			continue
		}
		seen[ipStr] = struct{}{}
		elems = append(elems, fmt.Sprintf("%s timeout %ds", ipStr, ttl))
	}

	setArg := "{ " + strings.Join(elems, ", ") + " }"
	if _, err := f.cfg.Runner.Run(ctx, "nft", "add", "element", "inet", f.FilterTable, "allowed_egress_v4", setArg); err != nil {
		return fmt.Errorf("add nftables allowed_egress_v4 elements: %w", err)
	}
	return nil
}

// Teardown idempotently deletes the run's filter and NAT nftables tables.
func (f *Firewall) Teardown(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var errs []error
	tables := []struct {
		family string
		name   string
	}{
		{"inet", f.FilterTable},
		{"ip", f.NATTable},
	}

	_, _ = exec.CommandContext(ctx, "iptables", "-D", "FORWARD", "-i", f.cfg.HostVeth, "-j", "ACCEPT").CombinedOutput()
	_, _ = exec.CommandContext(ctx, "iptables", "-D", "FORWARD", "-o", f.cfg.HostVeth, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT").CombinedOutput()

	for _, tbl := range tables {
		if tbl.name == "" {
			continue
		}
		out, err := f.cfg.Runner.Run(ctx, "nft", "delete", "table", tbl.family, tbl.name)
		if err != nil && !isBenignNftTeardownErr(err, out) {
			errs = append(errs, fmt.Errorf("delete nftables table %s %s: %w", tbl.family, tbl.name, err))
		}
	}

	return errors.Join(errs...)
}

func isDisallowedRebindIP(ip net.IP) bool {
	return ip.IsUnspecified() ||
		ip.IsMulticast() ||
		cidrLoopback.Contains(ip) ||
		cidrLinkLocal.Contains(ip) ||
		cidrRFC1918A.Contains(ip) ||
		cidrRFC1918B.Contains(ip) ||
		cidrRFC1918C.Contains(ip)
}

func clampNftTTL(ttl uint32) uint32 {
	if ttl < minNftTTLSeconds {
		return minNftTTLSeconds
	}
	if ttl > maxNftTTLSeconds {
		return maxNftTTLSeconds
	}
	return ttl
}

func isBenignNftTeardownErr(err error, out []byte) bool {
	msg := strings.ToLower(err.Error() + " " + string(out))
	return strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "does not exist")
}
