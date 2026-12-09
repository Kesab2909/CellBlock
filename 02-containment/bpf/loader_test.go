package bpf

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Kesab2909/cellblock/02-containment/dns"
)

type mockLoadedProgram struct {
	mu          sync.Mutex
	configs     []ConfigValue
	allowedIPs  map[uint32]uint64
	updateErr   error
	inEvents    chan EgressEvent
	closed      bool
	closeCalled int
}

func newMockLoadedProgram() *mockLoadedProgram {
	return &mockLoadedProgram{
		allowedIPs: make(map[uint32]uint64),
		inEvents:   make(chan EgressEvent, 16),
	}
}

func (m *mockLoadedProgram) UpdateConfig(cfg ConfigValue) error {
	m.mu.Lock()
	m.configs = append(m.configs, cfg)
	m.mu.Unlock()
	return nil
}

func (m *mockLoadedProgram) UpdateAllowedIPv4(ipBE uint32, expiryNS uint64) error {
	if m.updateErr != nil {
		return m.updateErr
	}
	m.mu.Lock()
	m.allowedIPs[ipBE] = expiryNS
	m.mu.Unlock()
	return nil
}

func (m *mockLoadedProgram) ReadEvents(ctx context.Context, out chan<- EgressEvent) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-m.inEvents:
			if !ok {
				return nil
			}
			select {
			case out <- ev:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

func (m *mockLoadedProgram) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.inEvents)
	}
	m.closeCalled++
	return nil
}

type mockBackend struct {
	prog LoadedProgram
	err  error
}

func (b mockBackend) ProbeAndLoad(ctx context.Context, elfBytes []byte, cgroupPath string, cfg ConfigValue) (LoadedProgram, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.prog, nil
}

func TestValidateBPFObject_RealCompiledELF(t *testing.T) {
	objPath := filepath.Join(".", "egress_monitor.bpf.o")
	if _, err := os.Stat(objPath); os.IsNotExist(err) {
		tmpObj := filepath.Join(t.TempDir(), "egress_monitor.bpf.o")
		cmd := exec.Command("clang", "-O2", "-g", "-target", "bpf", "-Wall", "-Werror", "-c", "egress_monitor.bpf.c", "-o", tmpObj)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			t.Fatalf("compile egress_monitor.bpf.c: %v: %s", cerr, string(out))
		}
		objPath = tmpObj
	}

	raw, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatalf("read BPF object: %v", err)
	}

	meta, err := ValidateBPFObject(raw)
	if err != nil {
		t.Fatalf("ValidateBPFObject(real) unexpected error: %v", err)
	}
	if meta.Machine != elf.EM_BPF || meta.Class != elf.ELFCLASS64 {
		t.Errorf("unexpected ELF metadata: machine=%v class=%v", meta.Machine, meta.Class)
	}
	if meta.License != "Dual BSD/GPL" {
		t.Errorf("License = %q, want %q", meta.License, "Dual BSD/GPL")
	}

	// Reject empty, truncated, or non-BPF ELF objects.
	if _, err := ValidateBPFObject(nil); err == nil {
		t.Error("expected empty bytes to fail")
	}
	if _, err := ValidateBPFObject([]byte("not-an-elf")); err == nil {
		t.Error("expected garbage bytes to fail")
	}
	if selfPath, err := os.Executable(); err == nil {
		if selfBytes, rerr := os.ReadFile(selfPath); rerr == nil {
			if _, verr := ValidateBPFObject(selfBytes); verr == nil {
				t.Error("expected host x86_64/arm64 ELF binary to be rejected as non-BPF")
			}
		}
	}
}

func TestABISizesAndBinaryRoundTrip(t *testing.T) {
	if got := binary.Size(ConfigValue{}); got != 16 {
		t.Fatalf("ConfigValue size = %d, want 16", got)
	}
	if got := binary.Size(RawEgressEvent{}); got != 40 {
		t.Fatalf("RawEgressEvent size = %d, want 40", got)
	}

	cfg := ConfigValue{
		AgentUID:       65102,
		BrokerIPBE:     binary.BigEndian.Uint32(net.ParseIP("10.200.1.1").To4()),
		BrokerDNSPort:  53,
		BrokerHTTPPort: 8080,
		BlockIPv6:      1,
		Enforce:        1,
	}
	encoded, err := EncodeConfigValue(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigValue error: %v", err)
	}
	if len(encoded) != 16 {
		t.Fatalf("encoded length = %d, want 16", len(encoded))
	}
	if gotUID := binary.LittleEndian.Uint32(encoded[0:4]); gotUID != 65102 {
		t.Errorf("AgentUID = %d, want 65102", gotUID)
	}
	if !bytes.Equal(encoded[4:8], []byte{10, 200, 1, 1}) {
		t.Errorf("BrokerIPBE bytes = %v, want [10 200 1 1]", encoded[4:8])
	}
	if gotDNS := binary.LittleEndian.Uint16(encoded[8:10]); gotDNS != 53 {
		t.Errorf("BrokerDNSPort = %d, want 53", gotDNS)
	}
	if gotHTTP := binary.LittleEndian.Uint16(encoded[10:12]); gotHTTP != 8080 {
		t.Errorf("BrokerHTTPPort = %d, want 8080", gotHTTP)
	}
	if encoded[12] != 1 || encoded[13] != 1 {
		t.Errorf("BlockIPv6/Enforce = (%d, %d), want (1, 1)", encoded[12], encoded[13])
	}

	// Build 40-byte raw event matching egress_monitor.bpf.c struct egress_event.
	rawEv := make([]byte, 40)
	binary.LittleEndian.PutUint64(rawEv[0:8], 9876543210)
	binary.LittleEndian.PutUint32(rawEv[8:12], 4242)
	binary.LittleEndian.PutUint32(rawEv[12:16], 65102)
	copy(rawEv[16:20], net.ParseIP("169.254.169.254").To4())
	binary.LittleEndian.PutUint16(rawEv[20:22], 80)
	rawEv[22] = EventConnect4
	rawEv[23] = VerdictDeny
	copy(rawEv[24:40], "curl\x00ignored")

	ev, err := DecodeEgressEvent(rawEv)
	if err != nil {
		t.Fatalf("DecodeEgressEvent error: %v", err)
	}
	if ev.TimestampNS != 9876543210 || ev.PID != 4242 || ev.UID != 65102 {
		t.Errorf("unexpected decoded IDs/ts: %+v", ev)
	}
	if ev.DstIP.String() != "169.254.169.254" || ev.DstPort != 80 {
		t.Errorf("unexpected dst: %v:%d", ev.DstIP, ev.DstPort)
	}
	if ev.EventName != "CONNECT4" || ev.VerdictName != "DENY" || ev.Comm != "curl" {
		t.Errorf("unexpected decoded names: %+v", ev)
	}

	if _, err := DecodeEgressEvent(make([]byte, 10)); err == nil {
		t.Error("expected truncated event to fail")
	}
}

func TestController_SyncAndTelemetryAndGracefulFallback(t *testing.T) {
	ctx := context.Background()
	prog := newMockLoadedProgram()
	var auditBuf bytes.Buffer

	ctrl, err := NewController(ctx, ControllerConfig{
		AgentUID:    65102,
		BrokerIP:    "10.200.1.1",
		BlockIPv6:   true,
		Enforce:     true,
		Backend:     mockBackend{prog: prog},
		AuditWriter: &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewController error: %v", err)
	}
	if !ctrl.Active() {
		t.Fatal("expected Controller to be Active()")
	}

	err = ctrl.SyncResolvedIPs(ctx, []dns.ResolvedIP{
		{IP: net.ParseIP("52.216.10.20"), TTL: 5},   // clamped to 30
		{IP: net.ParseIP("160.79.104.10"), TTL: 600}, // clamped to 300
		{IP: net.ParseIP("2001:db8::1"), TTL: 60},    // ignored (non-IPv4)
	})
	if err != nil {
		t.Fatalf("SyncResolvedIPs error: %v", err)
	}

	wantIP := binary.BigEndian.Uint32(net.ParseIP("52.216.10.20").To4())
	prog.mu.Lock()
	_, ok := prog.allowedIPs[wantIP]
	prog.mu.Unlock()
	if !ok {
		t.Fatal("expected 52.216.10.20 in allowedIPs map")
	}

	// Stream a DENY event and verify Events() + audit log.
	prog.inEvents <- EgressEvent{
		PID:         1234,
		UID:         65102,
		DstIP:       net.ParseIP("169.254.169.254").To4(),
		DstPort:     80,
		EventType:   EventConnect4,
		EventName:   "CONNECT4",
		Verdict:     VerdictDeny,
		VerdictName: "DENY",
		Comm:        "curl",
	}

	select {
	case ev := <-ctrl.Events():
		if ev.Verdict != VerdictDeny || ev.Comm != "curl" {
			t.Errorf("unexpected event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EgressEvent")
	}

	if err := ctrl.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	// Idempotent second Close
	if err := ctrl.Close(); err != nil {
		t.Fatalf("second Close error: %v", err)
	}
	if !strings.Contains(auditBuf.String(), "EBPF_EGRESS_DENY") {
		t.Errorf("expected EBPF_EGRESS_DENY in audit log, got %s", auditBuf.String())
	}

	// Graceful fallback on EPERM when RequireBPF == false
	var fallbackAudit bytes.Buffer
	fbCtrl, err := NewController(ctx, ControllerConfig{
		AgentUID:    65102,
		RequireBPF:  false,
		Backend:     mockBackend{err: syscall.EPERM},
		AuditWriter: &fallbackAudit,
	})
	if err != nil {
		t.Fatalf("expected graceful fallback when RequireBPF=false, got err: %v", err)
	}
	if fbCtrl.Active() {
		t.Error("expected fallback Controller.Active() == false")
	}
	_ = fbCtrl.Close()
	if !strings.Contains(fallbackAudit.String(), "EBPF_UNAVAILABLE_FALLBACK") {
		t.Errorf("expected EBPF_UNAVAILABLE_FALLBACK in audit log, got %s", fallbackAudit.String())
	}

	// Fail closed on EPERM when RequireBPF == true
	if _, err := NewController(ctx, ControllerConfig{
		AgentUID:   65102,
		RequireBPF: true,
		Backend:    mockBackend{err: syscall.EPERM},
	}); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("expected EPERM when RequireBPF=true, got %v", err)
	}
}

func TestController_ValidationAndEdgeCases(t *testing.T) {
	ctx := context.Background()

	// nil Controller safety
	var nilCtrl *Controller
	if nilCtrl.Active() {
		t.Error("expected nil Controller.Active() == false")
	}
	if err := nilCtrl.Close(); err != nil {
		t.Errorf("expected nil Controller.Close() == nil, got %v", err)
	}

	// Config validation errors
	if _, err := NewController(ctx, ControllerConfig{AgentUID: 0}); err == nil {
		t.Error("expected AgentUID=0 to fail")
	}
	if _, err := NewController(ctx, ControllerConfig{AgentUID: 65102, BrokerIP: "not-an-ip"}); err == nil {
		t.Error("expected invalid BrokerIP to fail")
	}

	// Missing BPFObjectPath degrades when RequireBPF=false, fails when RequireBPF=true
	if c, err := NewController(ctx, ControllerConfig{
		AgentUID:      65102,
		BPFObjectPath: "/nonexistent/egress_monitor.bpf.o",
		RequireBPF:    false,
	}); err != nil || c.Active() {
		t.Errorf("expected graceful fallback on missing BPFObjectPath, got active=%v err=%v", c.Active(), err)
	} else {
		_ = c.Close()
	}
	if _, err := NewController(ctx, ControllerConfig{
		AgentUID:      65102,
		BPFObjectPath: "/nonexistent/egress_monitor.bpf.o",
		RequireBPF:    true,
	}); err == nil {
		t.Error("expected missing BPFObjectPath with RequireBPF=true to fail")
	}

	// LinuxBPFBackend.ProbeAndLoad with real ELF bytes and missing cgroup dir
	if raw, err := os.ReadFile(filepath.Join(".", "egress_monitor.bpf.o")); err == nil {
		if _, perr := (LinuxBPFBackend{}).ProbeAndLoad(ctx, raw, "/nonexistent-cgroup", ConfigValue{}); perr == nil {
			t.Error("expected LinuxBPFBackend.ProbeAndLoad on missing cgroup to fail")
		}
		// With existing temp dir lacking cgroup.controllers or real /sys/fs/cgroup
		if _, perr := (LinuxBPFBackend{}).ProbeAndLoad(ctx, raw, "", ConfigValue{}); perr == nil {
			t.Log("ProbeAndLoad unexpectedly succeeded on host cgroup")
		}
	}

	// DecodeEgressEvent variants: CONNECT6, EXEC, ALLOW, unknown
	for _, tc := range []struct {
		evType      uint8
		verdict     uint8
		wantEvName  string
		wantVerName string
	}{
		{EventConnect6, VerdictAllow, "CONNECT6", "ALLOW"},
		{EventExec, VerdictAllow, "EXEC", "ALLOW"},
		{99, 88, "UNKNOWN(99)", "UNKNOWN(88)"},
	} {
		raw := make([]byte, 40)
		raw[22] = tc.evType
		raw[23] = tc.verdict
		ev, err := DecodeEgressEvent(raw)
		if err != nil {
			t.Fatalf("DecodeEgressEvent error: %v", err)
		}
		if ev.EventName != tc.wantEvName || ev.VerdictName != tc.wantVerName {
			t.Errorf("got (%q, %q), want (%q, %q)", ev.EventName, ev.VerdictName, tc.wantEvName, tc.wantVerName)
		}
	}

	// UpdateAllowedIPv4 error propagation & EXEC/ALLOW audit logging
	prog := newMockLoadedProgram()
	var auditBuf bytes.Buffer
	ctrl, err := NewController(ctx, ControllerConfig{
		AgentUID:    65102,
		Backend:     mockBackend{prog: prog},
		AuditWriter: &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewController error: %v", err)
	}
	prog.inEvents <- EgressEvent{EventType: EventExec, Verdict: VerdictAllow, Comm: "sh"}
	prog.inEvents <- EgressEvent{EventType: EventConnect4, Verdict: VerdictAllow, DstIP: net.ParseIP("10.200.1.1").To4(), DstPort: 53}
	<-ctrl.Events()
	<-ctrl.Events()

	prog.updateErr = errors.New("map update failed")
	if err := ctrl.SyncResolvedIPs(ctx, []dns.ResolvedIP{{IP: net.ParseIP("52.216.10.20"), TTL: 60}}); err == nil {
		t.Error("expected SyncResolvedIPs to propagate UpdateAllowedIPv4 error")
	}
	_ = ctrl.Close()

	if !strings.Contains(auditBuf.String(), "EBPF_EXEC") || !strings.Contains(auditBuf.String(), "EBPF_EGRESS_ALLOW") {
		t.Errorf("expected EBPF_EXEC and EBPF_EGRESS_ALLOW in audit log, got %s", auditBuf.String())
	}
}

func TestController_AttachedAndRequireBPF(t *testing.T) {
	ctx := context.Background()

	// 1. Nil controller reports Attached() == false and CgroupPath() == "".
	var nilCtrl *Controller
	if nilCtrl.Attached() || nilCtrl.CgroupPath() != "" {
		t.Fatalf("expected nil controller Attached=false CgroupPath=''")
	}

	// 2. RequireBPF=true without BPFObjectPath or BPFObjectBytes using LinuxBPFBackend must fail closed.
	if _, err := NewController(ctx, ControllerConfig{
		AgentUID:   65102,
		RequireBPF: true,
	}); err == nil {
		t.Fatal("expected RequireBPF=true with empty ELF to fail closed")
	}

	// 3. RequireBPF=false with failing backend degrades gracefully (Attached() == false).
	fallbackCtrl, err := NewController(ctx, ControllerConfig{
		AgentUID:   65102,
		CgroupPath: "/sys/fs/cgroup/test",
		RequireBPF: false,
		Backend:    mockBackend{err: errors.New("permission denied")},
	})
	if err != nil {
		t.Fatalf("expected graceful fallback, got: %v", err)
	}
	if fallbackCtrl.Attached() {
		t.Fatal("expected fallback controller Attached() == false")
	}
	if fallbackCtrl.CgroupPath() != "/sys/fs/cgroup/test" {
		t.Fatalf("expected CgroupPath=/sys/fs/cgroup/test, got %q", fallbackCtrl.CgroupPath())
	}
	_ = fallbackCtrl.Close()

	// 4. Successful load sets Attached() == true until Close().
	attachedCtrl, err := NewController(ctx, ControllerConfig{
		AgentUID:       65102,
		CgroupPath:     "/sys/fs/cgroup/test",
		BPFObjectBytes: []byte("dummy-elf"),
		RequireBPF:     true,
		Backend:        mockBackend{prog: newMockLoadedProgram()},
	})
	if err != nil {
		t.Fatalf("expected attached controller, got: %v", err)
	}
	if !attachedCtrl.Attached() {
		t.Fatal("expected Attached() == true")
	}
	_ = attachedCtrl.Close()
	if attachedCtrl.Attached() {
		t.Fatal("expected Attached() == false after Close()")
	}
}
