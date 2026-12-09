package bpf

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Kesab2909/cellblock/02-containment/dns"
)

const (
	EventConnect4 uint8 = 1
	EventConnect6 uint8 = 2
	EventExec     uint8 = 3

	VerdictAllow uint8 = 1
	VerdictDeny  uint8 = 2

	defaultCgroupPath     = "/sys/fs/cgroup"
	defaultBrokerDNSPort  = 53
	defaultBrokerHTTPPort = 8080
	minTTLSeconds         = 30
	maxTTLSeconds         = 300

	configValueSize    = 16
	rawEgressEventSize = 40
)

var requiredBPFSections = []string{
	".maps",
	"cgroup/connect4",
	"cgroup/connect6",
	"tracepoint/sched/sched_process_exec",
	"license",
}

// ConfigValue matches struct cellblock_cfg in egress_monitor.bpf.c (16 bytes).
type ConfigValue struct {
	AgentUID       uint32
	BrokerIPBE     uint32
	BrokerDNSPort  uint16
	BrokerHTTPPort uint16
	BlockIPv6      uint8
	Enforce        uint8
	Pad            uint16
}

// RawEgressEvent matches struct egress_event in egress_monitor.bpf.c (40 bytes).
type RawEgressEvent struct {
	TimestampNS uint64
	PID         uint32
	UID         uint32
	DstIPBE     uint32
	DstPort     uint16
	EventType   uint8
	Verdict     uint8
	Comm        [16]byte
}

func init() {
	if binary.Size(ConfigValue{}) != configValueSize {
		panic(fmt.Sprintf("ConfigValue ABI size mismatch: got %d, want %d", binary.Size(ConfigValue{}), configValueSize))
	}
	if binary.Size(RawEgressEvent{}) != rawEgressEventSize {
		panic(fmt.Sprintf("RawEgressEvent ABI size mismatch: got %d, want %d", binary.Size(RawEgressEvent{}), rawEgressEventSize))
	}
}

// EgressEvent is the decoded human-readable telemetry event emitted by the eBPF ring buffer.
type EgressEvent struct {
	TimestampNS uint64 `json:"timestamp_ns"`
	PID         uint32 `json:"pid"`
	UID         uint32 `json:"uid"`
	DstIP       net.IP `json:"dst_ip,omitempty"`
	DstPort     uint16 `json:"dst_port,omitempty"`
	EventType   uint8  `json:"event_type"`
	EventName   string `json:"event_name"`
	Verdict     uint8  `json:"verdict"`
	VerdictName string `json:"verdict_name"`
	Comm        string `json:"comm"`
}

// BPFObjectMetadata describes a validated eBPF ELF64 relocatable object.
type BPFObjectMetadata struct {
	Machine  elf.Machine
	Class    elf.Class
	Sections []string
	License  string
}

// LoadedProgram abstracts an active loaded eBPF program and its maps/ringbuf.
type LoadedProgram interface {
	UpdateConfig(cfg ConfigValue) error
	UpdateAllowedIPv4(ipBE uint32, expiryNS uint64) error
	ReadEvents(ctx context.Context, out chan<- EgressEvent) error
	Close() error
}

// BPFSyscallBackend abstracts probing/loading the eBPF ELF object into the kernel.
type BPFSyscallBackend interface {
	ProbeAndLoad(ctx context.Context, elfBytes []byte, cgroupPath string, cfg ConfigValue) (LoadedProgram, error)
}

// LinuxBPFBackend probes cgroup v2 and SYS_BPF availability on Linux hosts.
type LinuxBPFBackend struct{}

// ProbeAndLoad validates elfBytes, checks cgroup v2 availability, and probes SYS_BPF.
func (LinuxBPFBackend) ProbeAndLoad(ctx context.Context, elfBytes []byte, cgroupPath string, cfg ConfigValue) (LoadedProgram, error) {
	if _, err := ValidateBPFObject(elfBytes); err != nil {
		return nil, err
	}
	if cgroupPath == "" {
		cgroupPath = defaultCgroupPath
	}
	if _, err := os.Stat(filepath.Join(cgroupPath, "cgroup.controllers")); err != nil {
		return nil, fmt.Errorf("cgroup v2 unified hierarchy unavailable at %s: %w", cgroupPath, err)
	}

	// Probe SYS_BPF capability without CGO; unprivileged kernels return EPERM or ENOSYS.
	sysBPF, ok := sysBPFNumber()
	if !ok {
		return nil, fmt.Errorf("SYS_BPF unsupported on %s: %w", runtime.GOARCH, syscall.ENOSYS)
	}
	_, _, errno := syscall.Syscall(sysBPF, 0, 0, 0)
	if errno == syscall.EPERM || errno == syscall.EACCES || errno == syscall.ENOSYS {
		return nil, fmt.Errorf("SYS_BPF unavailable: %w", errno)
	}

	return nil, fmt.Errorf("pure-Go SYS_BPF CO-RE relocation not available: %w", syscall.ENOSYS)
}

func sysBPFNumber() (uintptr, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 321, true
	case "arm64":
		return 280, true
	default:
		return 0, false
	}
}

// ValidateBPFObject inspects an eBPF ELF64 object using debug/elf without CGO.
func ValidateBPFObject(elfBytes []byte) (*BPFObjectMetadata, error) {
	if len(elfBytes) == 0 {
		return nil, errors.New("empty eBPF ELF object")
	}
	f, err := elf.NewFile(bytes.NewReader(elfBytes))
	if err != nil {
		return nil, fmt.Errorf("parse eBPF ELF: %w", err)
	}
	defer f.Close()

	if f.Class != elf.ELFCLASS64 {
		return nil, fmt.Errorf("expected ELFCLASS64, got %s", f.Class)
	}
	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("expected EM_BPF (%d), got %s (%d)", elf.EM_BPF, f.Machine, f.Machine)
	}

	secMap := make(map[string]*elf.Section, len(f.Sections))
	secNames := make([]string, 0, len(f.Sections))
	for _, s := range f.Sections {
		secMap[s.Name] = s
		secNames = append(secNames, s.Name)
	}

	for _, req := range requiredBPFSections {
		if _, ok := secMap[req]; !ok {
			return nil, fmt.Errorf("missing required eBPF ELF section %q", req)
		}
	}

	var licenseStr string
	if licSec := secMap["license"]; licSec != nil {
		if data, rerr := licSec.Data(); rerr == nil {
			licenseStr = strings.TrimRight(string(data), "\x00")
		}
	}

	return &BPFObjectMetadata{
		Machine:  f.Machine,
		Class:    f.Class,
		Sections: secNames,
		License:  licenseStr,
	}, nil
}

// EncodeConfigValue serializes ConfigValue into its exact 16-byte kernel ABI layout.
func EncodeConfigValue(cfg ConfigValue) ([]byte, error) {
	buf := make([]byte, configValueSize)
	binary.LittleEndian.PutUint32(buf[0:4], cfg.AgentUID)
	binary.BigEndian.PutUint32(buf[4:8], cfg.BrokerIPBE)
	binary.LittleEndian.PutUint16(buf[8:10], cfg.BrokerDNSPort)
	binary.LittleEndian.PutUint16(buf[10:12], cfg.BrokerHTTPPort)
	buf[12] = cfg.BlockIPv6
	buf[13] = cfg.Enforce
	binary.LittleEndian.PutUint16(buf[14:16], cfg.Pad)
	return buf, nil
}

// DecodeEgressEvent decodes a 40-byte RawEgressEvent from the eBPF ring buffer.
func DecodeEgressEvent(raw []byte) (EgressEvent, error) {
	if len(raw) < rawEgressEventSize {
		return EgressEvent{}, fmt.Errorf("egress_event truncated: got %d bytes, want %d", len(raw), rawEgressEventSize)
	}

	ts := binary.LittleEndian.Uint64(raw[0:8])
	pid := binary.LittleEndian.Uint32(raw[8:12])
	uid := binary.LittleEndian.Uint32(raw[12:16])
	dstPort := binary.LittleEndian.Uint16(raw[20:22])
	evType := raw[22]
	verdict := raw[23]

	var dstIP net.IP
	if raw[16]|raw[17]|raw[18]|raw[19] != 0 {
		dstIP = net.IPv4(raw[16], raw[17], raw[18], raw[19]).To4()
	}

	commBytes := raw[24:40]
	if nul := bytes.IndexByte(commBytes, 0); nul >= 0 {
		commBytes = commBytes[:nul]
	}

	return EgressEvent{
		TimestampNS: ts,
		PID:         pid,
		UID:         uid,
		DstIP:       dstIP,
		DstPort:     dstPort,
		EventType:   evType,
		EventName:   eventTypeName(evType),
		Verdict:     verdict,
		VerdictName: verdictName(verdict),
		Comm:        string(commBytes),
	}, nil
}

func eventTypeName(t uint8) string {
	switch t {
	case EventConnect4:
		return "CONNECT4"
	case EventConnect6:
		return "CONNECT6"
	case EventExec:
		return "EXEC"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

func verdictName(v uint8) string {
	switch v {
	case VerdictAllow:
		return "ALLOW"
	case VerdictDeny:
		return "DENY"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", v)
	}
}

// ControllerConfig configures the eBPF enforcement and telemetry controller.
type ControllerConfig struct {
	BPFObjectPath  string
	BPFObjectBytes []byte
	CgroupPath     string
	AgentUID       uint32
	BrokerIP       string
	BrokerDNSPort  uint16
	BrokerHTTPPort uint16
	BlockIPv6      bool
	Enforce        bool
	RequireBPF     bool
	Backend        BPFSyscallBackend
	AuditWriter    io.Writer
}

type auditRecord struct {
	Timestamp string `json:"ts"`
	Event     string `json:"event"`
	PID       uint32 `json:"pid,omitempty"`
	UID       uint32 `json:"uid,omitempty"`
	DstIP     string `json:"dst_ip,omitempty"`
	DstPort   uint16 `json:"dst_port,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Controller manages the eBPF program lifecycle, allowed_ipv4 synchronization, and event streaming.
type Controller struct {
	mu         sync.RWMutex
	active     bool
	cgroupPath string
	prog       LoadedProgram
	events     chan EgressEvent
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	closed     bool
	auditMu    sync.Mutex
	auditW     io.Writer
}

// NewController validates cfg, loads the eBPF program via Backend (degrading gracefully if
// RequireBPF is false), and starts the ring-buffer event consumer.
func NewController(ctx context.Context, cfg ControllerConfig) (*Controller, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.AgentUID == 0 {
		return nil, errors.New("AgentUID must not be 0")
	}
	if cfg.BrokerIP == "" {
		cfg.BrokerIP = "10.200.1.1"
	}
	brokerIP4 := net.ParseIP(cfg.BrokerIP).To4()
	if brokerIP4 == nil {
		return nil, fmt.Errorf("invalid IPv4 BrokerIP %q", cfg.BrokerIP)
	}
	if cfg.BrokerDNSPort == 0 {
		cfg.BrokerDNSPort = defaultBrokerDNSPort
	}
	if cfg.BrokerHTTPPort == 0 {
		cfg.BrokerHTTPPort = defaultBrokerHTTPPort
	}
	if cfg.CgroupPath == "" {
		cfg.CgroupPath = defaultCgroupPath
	}
	if cfg.Backend == nil {
		cfg.Backend = LinuxBPFBackend{}
	}
	if cfg.AuditWriter == nil {
		cfg.AuditWriter = io.Discard
	}

	elfBytes := cfg.BPFObjectBytes
	if len(elfBytes) == 0 && cfg.BPFObjectPath != "" {
		var err error
		elfBytes, err = os.ReadFile(cfg.BPFObjectPath)
		if err != nil {
			if cfg.RequireBPF {
				return nil, fmt.Errorf("require-ebpf enabled: read eBPF object %s: %w", cfg.BPFObjectPath, err)
			}
			ctrl := &Controller{
				active:     false,
				cgroupPath: cfg.CgroupPath,
				events:     make(chan EgressEvent),
				auditW:     cfg.AuditWriter,
			}
			ctrl.emitAudit(auditRecord{Event: "EBPF_UNAVAILABLE_FALLBACK", Reason: err.Error()})
			return ctrl, nil
		}
	}

	var blockV6 uint8
	if cfg.BlockIPv6 {
		blockV6 = 1
	}
	var enforce uint8
	if cfg.Enforce {
		enforce = 1
	}

	cfgVal := ConfigValue{
		AgentUID:       cfg.AgentUID,
		BrokerIPBE:     binary.BigEndian.Uint32(brokerIP4),
		BrokerDNSPort:  cfg.BrokerDNSPort,
		BrokerHTTPPort: cfg.BrokerHTTPPort,
		BlockIPv6:      blockV6,
		Enforce:        enforce,
	}

	ctrl := &Controller{
		cgroupPath: cfg.CgroupPath,
		events:     make(chan EgressEvent, 128),
		auditW:     cfg.AuditWriter,
	}

	prog, err := cfg.Backend.ProbeAndLoad(ctx, elfBytes, cfg.CgroupPath, cfgVal)
	if err != nil {
		if cfg.RequireBPF {
			return nil, fmt.Errorf("require-ebpf enabled: kernel eBPF cgroup attachment failed: %w", err)
		}
		ctrl.active = false
		ctrl.emitAudit(auditRecord{Event: "EBPF_UNAVAILABLE_FALLBACK", Reason: err.Error()})
		return ctrl, nil
	}

	if err := prog.UpdateConfig(cfgVal); err != nil {
		_ = prog.Close()
		return nil, fmt.Errorf("update eBPF config_map: %w", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	ctrl.active = true
	ctrl.prog = prog
	ctrl.cancel = cancel

	rawCh := make(chan EgressEvent, 128)
	ctrl.wg.Add(2)
	go func() {
		defer ctrl.wg.Done()
		defer close(rawCh)
		_ = prog.ReadEvents(runCtx, rawCh)
	}()
	go func() {
		defer ctrl.wg.Done()
		defer close(ctrl.events)
		for ev := range rawCh {
			ctrl.auditEgressEvent(ev)
			select {
			case ctrl.events <- ev:
			case <-runCtx.Done():
				return
			}
		}
	}()

	return ctrl, nil
}

// Active reports whether the eBPF program is loaded and enforcing/monitoring in kernel space.
func (c *Controller) Active() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active && !c.closed
}

// Attached reports whether the eBPF ELF object was loaded into the kernel and attached to the target cgroup.
func (c *Controller) Attached() bool {
	return c.Active()
}

// CgroupPath returns the target cgroup v2 path configured for eBPF attachment.
func (c *Controller) CgroupPath() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cgroupPath
}

// SyncResolvedIPs pushes resolved IPv4 addresses and monotonic expiry timestamps into allowed_ipv4.
func (c *Controller) SyncResolvedIPs(ctx context.Context, records []dns.ResolvedIP) error {
	if !c.Active() || len(records) == 0 {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.RLock()
	prog := c.prog
	c.mu.RUnlock()
	if prog == nil {
		return nil
	}

	nowNS := nowMonotonicNS()
	for _, rec := range records {
		ip4 := rec.IP.To4()
		if ip4 == nil {
			continue
		}
		ttl := rec.TTL
		if ttl < minTTLSeconds {
			ttl = minTTLSeconds
		} else if ttl > maxTTLSeconds {
			ttl = maxTTLSeconds
		}
		ipBE := binary.BigEndian.Uint32(ip4)
		expiryNS := nowNS + uint64(ttl)*1_000_000_000
		if err := prog.UpdateAllowedIPv4(ipBE, expiryNS); err != nil {
			return fmt.Errorf("update allowed_ipv4 for %s: %w", ip4.String(), err)
		}
	}
	return nil
}

// Events returns the decoded eBPF ring-buffer telemetry stream.
func (c *Controller) Events() <-chan EgressEvent {
	return c.events
}

// Close idempotently stops the event reader and releases the loaded eBPF program.
func (c *Controller) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	active := c.active
	c.active = false
	cancel := c.cancel
	prog := c.prog
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if prog != nil {
		err = prog.Close()
	}
	if active {
		c.wg.Wait()
	} else {
		close(c.events)
	}
	return err
}

func (c *Controller) auditEgressEvent(ev EgressEvent) {
	name := "EBPF_EGRESS_ALLOW"
	if ev.EventType == EventExec {
		name = "EBPF_EXEC"
	} else if ev.Verdict == VerdictDeny {
		name = "EBPF_EGRESS_DENY"
	}

	var ipStr string
	if ev.DstIP != nil {
		ipStr = ev.DstIP.String()
	}
	c.emitAudit(auditRecord{
		Event:   name,
		PID:     ev.PID,
		UID:     ev.UID,
		DstIP:   ipStr,
		DstPort: ev.DstPort,
		Comm:    ev.Comm,
	})
}

func (c *Controller) emitAudit(rec auditRecord) {
	if c.auditW == nil || c.auditW == io.Discard {
		return
	}
	rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')

	c.auditMu.Lock()
	_, _ = c.auditW.Write(line)
	c.auditMu.Unlock()
}

func nowMonotonicNS() uint64 {
	var ts syscall.Timespec
	if err := clockGettimeMonotonic(&ts); err == nil {
		return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
	}
	return uint64(time.Now().UnixNano())
}

func clockGettimeMonotonic(ts *syscall.Timespec) error {
	const clockMonotonic = 1
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(ts)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}
