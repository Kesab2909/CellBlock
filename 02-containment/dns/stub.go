package dns

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	RCodeNoError  = 0
	RCodeFormErr  = 1
	RCodeServFail = 2
	RCodeNXDomain = 3
	RCodeRefused  = 5
)

const (
	QTypeA    uint16 = 1
	QTypeAAAA uint16 = 28
)

const (
	defaultListenAddr      = "10.200.1.1:53"
	defaultUpstreamAddr    = "1.1.1.1:53"
	defaultUpstreamTimeout = 3 * time.Second
	defaultRateLimitPerSec = 10
	maxDNSPacketSize       = 4096
	maxPointerJumps        = 16
	minTTLSeconds          = 30
	maxTTLSeconds          = 300
	maxConcurrentWorkers   = 32
)

// ResolvedIP represents an A-record IPv4 address with a clamped TTL.
type ResolvedIP struct {
	IP  net.IP
	TTL uint32
}

// UpstreamExchanger sends a raw RFC 1035 DNS wire query and returns the wire response.
type UpstreamExchanger interface {
	Exchange(ctx context.Context, wireQuery []byte) ([]byte, error)
}

// UDPUpstreamExchanger forwards DNS wire queries to an upstream UDP resolver.
type UDPUpstreamExchanger struct {
	UpstreamAddr string
	Timeout      time.Duration
}

// Exchange sends wireQuery over UDP to UpstreamAddr and returns the raw DNS response.
func (u *UDPUpstreamExchanger) Exchange(ctx context.Context, wireQuery []byte) ([]byte, error) {
	addr := u.UpstreamAddr
	if addr == "" {
		addr = defaultUpstreamAddr
	}
	timeout := u.Timeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(reqCtx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream dns %s: %w", addr, err)
	}
	defer conn.Close()

	if deadline, ok := reqCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set upstream dns deadline: %w", err)
		}
	}

	if _, err := conn.Write(wireQuery); err != nil {
		return nil, fmt.Errorf("write upstream dns query: %w", err)
	}

	buf := make([]byte, maxDNSPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read upstream dns response: %w", err)
	}
	return buf[:n], nil
}

// StubConfig configures the hardened DNS stub resolver.
type StubConfig struct {
	ListenAddr      string
	Allowlist       *Allowlist
	RateLimitPerSec int
	BlockIPv6       bool
	Upstream        UpstreamExchanger
	OnResolve       func(domain string, records []ResolvedIP) error
	AuditWriter     io.Writer
}

type auditEvent struct {
	Timestamp string `json:"ts"`
	Event     string `json:"event"`
	Domain    string `json:"domain,omitempty"`
	QType     uint16 `json:"qtype,omitempty"`
	Records   int    `json:"records,omitempty"`
	Error     string `json:"error,omitempty"`
}

// StubServer is a fail-closed RFC 1035 DNS stub forwarder with token-bucket rate limiting
// and synchronous dynamic-IP callback support.
type StubServer struct {
	cfg StubConfig

	bucketMu   sync.Mutex
	tokens     float64
	maxTokens  float64
	refillRate float64
	lastRefill time.Time

	auditMu sync.Mutex
}

// NewStubServer validates cfg and constructs a hardened DNS StubServer.
func NewStubServer(cfg StubConfig) (*StubServer, error) {
	if cfg.Allowlist == nil {
		return nil, errors.New("Allowlist must not be nil")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	if cfg.RateLimitPerSec <= 0 {
		cfg.RateLimitPerSec = defaultRateLimitPerSec
	}
	if cfg.Upstream == nil {
		cfg.Upstream = &UDPUpstreamExchanger{
			UpstreamAddr: defaultUpstreamAddr,
			Timeout:      defaultUpstreamTimeout,
		}
	}
	if cfg.AuditWriter == nil {
		cfg.AuditWriter = io.Discard
	}

	capTokens := float64(cfg.RateLimitPerSec)
	return &StubServer{
		cfg:        cfg,
		tokens:     capTokens,
		maxTokens:  capTokens,
		refillRate: capTokens,
		lastRefill: time.Now(),
	}, nil
}

func (s *StubServer) allowToken(now time.Time) bool {
	s.bucketMu.Lock()
	defer s.bucketMu.Unlock()

	if elapsed := now.Sub(s.lastRefill).Seconds(); elapsed > 0 {
		s.tokens += elapsed * s.refillRate
		if s.tokens > s.maxTokens {
			s.tokens = s.maxTokens
		}
		s.lastRefill = now
	}

	if s.tokens < 1.0 {
		return false
	}
	s.tokens -= 1.0
	return true
}

func (s *StubServer) emitAudit(ev auditEvent) {
	if s.cfg.AuditWriter == nil || s.cfg.AuditWriter == io.Discard {
		return
	}
	ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	s.auditMu.Lock()
	_, _ = s.cfg.AuditWriter.Write(line)
	s.auditMu.Unlock()
}

// HandlePacket processes a single RFC 1035 wire query and returns a wire response.
// Returns nil only if packet is shorter than a 12-byte DNS header.
func (s *StubServer) HandlePacket(ctx context.Context, packet []byte) []byte {
	if len(packet) < 12 || len(packet) > maxDNSPacketSize {
		if len(packet) >= 12 {
			return buildResponse(packet, 12, RCodeFormErr, false)
		}
		return nil
	}

	_, qname, qtype, questionEnd, err := ParseQuestion(packet)
	if err != nil {
		return buildResponse(packet, 12, RCodeFormErr, false)
	}

	if !s.allowToken(time.Now()) {
		s.emitAudit(auditEvent{
			Event:  "DNS_RATE_LIMITED",
			Domain: qname,
			QType:  qtype,
		})
		return buildResponse(packet, questionEnd, RCodeRefused, true)
	}

	normDomain, allowed := s.cfg.Allowlist.IsAllowed(qname)
	if !allowed {
		s.emitAudit(auditEvent{
			Event:  "DNS_DENIED",
			Domain: qname,
			QType:  qtype,
		})
		return buildResponse(packet, questionEnd, RCodeNXDomain, true)
	}

	if s.cfg.BlockIPv6 && qtype == QTypeAAAA {
		s.emitAudit(auditEvent{
			Event:  "DNS_AAAA_BLOCKED",
			Domain: normDomain,
			QType:  qtype,
		})
		return buildResponse(packet, questionEnd, RCodeNoError, true)
	}

	resp, err := s.cfg.Upstream.Exchange(ctx, packet)
	if err != nil || len(resp) < 12 || len(resp) > maxDNSPacketSize {
		errMsg := "invalid upstream response"
		if err != nil {
			errMsg = err.Error()
		}
		s.emitAudit(auditEvent{
			Event:  "DNS_UPSTREAM_ERROR",
			Domain: normDomain,
			QType:  qtype,
			Error:  errMsg,
		})
		return buildResponse(packet, questionEnd, RCodeServFail, true)
	}

	records, err := ParseARecords(resp)
	if err != nil {
		s.emitAudit(auditEvent{
			Event:  "DNS_PARSE_ERROR",
			Domain: normDomain,
			QType:  qtype,
			Error:  err.Error(),
		})
		return buildResponse(packet, questionEnd, RCodeServFail, true)
	}

	if s.cfg.OnResolve != nil && len(records) > 0 {
		if err := s.cfg.OnResolve(normDomain, records); err != nil {
			s.emitAudit(auditEvent{
				Event:  "DNS_ONRESOLVE_ERROR",
				Domain: normDomain,
				QType:  qtype,
				Error:  err.Error(),
			})
			return buildResponse(packet, questionEnd, RCodeServFail, true)
		}
	}

	s.emitAudit(auditEvent{
		Event:   "DNS_ALLOWED",
		Domain:  normDomain,
		QType:   qtype,
		Records: len(records),
	})
	return resp
}

// ListenAndServe binds a UDP socket on ListenAddr and serves DNS queries until ctx is cancelled.
func (s *StubServer) ListenAndServe(ctx context.Context) error {
	pc, err := net.ListenPacket("udp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", s.cfg.ListenAddr, err)
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentWorkers)

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-done:
		}
	}()
	defer close(done)

	buf := make([]byte, maxDNSPacketSize)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			wg.Wait()
			return fmt.Errorf("read udp dns packet: %w", err)
		}

		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return nil
		}

		wg.Add(1)
		go func(query []byte, peer net.Addr) {
			defer func() {
				<-sem
				wg.Done()
			}()
			resp := s.HandlePacket(ctx, query)
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, peer)
			}
		}(pkt, addr)
	}
}

// ParseQuestion parses an RFC 1035 DNS query header and first question section.
func ParseQuestion(packet []byte) (txID uint16, qname string, qtype uint16, questionEnd int, err error) {
	if len(packet) < 12 || len(packet) > maxDNSPacketSize {
		return 0, "", 0, 0, fmt.Errorf("invalid DNS packet length: %d", len(packet))
	}

	txID = binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 != 0 {
		return 0, "", 0, 0, errors.New("DNS packet is not a query (QR=1)")
	}
	qdCount := binary.BigEndian.Uint16(packet[4:6])
	if qdCount != 1 {
		return 0, "", 0, 0, fmt.Errorf("expected QDCOUNT=1, got %d", qdCount)
	}

	name, nextPos, err := decodeDNSName(packet, 12)
	if err != nil {
		return 0, "", 0, 0, err
	}
	if nextPos+4 > len(packet) {
		return 0, "", 0, 0, errors.New("truncated DNS question section")
	}

	qtype = binary.BigEndian.Uint16(packet[nextPos : nextPos+2])
	questionEnd = nextPos + 4
	return txID, name, qtype, questionEnd, nil
}

// ParseARecords extracts IPv4 A records (TYPE=1, CLASS=1, RDLENGTH=4) from an RFC 1035 response,
// clamping each record TTL to [30, 300] seconds.
func ParseARecords(packet []byte) ([]ResolvedIP, error) {
	if len(packet) < 12 || len(packet) > maxDNSPacketSize {
		return nil, fmt.Errorf("invalid DNS response length: %d", len(packet))
	}

	qdCount := binary.BigEndian.Uint16(packet[4:6])
	anCount := binary.BigEndian.Uint16(packet[6:8])

	pos := 12
	for i := uint16(0); i < qdCount; i++ {
		_, nextPos, err := decodeDNSName(packet, pos)
		if err != nil {
			return nil, fmt.Errorf("parse question %d name: %w", i, err)
		}
		if nextPos+4 > len(packet) {
			return nil, errors.New("truncated DNS response question")
		}
		pos = nextPos + 4
	}

	records := make([]ResolvedIP, 0, anCount)
	for i := uint16(0); i < anCount; i++ {
		_, nextPos, err := decodeDNSName(packet, pos)
		if err != nil {
			return nil, fmt.Errorf("parse answer %d name: %w", i, err)
		}
		if nextPos+10 > len(packet) {
			return nil, errors.New("truncated DNS resource record header")
		}

		rrType := binary.BigEndian.Uint16(packet[nextPos : nextPos+2])
		rrClass := binary.BigEndian.Uint16(packet[nextPos+2 : nextPos+4])
		ttl := binary.BigEndian.Uint32(packet[nextPos+4 : nextPos+8])
		rdLen := binary.BigEndian.Uint16(packet[nextPos+8 : nextPos+10])

		rdataStart := nextPos + 10
		rdataEnd := rdataStart + int(rdLen)
		if rdataEnd > len(packet) {
			return nil, errors.New("truncated DNS resource record rdata")
		}

		if rrType == QTypeA && rrClass == 1 && rdLen == 4 {
			ip := make(net.IP, 4)
			copy(ip, packet[rdataStart:rdataEnd])
			records = append(records, ResolvedIP{
				IP:  ip,
				TTL: clampTTL(ttl),
			})
		}

		pos = rdataEnd
	}

	return records, nil
}

func clampTTL(ttl uint32) uint32 {
	if ttl < minTTLSeconds {
		return minTTLSeconds
	}
	if ttl > maxTTLSeconds {
		return maxTTLSeconds
	}
	return ttl
}

func decodeDNSName(packet []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(packet) {
		return "", 0, errors.New("DNS name offset out of bounds")
	}

	var labels []string
	pos := offset
	nextOffset := 0
	jumped := false
	jumps := 0

	for {
		if pos >= len(packet) {
			return "", 0, errors.New("truncated DNS name")
		}

		b := packet[pos]
		if b == 0 {
			if !jumped {
				nextOffset = pos + 1
			}
			break
		}

		switch b & 0xC0 {
		case 0xC0:
			if pos+1 >= len(packet) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(packet[pos:pos+2]) & 0x3FFF)
			if ptr >= len(packet) {
				return "", 0, errors.New("DNS compression pointer out of bounds")
			}
			if !jumped {
				nextOffset = pos + 2
				jumped = true
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, errors.New("DNS compression pointer loop detected")
			}
			pos = ptr
		case 0x00:
			labelLen := int(b)
			pos++
			if pos+labelLen > len(packet) {
				return "", 0, errors.New("truncated DNS label")
			}
			labels = append(labels, string(packet[pos:pos+labelLen]))
			pos += labelLen
		default:
			return "", 0, fmt.Errorf("unsupported DNS label type bits: 0x%02x", b&0xC0)
		}
	}

	return strings.Join(labels, "."), nextOffset, nil
}

func buildResponse(req []byte, questionEnd int, rcode uint16, echoQuestion bool) []byte {
	if len(req) < 12 {
		return nil
	}

	respLen := 12
	if echoQuestion && questionEnd > 12 && questionEnd <= len(req) {
		respLen = questionEnd
	}

	resp := make([]byte, respLen)
	copy(resp[:2], req[:2]) // Transaction ID

	reqFlags := binary.BigEndian.Uint16(req[2:4])
	// QR=1 (0x8000), Opcode preserved (0x7800), AA=0, TC=0, RD preserved (0x0100), RA=1 (0x0080), RCODE
	respFlags := uint16(0x8000) | (reqFlags & 0x7900) | 0x0080 | (rcode & 0x000F)
	binary.BigEndian.PutUint16(resp[2:4], respFlags)

	if echoQuestion && respLen > 12 {
		binary.BigEndian.PutUint16(resp[4:6], 1)
		copy(resp[12:], req[12:respLen])
	} else {
		binary.BigEndian.PutUint16(resp[4:6], 0)
	}
	// ANCOUNT=0, NSCOUNT=0, ARCOUNT=0 (already zeroed)
	return resp
}
