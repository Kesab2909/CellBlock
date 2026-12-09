package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockUpstream struct {
	calls atomic.Int32
	fn    func(ctx context.Context, wireQuery []byte) ([]byte, error)
}

func (m *mockUpstream) Exchange(ctx context.Context, wireQuery []byte) ([]byte, error) {
	m.calls.Add(1)
	return m.fn(ctx, wireQuery)
}

func encodeDNSName(name string) []byte {
	var buf bytes.Buffer
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed != "" {
		for _, label := range strings.Split(trimmed, ".") {
			buf.WriteByte(byte(len(label)))
			buf.WriteString(label)
		}
	}
	buf.WriteByte(0)
	return buf.Bytes()
}

func buildTestQuery(txID uint16, qname string, qtype uint16) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	buf.Write(hdr)
	buf.Write(encodeDNSName(qname))

	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // QCLASS=IN
	buf.Write(tail)
	return buf.Bytes()
}

func buildTestAResponse(query []byte, records []ResolvedIP) []byte {
	_, _, _, qEnd, err := ParseQuestion(query)
	if err != nil {
		qEnd = len(query)
	}
	resp := make([]byte, qEnd)
	copy(resp, query[:qEnd])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(records)))
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT=0
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT=0

	var buf bytes.Buffer
	buf.Write(resp)
	for _, rec := range records {
		buf.Write([]byte{0xC0, 0x0C}) // Compressed pointer to question QNAME at offset 12
		rr := make([]byte, 10)
		binary.BigEndian.PutUint16(rr[0:2], QTypeA)
		binary.BigEndian.PutUint16(rr[2:4], 1)
		binary.BigEndian.PutUint32(rr[4:8], rec.TTL)
		binary.BigEndian.PutUint16(rr[8:10], 4)
		buf.Write(rr)
		buf.Write(rec.IP.To4())
	}
	return buf.Bytes()
}

func TestNewStubServer_Validation(t *testing.T) {
	if _, err := NewStubServer(StubConfig{}); err == nil {
		t.Fatal("expected NewStubServer with nil Allowlist to fail")
	}

	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}
	srv, err := NewStubServer(StubConfig{Allowlist: al})
	if err != nil {
		t.Fatalf("NewStubServer unexpected error: %v", err)
	}
	if srv.cfg.ListenAddr != defaultListenAddr {
		t.Errorf("ListenAddr = %q, want %q", srv.cfg.ListenAddr, defaultListenAddr)
	}
	if srv.cfg.RateLimitPerSec != defaultRateLimitPerSec {
		t.Errorf("RateLimitPerSec = %d, want %d", srv.cfg.RateLimitPerSec, defaultRateLimitPerSec)
	}
}

func TestParseQuestion_And_PointerLoopProtection(t *testing.T) {
	q := buildTestQuery(0x1234, "API.Anthropic.COM.", QTypeA)
	txID, qname, qtype, qEnd, err := ParseQuestion(q)
	if err != nil {
		t.Fatalf("ParseQuestion unexpected error: %v", err)
	}
	if txID != 0x1234 || qname != "API.Anthropic.COM" || qtype != QTypeA || qEnd != len(q) {
		t.Fatalf("unexpected ParseQuestion result: txID=%x qname=%q qtype=%d qEnd=%d", txID, qname, qtype, qEnd)
	}

	// Self-referencing compression pointer loop at offset 12 -> 0xC00C
	loopPkt := make([]byte, 18)
	binary.BigEndian.PutUint16(loopPkt[0:2], 0x9999)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1)
	loopPkt[12] = 0xC0
	loopPkt[13] = 0x0C
	if _, _, _, _, err := ParseQuestion(loopPkt); err == nil {
		t.Fatal("expected pointer loop to fail")
	}

	// Oversized packet > 4096 bytes
	if _, _, _, _, err := ParseQuestion(make([]byte, maxDNSPacketSize+1)); err == nil {
		t.Fatal("expected oversized packet to fail")
	}
}

func TestParseARecords_TTLClampingAndCompressedPointers(t *testing.T) {
	q := buildTestQuery(0xABCD, "s3.us-east-1.amazonaws.com", QTypeA)
	resp := buildTestAResponse(q, []ResolvedIP{
		{IP: net.ParseIP("52.216.1.1"), TTL: 5},   // clamped to 30
		{IP: net.ParseIP("52.216.1.2"), TTL: 120}, // kept at 120
		{IP: net.ParseIP("52.216.1.3"), TTL: 900}, // clamped to 300
	})

	recs, err := ParseARecords(resp)
	if err != nil {
		t.Fatalf("ParseARecords error: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3", len(recs))
	}
	wantTTLs := []uint32{30, 120, 300}
	for i, wantTTL := range wantTTLs {
		if recs[i].TTL != wantTTL {
			t.Errorf("record[%d].TTL = %d, want %d", i, recs[i].TTL, wantTTL)
		}
	}
	if recs[0].IP.String() != "52.216.1.1" {
		t.Errorf("record[0].IP = %s, want 52.216.1.1", recs[0].IP.String())
	}
}

func TestStubServer_DenyUnapprovedAndBlockIPv6(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	upstream := &mockUpstream{
		fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
			return nil, errors.New("should not be called")
		},
	}

	var auditBuf bytes.Buffer
	srv, err := NewStubServer(StubConfig{
		Allowlist:       al,
		RateLimitPerSec: 10,
		BlockIPv6:       true,
		Upstream:        upstream,
		AuditWriter:     &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	// Unapproved subdomain -> NXDOMAIN (RCODE 3)
	deniedResp := srv.HandlePacket(context.Background(), buildTestQuery(0x1111, "evil.api.anthropic.com", QTypeA))
	if rcode := binary.BigEndian.Uint16(deniedResp[2:4]) & 0x0F; rcode != RCodeNXDomain {
		t.Errorf("denied RCODE = %d, want %d (NXDOMAIN)", rcode, RCodeNXDomain)
	}
	if !strings.Contains(auditBuf.String(), "DNS_DENIED") {
		t.Errorf("expected DNS_DENIED in audit log, got %s", auditBuf.String())
	}

	// Allowed domain + AAAA with BlockIPv6=true -> NOERROR (RCODE 0) empty answer
	aaaaResp := srv.HandlePacket(context.Background(), buildTestQuery(0x2222, "api.anthropic.com", QTypeAAAA))
	if rcode := binary.BigEndian.Uint16(aaaaResp[2:4]) & 0x0F; rcode != RCodeNoError {
		t.Errorf("AAAA RCODE = %d, want %d (NOERROR)", rcode, RCodeNoError)
	}
	if anCount := binary.BigEndian.Uint16(aaaaResp[6:8]); anCount != 0 {
		t.Errorf("AAAA ANCOUNT = %d, want 0", anCount)
	}
	if upstream.calls.Load() != 0 {
		t.Errorf("expected 0 upstream calls, got %d", upstream.calls.Load())
	}
}

func TestStubServer_RateLimiterAndSynchronousOnResolve(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	upstream := &mockUpstream{
		fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
			return buildTestAResponse(wireQuery, []ResolvedIP{
				{IP: net.ParseIP("160.79.104.10"), TTL: 10},
			}), nil
		},
	}

	var callbackInvoked atomic.Bool
	var callbackDomain string
	var callbackRecords []ResolvedIP
	var auditBuf bytes.Buffer

	srv, err := NewStubServer(StubConfig{
		Allowlist:       al,
		RateLimitPerSec: 2,
		BlockIPv6:       true,
		Upstream:        upstream,
		AuditWriter:     &auditBuf,
		OnResolve: func(domain string, records []ResolvedIP) error {
			callbackDomain = domain
			callbackRecords = records
			callbackInvoked.Store(true)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	// First 2 queries succeed and invoke OnResolve synchronously before returning.
	for i := 0; i < 2; i++ {
		callbackInvoked.Store(false)
		resp := srv.HandlePacket(context.Background(), buildTestQuery(uint16(i+1), "API.ANTHROPIC.COM.", QTypeA))
		if !callbackInvoked.Load() {
			t.Fatalf("query %d: OnResolve was not invoked synchronously before HandlePacket returned", i)
		}
		if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0F; rcode != RCodeNoError {
			t.Fatalf("query %d: RCODE = %d, want NOERROR", i, rcode)
		}
		if callbackDomain != "api.anthropic.com" {
			t.Errorf("callbackDomain = %q, want api.anthropic.com", callbackDomain)
		}
		if len(callbackRecords) != 1 || callbackRecords[0].TTL != 30 {
			t.Errorf("unexpected callbackRecords: %+v", callbackRecords)
		}
	}

	// Third immediate query exceeds bucket of 2 -> REFUSED (RCODE 5)
	refused := srv.HandlePacket(context.Background(), buildTestQuery(0x0003, "api.anthropic.com", QTypeA))
	if rcode := binary.BigEndian.Uint16(refused[2:4]) & 0x0F; rcode != RCodeRefused {
		t.Errorf("rate-limited RCODE = %d, want %d (REFUSED)", rcode, RCodeRefused)
	}
	if !strings.Contains(auditBuf.String(), "DNS_RATE_LIMITED") {
		t.Errorf("expected DNS_RATE_LIMITED in audit log, got %s", auditBuf.String())
	}
}

func TestStubServer_OnResolveFailureFailsClosed(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	srv, err := NewStubServer(StubConfig{
		Allowlist: al,
		Upstream: &mockUpstream{
			fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
				return buildTestAResponse(wireQuery, []ResolvedIP{
					{IP: net.ParseIP("160.79.104.10"), TTL: 60},
				}), nil
			},
		},
		OnResolve: func(domain string, records []ResolvedIP) error {
			return errors.New("nftables update failed")
		},
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	resp := srv.HandlePacket(context.Background(), buildTestQuery(0x4444, "api.anthropic.com", QTypeA))
	if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0F; rcode != RCodeServFail {
		t.Errorf("OnResolve error RCODE = %d, want %d (SERVFAIL)", rcode, RCodeServFail)
	}
}

func TestStubServer_ListenAndServeUDP(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	// Reserve a free ephemeral UDP port on loopback, then close it so StubServer can bind it.
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve ephemeral port: %v", err)
	}
	listenAddr := probe.LocalAddr().String()
	_ = probe.Close()

	srv, err := NewStubServer(StubConfig{
		ListenAddr: listenAddr,
		Allowlist:  al,
		Upstream: &mockUpstream{
			fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
				return buildTestAResponse(wireQuery, []ResolvedIP{
					{IP: net.ParseIP("160.79.104.10"), TTL: 60},
				}), nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(ctx)
	}()

	conn, err := net.Dial("udp", listenAddr)
	if err != nil {
		t.Fatalf("dial stub server: %v", err)
	}
	defer conn.Close()

	var n int
	buf := make([]byte, maxDNSPacketSize)
	query := buildTestQuery(0x5555, "evil.example.com", QTypeA)
	for i := 0; i < 20; i++ {
		_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err = conn.Write(query); err == nil {
			n, err = conn.Read(buf)
			if err == nil {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("read UDP response: %v", err)
	}
	if rcode := binary.BigEndian.Uint16(buf[:n][2:4]) & 0x0F; rcode != RCodeNXDomain {
		t.Errorf("UDP response RCODE = %d, want %d (NXDOMAIN)", rcode, RCodeNXDomain)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("ListenAndServe returned unexpected error on shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe did not shut down within 2s")
	}
}

func TestStubServer_RealNetResolverEndToEnd(t *testing.T) {
	al, err := NewAllowlist([]string{"s3.us-east-1.amazonaws.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve ephemeral port: %v", err)
	}
	listenAddr := probe.LocalAddr().String()
	_ = probe.Close()

	upstream := &mockUpstream{
		fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
			return buildTestAResponse(wireQuery, []ResolvedIP{
				{IP: net.ParseIP("52.216.10.20"), TTL: 60},
			}), nil
		},
	}

	var mu sync.Mutex
	var resolvedDomain string
	var resolvedIPs []ResolvedIP

	srv, err := NewStubServer(StubConfig{
		ListenAddr:      listenAddr,
		Allowlist:       al,
		RateLimitPerSec: 50,
		BlockIPv6:       true,
		Upstream:        upstream,
		OnResolve: func(domain string, records []ResolvedIP) error {
			mu.Lock()
			resolvedDomain = domain
			resolvedIPs = append([]ResolvedIP(nil), records...)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(ctx)
	}()

	// Wait for the UDP listener to bind before invoking net.Resolver.
	probeConn, err := net.Dial("udp", listenAddr)
	if err != nil {
		t.Fatalf("dial probe: %v", err)
	}
	probeBuf := make([]byte, maxDNSPacketSize)
	for i := 0; i < 20; i++ {
		_ = probeConn.SetDeadline(time.Now().Add(150 * time.Millisecond))
		if _, werr := probeConn.Write(buildTestQuery(0x0001, "probe.invalid", QTypeA)); werr == nil {
			if _, rerr := probeConn.Read(probeBuf); rerr == nil {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = probeConn.Close()
	upstream.calls.Store(0)

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", listenAddr)
		},
	}

	addrs, err := resolver.LookupHost(ctx, "s3.us-east-1.amazonaws.com")
	if err != nil {
		t.Fatalf("LookupHost(allowed) failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "52.216.10.20" {
		t.Fatalf("LookupHost(allowed) = %v, want [52.216.10.20]", addrs)
	}

	mu.Lock()
	gotDomain := resolvedDomain
	gotIPs := resolvedIPs
	mu.Unlock()
	if gotDomain != "s3.us-east-1.amazonaws.com" {
		t.Errorf("OnResolve domain = %q, want s3.us-east-1.amazonaws.com", gotDomain)
	}
	if len(gotIPs) != 1 || !gotIPs[0].IP.Equal(net.ParseIP("52.216.10.20")) {
		t.Errorf("OnResolve records = %+v, want IP 52.216.10.20", gotIPs)
	}

	upstream.calls.Store(0)
	for _, denied := range []string{"evil.com", "sub.s3.us-east-1.amazonaws.com"} {
		_, err := resolver.LookupHost(ctx, denied)
		if err == nil {
			t.Fatalf("LookupHost(%q) unexpectedly succeeded", denied)
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Errorf("LookupHost(%q) err = %v, want DNSError IsNotFound (no such host)", denied, err)
		}
	}
	if calls := upstream.calls.Load(); calls != 0 {
		t.Errorf("expected 0 upstream calls for denied domains, got %d", calls)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("ListenAndServe shutdown error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe did not shut down within 2s")
	}
}

func TestStubServer_TokenBucketBurstAndRefill(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	var auditBuf bytes.Buffer
	srv, err := NewStubServer(StubConfig{
		Allowlist:       al,
		RateLimitPerSec: 3,
		Upstream: &mockUpstream{
			fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
				return buildTestAResponse(wireQuery, []ResolvedIP{
					{IP: net.ParseIP("160.79.104.10"), TTL: 60},
				}), nil
			},
		},
		AuditWriter: &auditBuf,
	})
	if err != nil {
		t.Fatalf("NewStubServer error: %v", err)
	}

	for i := 0; i < 5; i++ {
		resp := srv.HandlePacket(context.Background(), buildTestQuery(uint16(100+i), "api.anthropic.com", QTypeA))
		rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0F
		if i < 3 {
			if rcode != RCodeNoError {
				t.Fatalf("query #%d RCODE = %d, want %d (NOERROR)", i+1, rcode, RCodeNoError)
			}
		} else {
			if rcode != RCodeRefused {
				t.Fatalf("query #%d RCODE = %d, want %d (REFUSED)", i+1, rcode, RCodeRefused)
			}
		}
	}
	if !strings.Contains(auditBuf.String(), "DNS_RATE_LIMITED") {
		t.Errorf("expected DNS_RATE_LIMITED in audit log, got %s", auditBuf.String())
	}

	// Wait 400ms (~1.2 tokens at 3 tokens/sec) and verify 1 query succeeds.
	time.Sleep(400 * time.Millisecond)
	refilledResp := srv.HandlePacket(context.Background(), buildTestQuery(200, "api.anthropic.com", QTypeA))
	if rcode := binary.BigEndian.Uint16(refilledResp[2:4]) & 0x0F; rcode != RCodeNoError {
		t.Fatalf("post-refill RCODE = %d, want %d (NOERROR)", rcode, RCodeNoError)
	}
}

func TestStubServer_AdversarialWirePayloads(t *testing.T) {
	al, err := NewAllowlist([]string{"api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewAllowlist error: %v", err)
	}

	label63 := strings.Repeat("a", 63)
	tunnelDomain := label63 + "." + label63 + "." + label63 + ".attacker.example"

	qdZero := make([]byte, 12)
	binary.BigEndian.PutUint16(qdZero[0:2], 0x7777)
	binary.BigEndian.PutUint16(qdZero[2:4], 0x0100)
	binary.BigEndian.PutUint16(qdZero[4:6], 0) // QDCOUNT=0

	tests := []struct {
		name         string
		packet       []byte
		upstreamErr  error
		wantNil      bool
		wantRCode    uint16
		wantUpstream int32
	}{
		{
			name:         "dns_tunneling_nxdomain",
			packet:       buildTestQuery(0x1001, tunnelDomain, QTypeA),
			wantRCode:    RCodeNXDomain,
			wantUpstream: 0,
		},
		{
			name:         "truncated_4_byte_packet",
			packet:       []byte{0x12, 0x34, 0x01, 0x00},
			wantNil:      true,
			wantUpstream: 0,
		},
		{
			name:         "qdcount_zero_formerr",
			packet:       qdZero,
			wantRCode:    RCodeFormErr,
			wantUpstream: 0,
		},
		{
			name:         "upstream_timeout_servfail",
			packet:       buildTestQuery(0x1002, "api.anthropic.com", QTypeA),
			upstreamErr:  errors.New("upstream timeout"),
			wantRCode:    RCodeServFail,
			wantUpstream: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &mockUpstream{
				fn: func(ctx context.Context, wireQuery []byte) ([]byte, error) {
					if tc.upstreamErr != nil {
						return nil, tc.upstreamErr
					}
					return buildTestAResponse(wireQuery, nil), nil
				},
			}
			srv, err := NewStubServer(StubConfig{
				Allowlist:       al,
				RateLimitPerSec: 10,
				Upstream:        upstream,
			})
			if err != nil {
				t.Fatalf("NewStubServer error: %v", err)
			}

			resp := srv.HandlePacket(context.Background(), tc.packet)
			if tc.wantNil {
				if resp != nil {
					t.Fatalf("expected nil response, got %x", resp)
				}
			} else {
				if len(resp) < 12 {
					t.Fatalf("expected >= 12-byte response, got %d bytes", len(resp))
				}
				if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x0F; rcode != tc.wantRCode {
					t.Errorf("RCODE = %d, want %d", rcode, tc.wantRCode)
				}
			}
			if got := upstream.calls.Load(); got != tc.wantUpstream {
				t.Errorf("upstream calls = %d, want %d", got, tc.wantUpstream)
			}
		})
	}

	t.Run("udp_upstream_exchanger_round_trip", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen mock upstream: %v", err)
		}
		defer pc.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, maxDNSPacketSize)
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			resp := buildTestAResponse(buf[:n], []ResolvedIP{
				{IP: net.ParseIP("160.79.104.10"), TTL: 90},
			})
			_, _ = pc.WriteTo(resp, addr)
		}()

		ex := &UDPUpstreamExchanger{
			UpstreamAddr: pc.LocalAddr().String(),
			Timeout:      2 * time.Second,
		}
		query := buildTestQuery(0x8888, "api.anthropic.com", QTypeA)
		resp, err := ex.Exchange(context.Background(), query)
		if err != nil {
			t.Fatalf("UDPUpstreamExchanger.Exchange error: %v", err)
		}
		<-done

		recs, err := ParseARecords(resp)
		if err != nil {
			t.Fatalf("ParseARecords error: %v", err)
		}
		if len(recs) != 1 || recs[0].IP.String() != "160.79.104.10" || recs[0].TTL != 90 {
			t.Errorf("unexpected records: %+v", recs)
		}
	})
}
