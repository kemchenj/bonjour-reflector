package protocol

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/kemchenj/bonjour-reflector/internal"
)

func TestAsyncLoggerQueryResponseDebugAndSanitization(t *testing.T) {
	run := func(msg []byte, srcAddr, dstAddr netip.AddrPort, debug bool, sendErr error) string {
		t.Helper()
		info, ok := scanDNS(msg)
		if !ok {
			t.Fatal("scanDNS failed")
		}
		var r dnsReflector
		var w captureDatagrams
		if sendErr != nil {
			w.errAt = 1
		}
		skipped, err := r.reflect(&w, msg, info, 1472)
		var out bytes.Buffer
		logger := internal.NewAsyncLogger(&out, 16)
		logMDNSPacket(logger, "en0", "vlan0", srcAddr, dstAddr, msg, info, &r, debug, skipped, err)
		logger.Close()
		return out.String()
	}

	// 1. QU Query with non-5353 port in debug mode: shows rx q=QU, tx q=QM, port shown.
	q := newTestDNS(false, 0)
	q.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_airplay", "_tcp", "local")
	got := run(q.buf, netip.MustParseAddrPort("192.168.1.23:49152"), netip.MustParseAddrPort("224.0.0.251:5353"), true, nil)
	for _, want := range []string{
		"en0 rx (192.168.1.23:49152 -> 224.0.0.251)    query PTR _airplay._tcp.local q=QU class=IN",
		"en0 (192.168.1.23:49152) -> vlan0 (224.0.0.251)    query PTR _airplay._tcp.local q=QM class=IN",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}

	// 2. Response with PTR space, SRV, A, AAAA, NSEC, TXT sorted keys, goodbye (TTL=0), IPv6 zone stripped.
	resp := newTestDNS(true, 0)
	resp.addPTR(1, []string{"_airplay", "_tcp", "local"}, 120, "Living Room", "_airplay", "_tcp", "local")
	resp.addSRV(1, []string{"Living Room", "_airplay", "_tcp", "local"}, 120, 7000, "appletv", "local")
	resp.addA(1, []string{"appletv", "local"}, 120, [4]byte{192, 168, 1, 23})
	resp.addA(1, []string{"old-speaker", "local"}, 0, [4]byte{192, 168, 1, 30})
	resp.addTXT(3, []string{"Living Room", "_airplay", "_tcp", "local"}, 120, "model=AppleTV", "flags")
	resp.addTXT(3, []string{"empty", "local"}, 120)
	resp.addAAAA(3, []string{"appletv", "local"}, 120, net.ParseIP("fe80::1"))
	resp.addNSEC(3, []string{"appletv", "local"}, 120, []string{"appletv", "local"}, dnsTypeA, dnsTypeAAAA)

	srcV6 := netip.AddrPortFrom(netip.MustParseAddr("fe80::1%en0"), 5353)
	dstV6 := netip.MustParseAddrPort("[ff02::fb]:5353")
	got = run(resp.buf, srcV6, dstV6, true, nil)
	for _, want := range []string{
		"en0 rx (fe80::1 -> ff02::fb)    response AAAA appletv.local -> fe80::1 ttl=120 cache_flush=true class=IN",
		"en0 (fe80::1) -> vlan0 (ff02::fb)    rewrite removed_aaaa=1 updated_nsec=1",
		"en0 (fe80::1) -> vlan0 (ff02::fb)    response PTR _airplay._tcp.local -> Living Room._airplay._tcp.local",
		"en0 (fe80::1) -> vlan0 (ff02::fb)    response SRV Living Room._airplay._tcp.local -> appletv.local:7000",
		"en0 (fe80::1) -> vlan0 (ff02::fb)    goodbye A old-speaker.local -> 192.168.1.30 ttl=0",
		"en0 (fe80::1) -> vlan0 (ff02::fb)    response TXT Living Room._airplay._tcp.local -> keys=flags,model",
		"en0 (fe80::1) -> vlan0 (ff02::fb)    response TXT empty.local -> keys=0",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "en0 (fe80::1) -> vlan0 (ff02::fb)    response AAAA") {
		t.Fatalf("forwarded AAAA should not appear in tx logs:\n%s", got)
	}

	// 3. Non-debug omits rx/dstAddr/details; IPv6 non-5353 formats as [ip]:port without zone.
	gotNonDebug := run(q.buf, netip.AddrPortFrom(netip.MustParseAddr("fe80::1%en0"), 49152), dstV6, false, nil)
	if strings.Contains(gotNonDebug, " rx ") || !strings.Contains(gotNonDebug, "en0 ([fe80::1]:49152) -> vlan0    query PTR _airplay._tcp.local\n") {
		t.Fatalf("unexpected non-debug log:\n%s", gotNonDebug)
	}

	// 4. Forwarding error logged cleanly.
	gotErr := run(q.buf, netip.MustParseAddrPort("192.168.1.23:5353"), netip.MustParseAddrPort("224.0.0.251:5353"), false, errors.New("tx fail"))
	if !strings.Contains(gotErr, "en0 (192.168.1.23) -> vlan0    mDNS forwarding error: write ") {
		t.Fatalf("unexpected error log:\n%s", gotErr)
	}

	// 5. Log injection (newlines / ANSI escapes) sanitized.
	inj := newTestDNS(true, 0)
	inj.addTXT(1, []string{"bad\n\x1b[31mhost", "local"}, 120, "k\x1b[0m=val")
	gotInj := run(inj.buf, netip.MustParseAddrPort("192.168.1.23:5353"), netip.MustParseAddrPort("224.0.0.251:5353"), false, nil)
	if strings.Count(gotInj, "\n") != 1 || !strings.Contains(gotInj, `bad\x0a\x1b[31mhost.local -> keys=k\x1b[0m`) {
		t.Fatalf("log injection was not sanitized:\n%q", gotInj)
	}
}

type blockingWriter struct {
	gate chan struct{}
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.gate
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestAsyncLoggerBackpressureDropsAndDrains(t *testing.T) {
	bw := &blockingWriter{gate: make(chan struct{})}
	logger := internal.NewAsyncLogger(bw, 2)

	q := newTestDNS(false, 0)
	q.addQuestion(dnsTypePTR, 1, "_airplay", "_tcp", "local")
	info, _ := scanDNS(q.buf)
	var r dnsReflector
	_, _ = r.reflect(discardDatagrams{}, q.buf, info, 1472)

	src := netip.MustParseAddrPort("192.168.1.23:5353")
	dst := netip.MustParseAddrPort("224.0.0.251:5353")
	for range 20 {
		logMDNSPacket(logger, "en0", "vlan0", src, dst, q.buf, info, &r, false, false, nil)
	}
	close(bw.gate)
	logger.Close()

	bw.mu.Lock()
	out := bw.buf.String()
	bw.mu.Unlock()
	if !strings.Contains(out, "Dropped ") || !strings.Contains(out, "log lines") {
		t.Fatalf("expected drop counter in output, got:\n%s", out)
	}
}
