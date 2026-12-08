package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
)

type testDNSBuilder struct {
	buf  []byte
	comp map[string]uint16
}

func newTestDNS(isResp bool, flags uint16) *testDNSBuilder {
	b := &testDNSBuilder{buf: make([]byte, 12), comp: make(map[string]uint16)}
	if isResp {
		flags |= 0x8400
	}
	putU16(b.buf[2:], flags)
	return b
}

func (b *testDNSBuilder) writeName(labels ...string) {
	for i := range labels {
		key := ""
		for j := i; j < len(labels); j++ {
			key += labels[j] + "\x00"
		}
		if off, ok := b.comp[key]; ok {
			b.buf = append(b.buf, 0xc0|byte(off>>8), byte(off))
			return
		}
		if len(b.buf) < 0x4000 {
			b.comp[key] = uint16(len(b.buf))
		}
		b.buf = append(b.buf, byte(len(labels[i])))
		b.buf = append(b.buf, labels[i]...)
	}
	b.buf = append(b.buf, 0)
}

func (b *testDNSBuilder) addQuestion(qtype, qclass uint16, labels ...string) {
	b.writeName(labels...)
	b.buf = binary.BigEndian.AppendUint16(b.buf, qtype)
	b.buf = binary.BigEndian.AppendUint16(b.buf, qclass)
	putU16(b.buf[4:], u16(b.buf[4:])+1)
}

func (b *testDNSBuilder) addRR(sec int, rrType, rrClass uint16, ttl uint32, owner []string, writeRData func()) {
	b.writeName(owner...)
	b.buf = binary.BigEndian.AppendUint16(b.buf, rrType)
	b.buf = binary.BigEndian.AppendUint16(b.buf, rrClass)
	b.buf = binary.BigEndian.AppendUint32(b.buf, ttl)
	lenPos := len(b.buf)
	b.buf = append(b.buf, 0, 0)
	writeRData()
	putU16(b.buf[lenPos:], uint16(len(b.buf)-lenPos-2))
	putU16(b.buf[4+2*sec:], u16(b.buf[4+2*sec:])+1)
}

func (b *testDNSBuilder) addA(sec int, owner []string, ttl uint32, ip [4]byte) {
	b.addRR(sec, dnsTypeA, 1|mdnsClassFlagBit, ttl, owner, func() { b.buf = append(b.buf, ip[:]...) })
}

func (b *testDNSBuilder) addAAAA(sec int, owner []string, ttl uint32, ip net.IP) {
	b.addRR(sec, dnsTypeAAAA, 1|mdnsClassFlagBit, ttl, owner, func() { b.buf = append(b.buf, ip.To16()...) })
}

func (b *testDNSBuilder) addPTR(sec int, owner []string, ttl uint32, target ...string) {
	b.addRR(sec, dnsTypePTR, 1, ttl, owner, func() { b.writeName(target...) })
}

func (b *testDNSBuilder) addSRV(sec int, owner []string, ttl uint32, port uint16, target ...string) {
	b.addRR(sec, dnsTypeSRV, 1|mdnsClassFlagBit, ttl, owner, func() {
		b.buf = append(b.buf, 0, 0, 0, 0, byte(port>>8), byte(port))
		b.writeName(target...)
	})
}

func (b *testDNSBuilder) addTXT(sec int, owner []string, ttl uint32, items ...string) {
	b.addRR(sec, dnsTypeTXT, 1|mdnsClassFlagBit, ttl, owner, func() {
		for _, s := range items {
			b.buf = append(b.buf, byte(len(s)))
			b.buf = append(b.buf, s...)
		}
	})
}

func (b *testDNSBuilder) addNSEC(sec int, owner []string, ttl uint32, next []string, types ...uint16) {
	b.addRR(sec, dnsTypeNSEC, 1|mdnsClassFlagBit, ttl, owner, func() {
		b.writeName(next...)
		b.buf = append(b.buf, buildNSECBitmap(types...)...)
	})
}

func buildNSECBitmap(types ...uint16) []byte {
	var out []byte
	for win := 0; win < 256; win++ {
		var bm [32]byte
		maxIdx := -1
		for _, t := range types {
			if int(t)/256 == win {
				idx := (int(t) % 256) / 8
				bm[idx] |= 1 << (7 - (t % 8))
				if idx > maxIdx {
					maxIdx = idx
				}
			}
		}
		if maxIdx >= 0 {
			out = append(out, byte(win), byte(maxIdx+1))
			out = append(out, bm[:maxIdx+1]...)
		}
	}
	return out
}

type captureDatagrams struct {
	msgs  [][]byte
	errAt int
}

func (w *captureDatagrams) WriteDatagram(b []byte) error {
	if w.errAt > 0 && len(w.msgs)+1 == w.errAt {
		return errors.New("injected tx error")
	}
	w.msgs = append(w.msgs, append([]byte(nil), b...))
	return nil
}

type discardDatagrams struct{}

func (discardDatagrams) WriteDatagram([]byte) error { return nil }

func makeStandardResponse(withAAAA bool, extraServices int) []byte {
	b := newTestDNS(true, 0)
	b.addPTR(1, []string{"_airplay", "_tcp", "local"}, 4500, "Living Room", "_airplay", "_tcp", "local")
	b.addSRV(1, []string{"Living Room", "_airplay", "_tcp", "local"}, 120, 7000, "appletv", "local")
	b.addTXT(1, []string{"Living Room", "_airplay", "_tcp", "local"}, 4500, "model=AppleTV11,1", "flags=0x44", "deviceid=AA:BB:CC:DD:EE:FF", "srcvers=700.1")
	b.addA(1, []string{"appletv", "local"}, 120, [4]byte{192, 168, 1, 23})
	for i := range extraServices {
		svc := []string{"Speaker-" + string(rune('A'+(i%26))) + string(rune('0'+(i/26))), "_raop", "_tcp", "local"}
		b.addPTR(1, []string{"_raop", "_tcp", "local"}, 4500, svc...)
		b.addSRV(1, svc, 120, uint16(5000+i), "appletv", "local")
		b.addTXT(1, svc, 4500, "am=AudioAccessory5,1", "cn=0,1,2,3", "da=true", "et=0,3,5", "md=0,1,2", "tp=UDP", "vs=700.1")
	}
	if withAAAA {
		b.addAAAA(3, []string{"appletv", "local"}, 120, net.ParseIP("fe80::1234:5678:9abc:def0"))
		b.addNSEC(3, []string{"appletv", "local"}, 120, []string{"appletv", "local"}, dnsTypeA, dnsTypeAAAA)
	}
	return b.buf
}

func TestScanDNSMalformedInputs(t *testing.T) {
	cases := [][]byte{
		nil,
		{0x01, 0x02, 0x03},
		{0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1},                                          // QDCount mismatch
		{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1},                                         // self-loop pointer
		{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x04, 0, 1, 0, 1},                                         // header pointer
		{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0x01, 0, 1, 0, 1},                                         // reserved label flag
		{0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 47, 0, 1, 0, 0, 0, 1, 0, 4, 0, 0, 0, 0},        // NSEC zero bitmap len
		{0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 33, 0, 1, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 80}, // SRV missing target
	}
	for i, bad := range cases {
		if _, ok := scanDNS(bad); ok {
			t.Fatalf("malformed DNS case %d unexpectedly passed scanDNS", i)
		}
	}
}

func TestReflectFastPathAndQURewrite(t *testing.T) {
	// Unmodified response is passed through byte-for-byte.
	resp := makeStandardResponse(false, 0)
	info, ok := scanDNS(resp)
	if !ok {
		t.Fatal("scanDNS response failed")
	}
	var r dnsReflector
	var w captureDatagrams
	skipped, err := r.reflect(&w, resp, info, 1472)
	if err != nil || skipped || len(w.msgs) != 1 || !bytes.Equal(w.msgs[0], resp) {
		t.Fatalf("fast path failed: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}

	// Randomized QU queries: all QU bits cleared in-place while preserving structure.
	rng := rand.New(rand.NewPCG(42, 99))
	for i := range 100 {
		qb := newTestDNS(false, 0)
		for range 1 + rng.IntN(12) {
			lbl := make([]byte, 1+rng.IntN(15))
			for j := range lbl {
				lbl[j] = byte('a' + rng.IntN(26))
			}
			qclass := uint16(1)
			if rng.IntN(2) == 0 {
				qclass |= mdnsClassFlagBit
			}
			qb.addQuestion(dnsTypePTR, qclass, string(lbl), "_tcp", "local")
		}
		qi, ok := scanDNS(qb.buf)
		if !ok {
			t.Fatalf("iter %d: scanDNS failed", i)
		}
		w.msgs = nil
		if _, err := r.reflect(&w, qb.buf, qi, 1472); err != nil {
			t.Fatalf("iter %d: reflect failed: %v", i, err)
		}
		outInfo, ok := scanDNS(w.msgs[0])
		if !ok || outInfo.hasQU || len(w.msgs[0]) != len(qb.buf) {
			t.Fatalf("iter %d: QU not cleared in-place (ok=%v hasQU=%v)", i, ok, outInfo.hasQU)
		}
	}
}

func TestReflectAAAARewriteNSECAndEmptySkip(t *testing.T) {
	b := newTestDNS(true, 0)
	b.addA(1, []string{"appletv", "local"}, 120, [4]byte{192, 168, 1, 23})
	b.addAAAA(1, []string{"appletv", "local"}, 120, net.ParseIP("fe80::1"))
	b.addNSEC(3, []string{"appletv", "local"}, 120, []string{"appletv", "local"}, dnsTypeA, dnsTypeAAAA)
	b.addNSEC(3, []string{"svc", "local"}, 120, []string{"svc", "local"}, dnsTypeA, dnsTypeAAAA, dnsTypeSRV)
	b.addNSEC(3, []string{"v6only", "local"}, 120, []string{"v6only", "local"}, dnsTypeAAAA)
	b.addNSEC(3, []string{"win1", "local"}, 120, []string{"win1", "local"}, dnsTypeAAAA, 256)

	info, ok := scanDNS(b.buf)
	if !ok || info.removedAAAA != 1 || info.updatedNSEC != 4 {
		t.Fatalf("scanDNS: ok=%v aaaa=%d nsec=%d", ok, info.removedAAAA, info.updatedNSEC)
	}
	var r dnsReflector
	var w captureDatagrams
	skipped, err := r.reflect(&w, b.buf, info, 1472)
	if err != nil || skipped || len(w.msgs) != 1 {
		t.Fatalf("reflect failed: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
	outInfo, ok := scanDNS(w.msgs[0])
	if !ok || outInfo.removedAAAA != 0 || outInfo.updatedNSEC != 0 {
		t.Fatalf("re-scan failed: ok=%v aaaa=%d nsec=%d", ok, outInfo.removedAAAA, outInfo.updatedNSEC)
	}
	if u16(w.msgs[0][6:]) != 1 || u16(w.msgs[0][10:]) != 4 {
		t.Fatalf("unexpected counts AN=%d AR=%d, want 1, 4", u16(w.msgs[0][6:]), u16(w.msgs[0][10:]))
	}

	// Empty AAAA-only response (+ OPT) is suppressed.
	onlyV6 := newTestDNS(true, 0)
	onlyV6.addAAAA(1, []string{"v6", "local"}, 120, net.ParseIP("fe80::2"))
	onlyV6.addRR(3, dnsTypeOPT, 1440, 0, nil, func() {})
	infoEmpty, _ := scanDNS(onlyV6.buf)
	w.msgs = nil
	if skipped, err := r.reflect(&w, onlyV6.buf, infoEmpty, 1472); err != nil || !skipped || len(w.msgs) != 0 {
		t.Fatalf("expected AAAA-only response skip: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}

	// Response with only AAAA in AN and NSEC/OPT in AR must be suppressed (would otherwise emit ANCOUNT=0).
	v6WithNSEC := newTestDNS(true, 0)
	v6WithNSEC.addAAAA(1, []string{"v6", "local"}, 120, net.ParseIP("fe80::2"))
	v6WithNSEC.addNSEC(3, []string{"v6", "local"}, 120, []string{"v6", "local"}, dnsTypeAAAA)
	v6WithNSEC.addRR(3, dnsTypeOPT, 1440, 0, nil, func() {})
	infoV6NSEC, _ := scanDNS(v6WithNSEC.buf)
	w.msgs = nil
	if skipped, err := r.reflect(&w, v6WithNSEC.buf, infoV6NSEC, 1472); err != nil || !skipped || len(w.msgs) != 0 {
		t.Fatalf("expected AAAA+AR(NSEC) response skip: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}

	// Response with originally zero answers (AN=0, AR=NSEC) must be suppressed.
	noAN := newTestDNS(true, 0)
	noAN.addNSEC(3, []string{"empty", "local"}, 120, []string{"empty", "local"}, dnsTypeA)
	infoNoAN, _ := scanDNS(noAN.buf)
	w.msgs = nil
	if skipped, err := r.reflect(&w, noAN.buf, infoNoAN, 1472); err != nil || !skipped || len(w.msgs) != 0 {
		t.Fatalf("expected AN=0 response skip: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}

	// Negative response with NSEC directly in AN MUST be forwarded (with AAAA bit cleared).
	negResp := newTestDNS(true, 0)
	negResp.addNSEC(1, []string{"host", "local"}, 120, []string{"host", "local"}, dnsTypeA, dnsTypeAAAA)
	infoNeg, _ := scanDNS(negResp.buf)
	w.msgs = nil
	if skipped, err := r.reflect(&w, negResp.buf, infoNeg, 1472); err != nil || skipped || len(w.msgs) != 1 {
		t.Fatalf("expected AN(NSEC) negative response forwarded: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
	if u16(w.msgs[0][6:]) != 1 {
		t.Fatalf("expected AN=1 on negative response, got %d", u16(w.msgs[0][6:]))
	}

	// Known-answer continuation query (QD=0, AN=AAAA, TC=0) MUST NOT be skipped (RFC 6762 §7.2).
	kaOnly := newTestDNS(false, 0)
	kaOnly.addAAAA(1, []string{"v6", "local"}, 120, net.ParseIP("fe80::2"))
	infoKA, _ := scanDNS(kaOnly.buf)
	w.msgs = nil
	if skipped, err := r.reflect(&w, kaOnly.buf, infoKA, 1472); err != nil || skipped || len(w.msgs) != 1 {
		t.Fatalf("expected KA continuation query forwarded: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
}

func TestReflectOversizedSplitResponseAndQuery(t *testing.T) {
	// Oversized response splits cleanly with TC=0 and all non-AAAA RRs preserved.
	resp := makeStandardResponse(true, 25)
	info, ok := scanDNS(resp)
	if !ok {
		t.Fatal("scanDNS oversized response failed")
	}
	var r dnsReflector
	var w captureDatagrams
	if _, err := r.reflect(&w, resp, info, 1468); err != nil {
		t.Fatalf("split response failed: %v", err)
	}
	if len(w.msgs) < 2 {
		t.Fatalf("expected >=2 split payloads, got %d", len(w.msgs))
	}
	totalAN, totalAR := 0, 0
	for i, part := range w.msgs {
		if len(part) > 1468 {
			t.Fatalf("split part %d len=%d > 1468", i, len(part))
		}
		pi, ok := scanDNS(part)
		if !ok || pi.removedAAAA != 0 || pi.updatedNSEC != 0 || part[2]&0x02 != 0 {
			t.Fatalf("invalid split response part %d: ok=%v aaaa=%d nsec=%d tc=%v", i, ok, pi.removedAAAA, pi.updatedNSEC, part[2]&0x02 != 0)
		}
		totalAN += int(u16(part[6:]))
		totalAR += int(u16(part[10:]))
	}
	if totalAN != 4+25*3 || totalAR != 1 {
		t.Fatalf("split RR counts = (%d, %d), want (%d, 1)", totalAN, totalAR, 4+25*3)
	}

	// Oversized response whose AR records spill into a new packet must promote the first
	// spilled non-OPT RR to AN so no split response packet has ANCOUNT=0, and drop trailing OPT overflow.
	arSpill := newTestDNS(true, 0)
	arSpill.addTXT(1, []string{"svc", "_googlecast", "_tcp", "local"}, 120, string(bytes.Repeat([]byte("x"), 140)))
	arSpill.addA(3, []string{"castbox", "local"}, 120, [4]byte{192, 168, 5, 88})
	arSpill.addNSEC(3, []string{"castbox", "local"}, 120, []string{"castbox", "local"}, dnsTypeA, dnsTypeAAAA)
	arSpill.addRR(3, dnsTypeOPT, 1440, 0, nil, func() {})
	arSpillInfo, ok := scanDNS(arSpill.buf)
	if !ok {
		t.Fatal("scanDNS arSpill failed")
	}
	w.msgs = nil
	if skipped, err := r.reflect(&w, arSpill.buf, arSpillInfo, 200); err != nil || skipped || len(w.msgs) < 2 {
		t.Fatalf("reflect arSpill failed: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
	totalKept := 0
	for i, part := range w.msgs {
		if len(part) > 200 {
			t.Fatalf("arSpill part %d len=%d > 200", i, len(part))
		}
		pi, ok := scanDNS(part)
		if !ok || pi.removedAAAA != 0 || pi.updatedNSEC != 0 {
			t.Fatalf("arSpill part %d invalid: ok=%v aaaa=%d nsec=%d", i, ok, pi.removedAAAA, pi.updatedNSEC)
		}
		if u16(part[6:]) == 0 {
			t.Fatalf("arSpill part %d has ANCOUNT=0 (AR=%d)", i, u16(part[10:]))
		}
		totalKept += int(u16(part[6:])) + int(u16(part[10:]))
	}
	if totalKept < 3 {
		t.Fatalf("arSpill lost non-OPT records: got %d total RRs", totalKept)
	}

	// Trailing OPT overflow on a response must be dropped without creating an ANCOUNT=0 packet.
	optOverflow := newTestDNS(true, 0)
	optOverflow.addA(1, []string{"host", "local"}, 120, [4]byte{192, 168, 5, 26})
	optOverflow.addRR(3, dnsTypeOPT, 1440, 0, nil, func() {
		optOverflow.buf = append(optOverflow.buf, bytes.Repeat([]byte{0}, 40)...)
	})
	optInfo, ok := scanDNS(optOverflow.buf)
	if !ok {
		t.Fatal("scanDNS optOverflow failed")
	}
	w.msgs = nil
	if skipped, err := r.reflect(&w, optOverflow.buf, optInfo, 50); err != nil || skipped || len(w.msgs) != 1 {
		t.Fatalf("optOverflow expected 1 packet with OPT dropped: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
	if u16(w.msgs[0][6:]) != 1 || u16(w.msgs[0][10:]) != 0 {
		t.Fatalf("optOverflow counts AN=%d AR=%d, want 1, 0", u16(w.msgs[0][6:]), u16(w.msgs[0][10:]))
	}

	// Oversized query with Known Answers sets TC=1 on preceding packets (RFC 6762 §7.2) and clears QU.
	q := newTestDNS(false, 0)
	q.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_raop", "_tcp", "local")
	for i := range 40 {
		q.addPTR(1, []string{"_raop", "_tcp", "local"}, 4500, "VeryLongDeviceNameNumber-"+string(rune('A'+(i%26)))+string(rune('0'+(i/26))), "_raop", "_tcp", "local")
	}
	qInfo, _ := scanDNS(q.buf)
	w.msgs = nil
	if _, err := r.reflect(&w, q.buf, qInfo, 500); err != nil {
		t.Fatalf("split KA query failed: %v", err)
	}
	if len(w.msgs) < 2 {
		t.Fatalf("expected >=2 split query packets, got %d", len(w.msgs))
	}
	for i, part := range w.msgs {
		pi, ok := scanDNS(part)
		if !ok || pi.hasQU {
			t.Fatalf("query part %d invalid or kept QU", i)
		}
		wantTC := i < len(w.msgs)-1
		if (part[2]&0x02 != 0) != wantTC {
			t.Fatalf("query part %d TC=%v, want %v", i, part[2]&0x02 != 0, wantTC)
		}
		if i == 0 && u16(part[4:]) != 1 || i > 0 && u16(part[4:]) != 0 {
			t.Fatalf("query part %d QDCount=%d unexpected", i, u16(part[4:]))
		}
	}

	// Atomic failure when single RR exceeds budget: writes 0 datagrams.
	big := newTestDNS(true, 0)
	big.addTXT(1, []string{"huge", "local"}, 120, string(bytes.Repeat([]byte("a"), 200)))
	bigInfo, _ := scanDNS(big.buf)
	w.msgs = nil
	if _, err := r.reflect(&w, big.buf, bigInfo, 80); err == nil || len(w.msgs) != 0 {
		t.Fatalf("expected atomic split failure with 0 datagrams, got err=%v len=%d", err, len(w.msgs))
	}
}

func TestReflectQueryWithKnownAnswersAndAdditionalOrder(t *testing.T) {
	// Helper that reads every RR type in each section in strict wire order [QD][AN][NS][AR].
	sectionTypes := func(t *testing.T, msg []byte) (anTypes, nsTypes, arTypes []uint16) {
		t.Helper()
		info, ok := scanDNS(msg)
		if !ok {
			t.Fatalf("scanDNS failed on output packet (%d bytes)", len(msg))
		}
		collect := func(sec int) []uint16 {
			var out []uint16
			pos := info.secOff[sec]
			for range int(u16(msg[4+2*sec:])) {
				next := inlineNameEnd(msg, pos)
				out = append(out, u16(msg[next:]))
				pos = next + 10 + int(u16(msg[next+8:]))
			}
			return out
		}
		return collect(1), collect(2), collect(3)
	}

	// Case 1: Single-packet query with QD(QU) + AN(PTR + AAAA) + NS(A) + AR(OPT).
	q1 := newTestDNS(false, 0)
	q1.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_airplay", "_tcp", "local")
	q1.addPTR(1, []string{"_airplay", "_tcp", "local"}, 4500, "Office", "_airplay", "_tcp", "local")
	q1.addAAAA(1, []string{"Office", "local"}, 4500, net.ParseIP("fe80::1"))
	q1.addA(2, []string{"probe", "local"}, 120, [4]byte{192, 168, 6, 77})
	q1.addRR(3, dnsTypeOPT, 1440, 0, nil, func() {})

	info1, ok := scanDNS(q1.buf)
	if !ok || !info1.hasQU || info1.removedAAAA != 1 {
		t.Fatalf("scanDNS q1 = %+v, ok=%v", info1, ok)
	}
	var r dnsReflector
	var w captureDatagrams
	if skipped, err := r.reflect(&w, q1.buf, info1, 1472); err != nil || skipped || len(w.msgs) != 1 {
		t.Fatalf("reflect q1 failed: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
	an, ns, ar := sectionTypes(t, w.msgs[0])
	if len(an) != 1 || an[0] != dnsTypePTR || len(ns) != 1 || ns[0] != dnsTypeA || len(ar) != 1 || ar[0] != dnsTypeOPT {
		t.Fatalf("wire section order corrupted: AN=%v NS=%v AR=%v", an, ns, ar)
	}
	if pi, _ := scanDNS(w.msgs[0]); pi.hasQU {
		t.Fatal("expected QU cleared on reflected query")
	}

	// Case 2: Oversized KA query with QD(QU) + 20 AN PTRs + NS(A) + AR(OPT) splits with [QD][AN_1][NS][AR] in part 0.
	q2 := newTestDNS(false, 0)
	q2.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_airplay", "_tcp", "local")
	for i := range 20 {
		q2.addPTR(1, []string{"_airplay", "_tcp", "local"}, 4500, "DeviceName-"+string(rune('A'+i)), "_airplay", "_tcp", "local")
	}
	q2.addA(2, []string{"probe", "local"}, 120, [4]byte{192, 168, 6, 77})
	q2.addRR(3, dnsTypeOPT, 1440, 0, nil, func() {})

	info2, ok := scanDNS(q2.buf)
	if !ok {
		t.Fatal("scanDNS q2 failed")
	}
	w.msgs = nil
	if skipped, err := r.reflect(&w, q2.buf, info2, 350); err != nil || skipped || len(w.msgs) < 2 {
		t.Fatalf("reflect q2 failed: skipped=%v err=%v len=%d", skipped, err, len(w.msgs))
	}
	totalAN := 0
	for i, part := range w.msgs {
		if len(part) > 350 {
			t.Fatalf("q2 part %d len=%d > 350", i, len(part))
		}
		pan, pns, par := sectionTypes(t, part)
		totalAN += len(pan)
		for _, typ := range pan {
			if typ != dnsTypePTR {
				t.Fatalf("q2 part %d unexpected AN type %d", i, typ)
			}
		}
		if i == 0 {
			if u16(part[4:]) != 1 || len(pns) != 1 || pns[0] != dnsTypeA || len(par) != 1 || par[0] != dnsTypeOPT {
				t.Fatalf("q2 part 0 sections wrong: QD=%d NS=%v AR=%v", u16(part[4:]), pns, par)
			}
		} else {
			if u16(part[4:]) != 0 || len(pns) != 0 || len(par) != 0 {
				t.Fatalf("q2 part %d continuation must only have AN: QD=%d NS=%v AR=%v", i, u16(part[4:]), pns, par)
			}
		}
		wantTC := i < len(w.msgs)-1
		if (part[2]&0x02 != 0) != wantTC {
			t.Fatalf("q2 part %d TC=%v want %v", i, part[2]&0x02 != 0, wantTC)
		}
	}
	if totalAN != 20 {
		t.Fatalf("q2 total AN=%d, want 20", totalAN)
	}
}

func FuzzScanAndReflectDNS(f *testing.F) {
	f.Add(makeStandardResponse(true, 0))
	f.Add(makeStandardResponse(true, 3))
	q := newTestDNS(false, 0)
	q.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_airplay", "_tcp", "local")
	f.Add(q.buf)

	f.Fuzz(func(t *testing.T, data []byte) {
		info, ok := scanDNS(data)
		if !ok {
			return
		}
		var r dnsReflector
		var w captureDatagrams
		skipped, err := r.reflect(&w, data, info, 400)
		if err != nil || skipped {
			return
		}
		for _, part := range w.msgs {
			if len(part) > 400 {
				t.Fatalf("emitted part len=%d > 400", len(part))
			}
			pi, ok := scanDNS(part)
			if !ok {
				t.Fatalf("emitted part failed scanDNS")
			}
			if pi.removedAAAA != 0 || pi.updatedNSEC != 0 {
				t.Fatalf("emitted part still contains AAAA=%d or unrewritten NSEC=%d", pi.removedAAAA, pi.updatedNSEC)
			}
			if pi.isResp && u16(data[4:]) == 0 && u16(part[6:]) == 0 {
				t.Fatalf("emitted response part has ANCOUNT=0 (NS=%d AR=%d)", u16(part[8:]), u16(part[10:]))
			}
		}
		var out bytes.Buffer
		bp := append([]byte(nil), data...)
		formatLogJob(&out, logJob{
			srcIf: "en0", dstIf: "vlan0",
			srcAddr:     netip.MustParseAddrPort("192.168.1.23:5353"),
			dstAddr:     netip.MustParseAddrPort("224.0.0.251:5353"),
			removedAAAA: info.removedAAAA, updatedNSEC: info.updatedNSEC,
			debug: true, rxLen: len(data), buf: &bp,
		})
	})
}

func BenchmarkDNS_FastPathResponse(b *testing.B) {
	msg := makeStandardResponse(false, 0)
	var r dnsReflector
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, ok := scanDNS(msg)
		if !ok {
			b.Fatal("scanDNS failed")
		}
		if _, err := r.reflect(discardDatagrams{}, msg, info, 1472); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDNS_QUQuery(b *testing.B) {
	q := newTestDNS(false, 0)
	q.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_airplay", "_tcp", "local")
	q.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_raop", "_tcp", "local")
	q.addQuestion(dnsTypePTR, 1|mdnsClassFlagBit, "_companion-link", "_tcp", "local")
	msg := q.buf
	var r dnsReflector
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, ok := scanDNS(msg)
		if !ok {
			b.Fatal("scanDNS failed")
		}
		if _, err := r.reflect(discardDatagrams{}, msg, info, 1472); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDNS_AAAARewrite(b *testing.B) {
	msg := makeStandardResponse(true, 0)
	var r dnsReflector
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, ok := scanDNS(msg)
		if !ok {
			b.Fatal("scanDNS failed")
		}
		if _, err := r.reflect(discardDatagrams{}, msg, info, 1472); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDNS_OversizedSplit_25Svc(b *testing.B) {
	msg := makeStandardResponse(true, 25)
	var r dnsReflector
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, ok := scanDNS(msg)
		if !ok {
			b.Fatal("scanDNS failed")
		}
		if _, err := r.reflect(discardDatagrams{}, msg, info, 1472); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDNS_OversizedSplit_50Svc(b *testing.B) {
	msg := makeStandardResponse(true, 50)
	var r dnsReflector
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, ok := scanDNS(msg)
		if !ok {
			b.Fatal("scanDNS failed")
		}
		if _, err := r.reflect(discardDatagrams{}, msg, info, 1472); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDNS_EndToEndWithAsyncLog(b *testing.B) {
	msg := makeStandardResponse(true, 0)
	srcAddr := netip.MustParseAddrPort("192.168.1.23:5353")
	dstAddr := netip.MustParseAddrPort("224.0.0.251:5353")
	logger := newAsyncLogger(io.Discard, 1024)
	defer logger.close()
	var r dnsReflector
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, ok := scanDNS(msg)
		if !ok {
			b.Fatal("scanDNS failed")
		}
		skipped, err := r.reflect(discardDatagrams{}, msg, info, 1472)
		logger.logPacket("en0", "vlan0", srcAddr, dstAddr, msg, info, &r, false, skipped, err)
	}
}
