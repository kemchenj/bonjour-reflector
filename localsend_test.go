package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestParseLocalSendMsg(t *testing.T) {
	v2 := `{"alias":"MacBook Pro","version":"2.1","deviceModel":"macOS","deviceType":"desktop","fingerprint":"abc123","port":53317,"protocol":"https","download":true,"announcement":true,"announce":true}`
	msg, ok := parseLocalSendMsg([]byte(v2))
	if !ok {
		t.Fatal("expected valid v2 LocalSend announcement")
	}
	if msg.Alias != "MacBook Pro" || msg.Port != 53317 || msg.Protocol != "https" || !msg.isAnnounce() {
		t.Fatalf("unexpected parsed v2 msg: %+v", msg)
	}

	v1Resp := `{"alias":"Pixel","version":"1.0","fingerprint":"xyz789","port":53317,"protocol":"http","announcement":false}`
	msg, ok = parseLocalSendMsg([]byte(v1Resp))
	if !ok || msg.isAnnounce() {
		t.Fatalf("expected valid non-announce response, got ok=%v msg=%+v", ok, msg)
	}

	// Escapes, Unicode surrogate pairs, nullable optional fields, and nested unknown fields.
	complexMsg := ` { "alias": "My \"Mac\"\n\u4e2d\u6587\uD83D\uDE80", "deviceModel": null, "deviceType": null, "fingerprint": "fp-1", "port": 53317, "protocol": "https", "announce": true, "extra": {"nested": [1, -2.5e+3, true, false, null, "ok"]} } `
	msg, ok = parseLocalSendMsg([]byte(complexMsg))
	if !ok {
		t.Fatal("expected complex valid JSON to succeed")
	}
	if msg.Alias != "My \"Mac\"\n中文🚀" || msg.DeviceModel != "" || !msg.isAnnounce() {
		t.Fatalf("unexpected complex parsed msg: %+v", msg)
	}

	for _, bad := range []string{
		"",
		"not json",
		"[]",
		`{}`,
		`{"alias":"NoFingerprint","port":53317}`,
		`{"alias":"BadPort0","fingerprint":"fp","port":0}`,
		`{"alias":"BadPortNeg","fingerprint":"fp","port":-1}`,
		`{"alias":"BadPortFloat","fingerprint":"fp","port":53317.5}`,
		`{"alias":"BadPortHigh","fingerprint":"fp","port":70000}`,
		`{"alias":"BadPortType","fingerprint":"fp","port":"53317"}`,
		`{"alias":"BadBoolType","fingerprint":"fp","port":53317,"announce":"yes"}`,
		`{"alias":"TrailingComma","fingerprint":"fp","port":53317,}`,
		`{"alias":"TrailingJunk","fingerprint":"fp","port":53317} trailing`,
		`{"alias":"UnescapedCtrl` + "\n" + `","fingerprint":"fp","port":53317}`,
		`{"alias":"BadEscape\x","fingerprint":"fp","port":53317}`,
		`{"alias":"Truncated","fingerprint":"fp","port":53317`,
	} {
		if got, ok := parseLocalSendMsg([]byte(bad)); ok {
			t.Fatalf("parseLocalSendMsg(%q) = %+v, want false", bad, got)
		}
	}

	oversized := `{"fingerprint":"fp","port":53317,"alias":"` + strings.Repeat("a", localSendMaxPayload) + `"}`
	if _, ok := parseLocalSendMsg([]byte(oversized)); ok {
		t.Fatal("expected oversized payload to be rejected")
	}
}

func FuzzParseLocalSendMsg(f *testing.F) {
	f.Add([]byte(`{"alias":"Mac","fingerprint":"abc","port":53317,"protocol":"https","announce":true}`))
	f.Add([]byte(`{"alias":"\uD83D\uDE80","fingerprint":"fp","port":1,"extra":{"a":[1,2,3]}}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, ok := parseLocalSendMsg(data)
		if ok && (msg.Fingerprint == "" || msg.Port < 1 || msg.Port > 65535) {
			t.Fatalf("invalid accepted msg: %+v", msg)
		}
	})
}

func TestShouldReflectLocalSend(t *testing.T) {
	ep := &mdnsEndpoints{}
	ep.ifs[0] = ifaceState{name: "en0", index: 4, mtu: 1500}
	ep.ifs[1] = ifaceState{name: "vlan0", index: 12, mtu: 1496}
	ep.local.Store(&localIPSnapshot{
		addrs: map[netip.Addr]struct{}{
			netip.MustParseAddr("192.168.1.2"): {},
			netip.MustParseAddr("10.0.20.2"):   {},
		},
		ipv4Nets: [2][]netip.Prefix{
			{netip.MustParsePrefix("192.168.1.0/24")},
			{netip.MustParsePrefix("10.0.20.0/24")},
		},
	})

	// Legitimate client on en0 subnet -> reflect to vlan0.
	if ip, ok := shouldReflectLocalSend(ep, 0, 1, netip.MustParseAddr("192.168.1.50")); !ok || ip != [4]byte{192, 168, 1, 50} {
		t.Fatalf("expected en0 client reflect, got (%v, %v)", ip, ok)
	}
	// Legitimate client on vlan0 subnet (IPv4-mapped) -> reflect to en0.
	if ip, ok := shouldReflectLocalSend(ep, 1, 0, netip.MustParseAddr("::ffff:10.0.20.99")); !ok || ip != [4]byte{10, 0, 20, 99} {
		t.Fatalf("expected vlan0 client reflect, got (%v, %v)", ip, ok)
	}
	// Spoofed packet reflected onto vlan0 arriving back on vlan0 must be dropped (loop prevention).
	if _, ok := shouldReflectLocalSend(ep, 1, 0, netip.MustParseAddr("192.168.1.50")); ok {
		t.Fatal("cross-subnet packet on vlan0 should be dropped to prevent reflection loop")
	}
	// Host's own local IPs must be ignored.
	if _, ok := shouldReflectLocalSend(ep, 0, 1, netip.MustParseAddr("192.168.1.2")); ok {
		t.Fatal("host local IP should be ignored")
	}
	if _, ok := shouldReflectLocalSend(ep, 1, 0, netip.MustParseAddr("10.0.20.2")); ok {
		t.Fatal("host local IP on peer interface should be ignored")
	}
	// Unrelated subnet and IPv6 addresses must be dropped.
	if _, ok := shouldReflectLocalSend(ep, 0, 1, netip.MustParseAddr("172.16.0.10")); ok {
		t.Fatal("foreign subnet IP should be dropped")
	}
	if _, ok := shouldReflectLocalSend(ep, 0, 1, netip.MustParseAddr("fe80::1234")); ok {
		t.Fatal("IPv6 address should be dropped")
	}

	// Overlapping subnets must not reflect to prevent ping-pong loops.
	epOverlap := &mdnsEndpoints{}
	epOverlap.local.Store(&localIPSnapshot{
		addrs: map[netip.Addr]struct{}{},
		ipv4Nets: [2][]netip.Prefix{
			{netip.MustParsePrefix("192.168.1.0/24")},
			{netip.MustParsePrefix("192.168.1.0/24")},
		},
	})
	if _, ok := shouldReflectLocalSend(epOverlap, 0, 1, netip.MustParseAddr("192.168.1.50")); ok {
		t.Fatal("overlapping subnet packet should be dropped")
	}
}

func TestBuildRawIPv4UDPPacketAndChecksum(t *testing.T) {
	srcIP := [4]byte{192, 168, 1, 42}
	dstIP := localSendIPv4
	payload := []byte(`{"alias":"Phone","fingerprint":"abc","port":53317,"protocol":"https","announce":true}`) // odd length

	pkt, ok := buildRawIPv4UDPPacket(nil, srcIP, 53317, dstIP, localSendPort, localSendTTL, payload)
	if !ok {
		t.Fatal("buildRawIPv4UDPPacket failed")
	}
	wantTotal := uint16(20 + 8 + len(payload))
	if len(pkt) != int(wantTotal) {
		t.Fatalf("len(pkt) = %d, want %d", len(pkt), wantTotal)
	}
	if pkt[0] != 0x45 || pkt[8] != localSendTTL || pkt[9] != syscall.IPPROTO_UDP {
		t.Fatalf("unexpected IPv4 header fields: ver_ihl=%#x ttl=%d proto=%d", pkt[0], pkt[8], pkt[9])
	}
	var gotTotal uint16
	if runtime.GOOS == "darwin" {
		gotTotal = binary.NativeEndian.Uint16(pkt[2:4])
	} else {
		gotTotal = binary.BigEndian.Uint16(pkt[2:4])
	}
	if gotTotal != wantTotal {
		t.Fatalf("ip_len = %d, want %d (GOOS=%s)", gotTotal, wantTotal, runtime.GOOS)
	}
	if [4]byte(pkt[12:16]) != srcIP || [4]byte(pkt[16:20]) != dstIP {
		t.Fatalf("unexpected IPv4 addresses: src=%v dst=%v", pkt[12:16], pkt[16:20])
	}
	if got := binary.BigEndian.Uint16(pkt[20:22]); got != 53317 {
		t.Fatalf("udp srcPort = %d, want 53317", got)
	}
	if got := binary.BigEndian.Uint16(pkt[22:24]); got != localSendPort {
		t.Fatalf("udp dstPort = %d, want %d", got, localSendPort)
	}
	if got := binary.BigEndian.Uint16(pkt[24:26]); got != uint16(8+len(payload)) {
		t.Fatalf("udp len = %d, want %d", got, 8+len(payload))
	}
	if !bytes.Equal(pkt[28:], payload) {
		t.Fatalf("payload mismatch: got %q", pkt[28:])
	}

	// Verify RFC 768 UDP checksum: summing pseudo-header + UDP segment including checksum must fold to 0xffff.
	if csum := binary.BigEndian.Uint16(pkt[26:28]); csum == 0 {
		t.Fatal("UDP checksum must be non-zero")
	}
	if verify := ipv4UDPChecksum(srcIP, dstIP, pkt[20:]); verify != 0xffff {
		t.Fatalf("UDP checksum verification folded to %#04x, want 0xffff", verify)
	}

	// Verify buffer reuse does not allocate a new backing array when capacity suffices.
	backing := make([]byte, 0, 512)
	pkt2, ok := buildRawIPv4UDPPacket(backing, srcIP, 54000, dstIP, localSendPort, localSendTTL, payload)
	if !ok || &pkt2[0] != &backing[:1][0] {
		t.Fatal("expected buildRawIPv4UDPPacket to reuse provided buffer")
	}
}

func TestLogLocalSendFormat(t *testing.T) {
	var out bytes.Buffer
	l := newAsyncLogger(&out, 16)
	msg := localSendAnnouncement{
		Alias:       "My\nPhone",
		Version:     "2.1",
		DeviceModel: "iPhone",
		DeviceType:  "mobile",
		Fingerprint: "fp1",
		Port:        53317,
		Protocol:    "https",
		Announce:    true,
	}
	src := netip.MustParseAddrPort("192.168.1.50:53317")
	dst := netip.MustParseAddrPort("224.0.0.167:53317")

	l.logLocalSend("en0", "vlan0", src, dst, msg, false, nil)
	l.logLocalSend("en0", "vlan0", netip.MustParseAddrPort("192.168.1.50:54321"), dst, localSendAnnouncement{
		Alias: "Desk", Port: 53317, Protocol: "http",
	}, true, nil)
	l.logLocalSend("en0", "vlan0", src, dst, msg, false, errors.New("eperm"))
	l.close()

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `en0 (192.168.1.50) -> vlan0    localsend announce "My\nPhone" (https:53317)`) {
		t.Fatalf("unexpected line 0: %s", lines[0])
	}
	if !strings.Contains(lines[1], `en0 (192.168.1.50:54321) -> vlan0 (224.0.0.167)    localsend response "Desk" (http:53317)`) {
		t.Fatalf("unexpected line 1: %s", lines[1])
	}
	if !strings.Contains(lines[2], `en0 (192.168.1.50) -> vlan0    localsend forwarding error: eperm`) {
		t.Fatalf("unexpected line 2: %s", lines[2])
	}
}
