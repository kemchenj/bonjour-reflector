package main

import (
	"net/netip"
	"syscall"
	"testing"
	"unsafe"
)

func TestParseInterfaceArgs(t *testing.T) {
	if got, err := parseInterfaceArgs([]string{"en0", "vlan0"}); err != nil || got != [2]string{"en0", "vlan0"} {
		t.Fatalf("parseInterfaceArgs valid = %v, %v", got, err)
	}
	if got, err := parseInterfaceArgs([]string{" en0 ", " vlan0 "}); err != nil || got != [2]string{"en0", "vlan0"} {
		t.Fatalf("parseInterfaceArgs trimmed = %v, %v", got, err)
	}
	for _, bad := range [][]string{
		nil,
		{"en0"},
		{"en0", "vlan0", "en6"},
		{"en0", "en0"},
		{"en0", " en0 "},
		{"en0", "   "},
		{"", "vlan0"},
	} {
		if got, err := parseInterfaceArgs(bad); err == nil {
			t.Fatalf("parseInterfaceArgs(%v) = %v, want error", bad, got)
		}
	}
}

func TestEndpointsRoutingAndLocalIP(t *testing.T) {
	ep := &mdnsEndpoints{}
	ep.ifs[0] = ifaceState{name: "en0", index: 4, mtu: 1500}
	ep.ifs[1] = ifaceState{name: "vlan0", index: 12, mtu: 1496}
	snap := &localIPSnapshot{
		addrs: map[netip.Addr]struct{}{
			netip.MustParseAddr("192.168.1.2"): {},
			netip.MustParseAddr("10.0.20.2"):   {},
			netip.MustParseAddr("fe80::1"):     {},
		},
		ipv4Nets: [2][]netip.Prefix{
			{netip.MustParsePrefix("192.168.1.0/24")},
			{netip.MustParsePrefix("10.0.20.0/24")},
		},
	}
	ep.local.Store(snap)

	if src, dst, ok := ep.peerFor(4); !ok || src != 0 || dst != 1 {
		t.Fatalf("peerFor(4) = (%d,%d,%v)", src, dst, ok)
	}
	if src, dst, ok := ep.peerFor(12); !ok || src != 1 || dst != 0 {
		t.Fatalf("peerFor(12) = (%d,%d,%v)", src, dst, ok)
	}
	if _, _, ok := ep.peerFor(99); ok {
		t.Fatal("peerFor(99) unexpectedly matched")
	}

	if !ep.isLocalIP(netip.MustParseAddr("192.168.1.2")) {
		t.Fatal("expected local IPv4 match")
	}
	if !ep.isLocalIP(netip.MustParseAddr("::ffff:10.0.20.2")) {
		t.Fatal("expected IPv4-mapped IPv6 match")
	}
	if !ep.isLocalIP(netip.MustParseAddr("fe80::1%en0")) {
		t.Fatal("expected zoned link-local IPv6 match")
	}
	if ep.isLocalIP(netip.MustParseAddr("192.168.1.99")) {
		t.Fatal("unexpected match for remote IPv4")
	}
}

func makeIPv4PktInfoOOB(ifIndex int, dst [4]byte) []byte {
	const dataLen = int(unsafe.Sizeof(syscall.Inet4Pktinfo{}))
	b := make([]byte, syscall.CmsgSpace(dataLen))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = syscall.IPPROTO_IP
	h.Type = syscall.IP_PKTINFO
	h.SetLen(syscall.CmsgLen(dataLen))
	pi := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&b[syscall.CmsgLen(0)]))
	*(*uint32)(unsafe.Pointer(&pi.Ifindex)) = uint32(ifIndex)
	pi.Addr = dst
	return b
}

func makeIPv6PktInfoOOB(ifIndex int, dst [16]byte) []byte {
	const dataLen = int(unsafe.Sizeof(syscall.Inet6Pktinfo{}))
	b := make([]byte, syscall.CmsgSpace(dataLen))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = syscall.IPPROTO_IPV6
	h.Type = ipv6PktInfo
	h.SetLen(syscall.CmsgLen(dataLen))
	pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&b[syscall.CmsgLen(0)]))
	pi.Ifindex = uint32(ifIndex)
	pi.Addr = dst
	return b
}

func TestPktInfoOOBRoundTripAndMalformed(t *testing.T) {
	oob4 := makeIPv4PktInfoOOB(7, mdnsIPv4)
	if ifIdx, dst, ok := parseIPv4PktInfo(oob4); !ok || ifIdx != 7 || dst != mdnsIPv4 {
		t.Fatalf("parseIPv4PktInfo = (%d, %v, %v)", ifIdx, dst, ok)
	}

	oob6 := makeIPv6PktInfoOOB(12, mdnsIPv6)
	if ifIdx, dst, ok := parseIPv6PktInfo(oob6); !ok || ifIdx != 12 || dst != mdnsIPv6 {
		t.Fatalf("parseIPv6PktInfo = (%d, %v, %v)", ifIdx, dst, ok)
	}

	// Truncated / garbage ancillary buffers must fail safely without panicking.
	for _, bad := range [][]byte{nil, {}, {1, 2, 3}, make([]byte, 32)} {
		if _, _, ok := parseIPv4PktInfo(bad); ok {
			t.Fatalf("parseIPv4PktInfo(%x) unexpectedly succeeded", bad)
		}
		if _, _, ok := parseIPv6PktInfo(bad); ok {
			t.Fatalf("parseIPv6PktInfo(%x) unexpectedly succeeded", bad)
		}
	}
}
