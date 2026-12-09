package internal

import (
	"net/netip"
	"syscall"
	"testing"
	"unsafe"
)

func TestEndpointsRoutingLocalIPAndSubnets(t *testing.T) {
	ep := &Endpoints{}
	ep.Ifs[0] = IfaceState{Name: "en0", Index: 4, MTU: 1500}
	ep.Ifs[1] = IfaceState{Name: "vlan0", Index: 12, MTU: 1496}
	snap := &LocalIPSnapshot{
		Addrs: map[netip.Addr]struct{}{
			netip.MustParseAddr("192.168.1.2"): {},
			netip.MustParseAddr("10.0.20.2"):   {},
			netip.MustParseAddr("fe80::1"):     {},
		},
		IPv4Nets: [2][]netip.Prefix{
			{netip.MustParsePrefix("192.168.1.0/24")},
			{netip.MustParsePrefix("10.0.20.0/24")},
		},
	}
	ep.Local.Store(snap)

	if src, dst, ok := ep.PeerFor(4); !ok || src != 0 || dst != 1 {
		t.Fatalf("PeerFor(4) = (%d,%d,%v)", src, dst, ok)
	}
	if src, dst, ok := ep.PeerFor(12); !ok || src != 1 || dst != 0 {
		t.Fatalf("PeerFor(12) = (%d,%d,%v)", src, dst, ok)
	}
	if _, _, ok := ep.PeerFor(99); ok {
		t.Fatal("PeerFor(99) unexpectedly matched")
	}

	if !ep.IsLocalIP(netip.MustParseAddr("192.168.1.2")) {
		t.Fatal("expected local IPv4 match")
	}
	if !ep.IsLocalIP(netip.MustParseAddr("::ffff:10.0.20.2")) {
		t.Fatal("expected IPv4-mapped IPv6 match")
	}
	if !ep.IsLocalIP(netip.MustParseAddr("fe80::1%en0")) {
		t.Fatal("expected zoned link-local IPv6 match")
	}
	if ep.IsLocalIP(netip.MustParseAddr("192.168.1.99")) {
		t.Fatal("unexpected match for remote IPv4")
	}

	// Source IPv4 subnet loop prevention checks.
	if ip, ok := ep.ShouldReflectSourceIPv4(0, 1, netip.MustParseAddr("192.168.1.50")); !ok || ip != [4]byte{192, 168, 1, 50} {
		t.Fatalf("expected en0 client reflect, got (%v, %v)", ip, ok)
	}
	if ip, ok := ep.ShouldReflectSourceIPv4(1, 0, netip.MustParseAddr("::ffff:10.0.20.99")); !ok || ip != [4]byte{10, 0, 20, 99} {
		t.Fatalf("expected vlan0 client reflect, got (%v, %v)", ip, ok)
	}
	if _, ok := ep.ShouldReflectSourceIPv4(1, 0, netip.MustParseAddr("192.168.1.50")); ok {
		t.Fatal("cross-subnet packet on vlan0 should be dropped to prevent reflection loop")
	}
	if _, ok := ep.ShouldReflectSourceIPv4(0, 1, netip.MustParseAddr("192.168.1.2")); ok {
		t.Fatal("host local IP should be ignored")
	}
	if _, ok := ep.ShouldReflectSourceIPv4(0, 1, netip.MustParseAddr("172.16.0.10")); ok {
		t.Fatal("foreign subnet IP should be dropped")
	}
	if _, ok := ep.ShouldReflectSourceIPv4(0, 1, netip.MustParseAddr("fe80::1234")); ok {
		t.Fatal("IPv6 address should be dropped")
	}

	epOverlap := &Endpoints{}
	epOverlap.Local.Store(&LocalIPSnapshot{
		Addrs: map[netip.Addr]struct{}{},
		IPv4Nets: [2][]netip.Prefix{
			{netip.MustParsePrefix("192.168.1.0/24")},
			{netip.MustParsePrefix("192.168.1.0/24")},
		},
	})
	if _, ok := epOverlap.ShouldReflectSourceIPv4(0, 1, netip.MustParseAddr("192.168.1.50")); ok {
		t.Fatal("overlapping subnet packet should be dropped")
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
	dst4 := [4]byte{224, 0, 0, 251}
	oob4 := makeIPv4PktInfoOOB(7, dst4)
	if ifIdx, dst, ok := ParseIPv4PktInfo(oob4); !ok || ifIdx != 7 || dst != dst4 {
		t.Fatalf("ParseIPv4PktInfo = (%d, %v, %v)", ifIdx, dst, ok)
	}

	dst6 := [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb}
	oob6 := makeIPv6PktInfoOOB(12, dst6)
	if ifIdx, dst, ok := ParseIPv6PktInfo(oob6); !ok || ifIdx != 12 || dst != dst6 {
		t.Fatalf("ParseIPv6PktInfo = (%d, %v, %v)", ifIdx, dst, ok)
	}

	for _, bad := range [][]byte{nil, {}, {1, 2, 3}, make([]byte, 32)} {
		if _, _, ok := ParseIPv4PktInfo(bad); ok {
			t.Fatalf("ParseIPv4PktInfo(%x) unexpectedly succeeded", bad)
		}
		if _, _, ok := ParseIPv6PktInfo(bad); ok {
			t.Fatalf("ParseIPv6PktInfo(%x) unexpectedly succeeded", bad)
		}
	}
}
