package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type ifaceState struct {
	name    string
	index   int
	mtu     int
	ipv6Dst netip.AddrPort
	ipv6OOB []byte
}

type localIPSnapshot struct {
	addrs   map[netip.Addr]struct{}
	ipv4    [2][4]byte
	hasIPv4 [2]bool
	ipv4OOB [2][]byte
}

type mdnsEndpoints struct {
	ifs   [2]ifaceState
	local atomic.Pointer[localIPSnapshot]
}

func newEndpoints(names [2]string) (*mdnsEndpoints, error) {
	ep := &mdnsEndpoints{}
	for i, name := range names {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		if ifi.MTU < 68 {
			return nil, fmt.Errorf("interface %s has invalid MTU %d", name, ifi.MTU)
		}
		ep.ifs[i] = ifaceState{
			name:    ifi.Name,
			index:   ifi.Index,
			mtu:     ifi.MTU,
			ipv6Dst: netip.AddrPortFrom(netip.AddrFrom16(mdnsIPv6).WithZone(ifi.Name), mdnsPort),
			ipv6OOB: buildIPv6PktInfoOOB(ifi.Index),
		}
	}
	if err := ep.refresh(); err != nil {
		return nil, err
	}
	snap := ep.local.Load()
	if !snap.hasIPv4[0] || !snap.hasIPv4[1] {
		return nil, fmt.Errorf("both %s and %s must have an IPv4 address configured", names[0], names[1])
	}
	return ep, nil
}

func (ep *mdnsEndpoints) refresh() error {
	snap := &localIPSnapshot{addrs: make(map[netip.Addr]struct{}, 8)}
	prev := ep.local.Load()
	for i := range 2 {
		ifi, err := net.InterfaceByIndex(ep.ifs[i].index)
		if err != nil {
			return err
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			return err
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap().WithZone("")
			snap.addrs[addr] = struct{}{}
			if addr.Is4() && !snap.hasIPv4[i] {
				snap.ipv4[i] = addr.As4()
				snap.hasIPv4[i] = true
				snap.ipv4OOB[i] = buildIPv4PktInfoOOB(ep.ifs[i].index, snap.ipv4[i])
			}
		}
		if !snap.hasIPv4[i] && prev != nil && prev.hasIPv4[i] {
			snap.ipv4[i], snap.hasIPv4[i], snap.ipv4OOB[i] = prev.ipv4[i], true, prev.ipv4OOB[i]
		}
	}
	ep.local.Store(snap)
	return nil
}

func (ep *mdnsEndpoints) isLocalIP(addr netip.Addr) bool {
	_, ok := ep.local.Load().addrs[addr.Unmap().WithZone("")]
	return ok
}

func (ep *mdnsEndpoints) peerFor(inIfIndex int) (srcIdx, dstIdx int, ok bool) {
	switch inIfIndex {
	case ep.ifs[0].index:
		return 0, 1, true
	case ep.ifs[1].index:
		return 1, 0, true
	default:
		return 0, 0, false
	}
}

func openIPv4MDNS(ctx context.Context, ep *mdnsEndpoints) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if optErr = setReuseAddrPort(int(fd)); optErr == nil {
					optErr = setIPv4MulticastOpts(int(fd))
				}
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", mdnsPort))
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	raw, err := conn.SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	snap := ep.local.Load()
	var joinErr error
	if err := raw.Control(func(fd uintptr) {
		for i := range 2 {
			if err := joinIPv4Multicast(int(fd), ep.ifs[i].index, snap.ipv4[i]); err != nil {
				joinErr = fmt.Errorf("join 224.0.0.251 on %s: %w", ep.ifs[i].name, err)
				return
			}
		}
	}); err != nil {
		conn.Close()
		return nil, err
	}
	if joinErr != nil {
		conn.Close()
		return nil, joinErr
	}
	return conn, nil
}

func openIPv6MDNS(ctx context.Context, ep *mdnsEndpoints) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if optErr = setReuseAddrPort(int(fd)); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6RecvPktInfo, 1); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 255); optErr != nil {
					return
				}
				optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0)
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp6", fmt.Sprintf("[::]:%d", mdnsPort))
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	raw, err := conn.SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	var joinErr error
	if err := raw.Control(func(fd uintptr) {
		for i := range 2 {
			mreq := &syscall.IPv6Mreq{Multiaddr: mdnsIPv6, Interface: uint32(ep.ifs[i].index)}
			if err := syscall.SetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, mreq); err != nil {
				joinErr = fmt.Errorf("join ff02::fb on %s: %w", ep.ifs[i].name, err)
				return
			}
		}
	}); err != nil {
		conn.Close()
		return nil, err
	}
	if joinErr != nil {
		conn.Close()
		return nil, joinErr
	}
	return conn, nil
}

func setReuseAddrPort(fd int) error {
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return fmt.Errorf("SO_REUSEADDR: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePort, 1); err != nil {
		return fmt.Errorf("SO_REUSEPORT: %w", err)
	}
	return nil
}

func buildIPv4PktInfoOOB(ifIndex int, specDst [4]byte) []byte {
	const dataLen = int(unsafe.Sizeof(syscall.Inet4Pktinfo{}))
	b := make([]byte, syscall.CmsgSpace(dataLen))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = syscall.IPPROTO_IP
	h.Type = syscall.IP_PKTINFO
	h.SetLen(syscall.CmsgLen(dataLen))
	pi := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&b[syscall.CmsgLen(0)]))
	*(*uint32)(unsafe.Pointer(&pi.Ifindex)) = uint32(ifIndex)
	pi.Spec_dst = specDst
	return b
}

func buildIPv6PktInfoOOB(ifIndex int) []byte {
	const dataLen = int(unsafe.Sizeof(syscall.Inet6Pktinfo{}))
	b := make([]byte, syscall.CmsgSpace(dataLen))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = syscall.IPPROTO_IPV6
	h.Type = ipv6PktInfo
	h.SetLen(syscall.CmsgLen(dataLen))
	pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&b[syscall.CmsgLen(0)]))
	pi.Ifindex = uint32(ifIndex)
	return b
}

// parseIPv4PktInfo extracts (ifIndex, dstIP) from recvmsg ancillary data with zero allocations.
func parseIPv4PktInfo(oob []byte) (ifIndex int, dst [4]byte, ok bool) {
	hdrLen := syscall.CmsgLen(0)
	const need = int(unsafe.Sizeof(syscall.Inet4Pktinfo{}))
	for i := 0; i+hdrLen <= len(oob); {
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[i]))
		if int(h.Len) < hdrLen || i+int(h.Len) > len(oob) {
			return 0, dst, false
		}
		if h.Level == syscall.IPPROTO_IP && h.Type == syscall.IP_PKTINFO && int(h.Len)-hdrLen >= need {
			pi := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&oob[i+hdrLen]))
			return int(pi.Ifindex), pi.Addr, true
		}
		step := syscall.CmsgSpace(int(h.Len) - hdrLen)
		if step <= 0 {
			return 0, dst, false
		}
		i += step
	}
	return 0, dst, false
}

// parseIPv6PktInfo extracts (ifIndex, dstIP) from recvmsg ancillary data with zero allocations.
func parseIPv6PktInfo(oob []byte) (ifIndex int, dst [16]byte, ok bool) {
	hdrLen := syscall.CmsgLen(0)
	const need = int(unsafe.Sizeof(syscall.Inet6Pktinfo{}))
	for i := 0; i+hdrLen <= len(oob); {
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[i]))
		if int(h.Len) < hdrLen || i+int(h.Len) > len(oob) {
			return 0, dst, false
		}
		if h.Level == syscall.IPPROTO_IPV6 && h.Type == ipv6PktInfo && int(h.Len)-hdrLen >= need {
			pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&oob[i+hdrLen]))
			return int(pi.Ifindex), pi.Addr, true
		}
		step := syscall.CmsgSpace(int(h.Len) - hdrLen)
		if step <= 0 {
			return 0, dst, false
		}
		i += step
	}
	return 0, dst, false
}
