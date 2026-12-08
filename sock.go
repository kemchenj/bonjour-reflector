package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type ifaceState struct {
	name  string
	index int
	mtu   int
}

type localIPSnapshot struct {
	addrs    map[netip.Addr]struct{}
	ipv4     [2][4]byte
	ipv4Nets [2][]netip.Prefix
	hasIPv4  [2]bool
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
			name:  ifi.Name,
			index: ifi.Index,
			mtu:   ifi.MTU,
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
			if addr.Is4() {
				if ones, bits := ipNet.Mask.Size(); bits == 32 && ones > 0 {
					snap.ipv4Nets[i] = append(snap.ipv4Nets[i], netip.PrefixFrom(addr, ones).Masked())
				}
				if !snap.hasIPv4[i] {
					snap.ipv4[i] = addr.As4()
					snap.hasIPv4[i] = true
				}
			}
		}
		if !snap.hasIPv4[i] && prev != nil && prev.hasIPv4[i] {
			snap.ipv4[i], snap.hasIPv4[i] = prev.ipv4[i], true
		}
		if len(snap.ipv4Nets[i]) == 0 && prev != nil && len(prev.ipv4Nets[i]) > 0 {
			snap.ipv4Nets[i] = prev.ipv4Nets[i]
		}
	}
	ep.local.Store(snap)
	return nil
}

func (ep *mdnsEndpoints) isLocalIP(addr netip.Addr) bool {
	_, ok := ep.local.Load().addrs[addr.Unmap().WithZone("")]
	return ok
}

func (ep *mdnsEndpoints) inIPv4Subnet(idx int, addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.Is4() {
		return false
	}
	for _, p := range ep.local.Load().ipv4Nets[idx] {
		if p.Contains(addr) {
			return true
		}
	}
	return false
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

func openBoundUDP(domain int, sa syscall.Sockaddr, name string, preBind, postBind func(fd int) error) (*net.UDPConn, error) {
	fd, err := syscall.Socket(domain, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	if err := setReuseAddrPort(fd); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := preBind(fd); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := postBind(fd); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	pc, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// openIPv4MDNSRx binds directly to 224.0.0.251:5353 (bypassing Go's net.ListenConfig
// multicast wildcard rewrite) so unicast :5353 packets and subnet broadcasts are never
// delivered to this socket.
func openIPv4MDNSRx(_ context.Context, ep *mdnsEndpoints) (*net.UDPConn, error) {
	snap := ep.local.Load()
	return openBoundUDP(
		syscall.AF_INET,
		&syscall.SockaddrInet4{Port: mdnsPort, Addr: mdnsIPv4},
		"mdns-rx4",
		setIPv4RxOpts,
		func(fd int) error {
			for i := range 2 {
				if err := joinIPv4Multicast(fd, ep.ifs[i].index, snap.ipv4[i], mdnsIPv4); err != nil {
					return fmt.Errorf("join 224.0.0.251 on %s: %w", ep.ifs[i].name, err)
				}
			}
			return nil
		},
	)
}

// dialIPv4MDNSTx opens a connected UDP socket bound to :5353 and connected to
// 224.0.0.251:5353 on a single outgoing interface. Because its remote peer is a
// multicast address, no incoming unicast packet can ever match it.
func dialIPv4MDNSTx(ctx context.Context, ifIndex int, ifIP [4]byte) (*net.UDPConn, error) {
	d := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IPv4zero, Port: mdnsPort},
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if optErr = setReuseAddrPort(int(fd)); optErr == nil {
					optErr = setIPv4TxOpts(int(fd), ifIndex, ifIP)
				}
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	c, err := d.DialContext(ctx, "udp4", fmt.Sprintf("224.0.0.251:%d", mdnsPort))
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

func openIPv6MDNSRx(_ context.Context, ep *mdnsEndpoints) (*net.UDPConn, error) {
	return openBoundUDP(
		syscall.AF_INET6,
		ipv6RxSockaddr(),
		"mdns-rx6",
		func(fd int) error {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
				return fmt.Errorf("IPV6_V6ONLY: %w", err)
			}
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6RecvPktInfo, 1); err != nil {
				return fmt.Errorf("IPV6_RECVPKTINFO: %w", err)
			}
			return nil
		},
		func(fd int) error {
			for i := range 2 {
				mreq := &syscall.IPv6Mreq{Multiaddr: mdnsIPv6, Interface: uint32(ep.ifs[i].index)}
				if err := syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, mreq); err != nil {
					return fmt.Errorf("join ff02::fb on %s: %w", ep.ifs[i].name, err)
				}
			}
			return nil
		},
	)
}

func dialIPv6MDNSTx(ctx context.Context, ifIndex int, ifName string) (*net.UDPConn, error) {
	d := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IPv6unspecified, Port: mdnsPort},
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if optErr = setReuseAddrPort(int(fd)); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 255); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0); optErr != nil {
					return
				}
				optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifIndex)
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	c, err := d.DialContext(ctx, "udp6", fmt.Sprintf("[ff02::fb%%%s]:%d", ifName, mdnsPort))
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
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
