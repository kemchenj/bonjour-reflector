package internal

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

func OpenBoundUDP(domain int, sa syscall.Sockaddr, name string, preBind, postBind func(fd int) error) (*net.UDPConn, error) {
	fd, err := syscall.Socket(domain, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	if err := SetReuseAddrPort(fd); err != nil {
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

// OpenIPv4MulticastRx binds directly to group:port (bypassing Go's net.ListenConfig
// multicast wildcard rewrite) so unicast packets and subnet broadcasts on the same
// port are never delivered to this socket.
func OpenIPv4MulticastRx(ep *Endpoints, group [4]byte, port uint16, name string) (*net.UDPConn, error) {
	snap := ep.Local.Load()
	groupStr := netip.AddrFrom4(group).String()
	return OpenBoundUDP(
		syscall.AF_INET,
		&syscall.SockaddrInet4{Port: int(port), Addr: group},
		name,
		setIPv4RxOpts,
		func(fd int) error {
			for i := range 2 {
				if err := joinIPv4Multicast(fd, ep.Ifs[i].Index, snap.IPv4[i], group); err != nil {
					return fmt.Errorf("join %s on %s: %w", groupStr, ep.Ifs[i].Name, err)
				}
			}
			return nil
		},
	)
}

// DialIPv4MulticastTx opens a connected UDP socket bound to :port and connected
// to group:port on a single outgoing interface. Because its remote peer is a
// multicast address, no incoming unicast packet can ever match it.
func DialIPv4MulticastTx(ctx context.Context, ifIndex int, ifIP [4]byte, group [4]byte, port uint16, ttl byte) (*net.UDPConn, error) {
	d := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IPv4zero, Port: int(port)},
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if optErr = SetReuseAddrPort(int(fd)); optErr == nil {
					optErr = setIPv4TxOpts(int(fd), ifIndex, ifIP, ttl)
				}
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	c, err := d.DialContext(ctx, "udp4", fmt.Sprintf("%s:%d", netip.AddrFrom4(group), port))
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

func OpenIPv6MulticastRx(ep *Endpoints, group [16]byte, port uint16, name string) (*net.UDPConn, error) {
	groupStr := netip.AddrFrom16(group).String()
	return OpenBoundUDP(
		syscall.AF_INET6,
		ipv6RxSockaddr(group, port),
		name,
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
				mreq := &syscall.IPv6Mreq{Multiaddr: group, Interface: uint32(ep.Ifs[i].Index)}
				if err := syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, mreq); err != nil {
					return fmt.Errorf("join %s on %s: %w", groupStr, ep.Ifs[i].Name, err)
				}
			}
			return nil
		},
	)
}

func DialIPv6MulticastTx(ctx context.Context, ifIndex int, ifName string, group [16]byte, port uint16, hops int) (*net.UDPConn, error) {
	d := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IPv6unspecified, Port: int(port)},
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if optErr = SetReuseAddrPort(int(fd)); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); optErr != nil {
					return
				}
				if optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, hops); optErr != nil {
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
	c, err := d.DialContext(ctx, "udp6", fmt.Sprintf("[%s%%%s]:%d", netip.AddrFrom16(group), ifName, port))
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

func OpenIPv4RawTx(ifIndex int, ifIP [4]byte) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return -1, fmt.Errorf("raw IPv4 socket requires root or CAP_NET_RAW: %w", err)
		}
		return -1, err
	}
	syscall.CloseOnExec(fd)
	if err := setIPv4RawTxOpts(fd, ifIndex, ifIP); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func OpenIPv4RawTxPair(ep *Endpoints) ([2]int, error) {
	fds := [2]int{-1, -1}
	snap := ep.Local.Load()
	for i := range 2 {
		fd, err := OpenIPv4RawTx(ep.Ifs[i].Index, snap.IPv4[i])
		if err != nil {
			for j := range i {
				syscall.Close(fds[j])
			}
			return [2]int{-1, -1}, fmt.Errorf("%s: %w", ep.Ifs[i].Name, err)
		}
		fds[i] = fd
	}
	return fds, nil
}

func SetReuseAddrPort(fd int) error {
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return fmt.Errorf("SO_REUSEADDR: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePort, 1); err != nil {
		return fmt.Errorf("SO_REUSEPORT: %w", err)
	}
	return nil
}

// ParseIPv4PktInfo extracts (ifIndex, dstIP) from recvmsg ancillary data with zero allocations.
func ParseIPv4PktInfo(oob []byte) (ifIndex int, dst [4]byte, ok bool) {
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

// ParseIPv6PktInfo extracts (ifIndex, dstIP) from recvmsg ancillary data with zero allocations.
func ParseIPv6PktInfo(oob []byte) (ifIndex int, dst [16]byte, ok bool) {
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
