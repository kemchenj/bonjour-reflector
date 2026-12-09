//go:build darwin

package internal

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

const (
	soReusePort     = syscall.SO_REUSEPORT
	ipv6RecvPktInfo = 0x3d // IPV6_RECVPKTINFO
	ipv6PktInfo     = 0x2e // IPV6_PKTINFO
)

func ipv6RxSockaddr(group [16]byte, port uint16) syscall.Sockaddr {
	return &syscall.SockaddrInet6{Port: int(port), Addr: group}
}

func setIPv4RxOpts(fd int) error {
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1); err != nil {
		return fmt.Errorf("IP_PKTINFO: %w", err)
	}
	return nil
}

func setIPv4TxOpts(fd int, _ int, ifIP [4]byte, ttl byte) error {
	if err := syscall.SetsockoptByte(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, ttl); err != nil {
		return fmt.Errorf("IP_MULTICAST_TTL: %w", err)
	}
	if err := syscall.SetsockoptByte(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0); err != nil {
		return fmt.Errorf("IP_MULTICAST_LOOP: %w", err)
	}
	if err := syscall.SetsockoptInet4Addr(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ifIP); err != nil {
		return fmt.Errorf("IP_MULTICAST_IF: %w", err)
	}
	return nil
}

func joinIPv4Multicast(fd int, _ int, ifIP [4]byte, group [4]byte) error {
	return syscall.SetsockoptIPMreq(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreq{
		Multiaddr: group,
		Interface: ifIP,
	})
}

func setIPv4RawTxOpts(fd int, _ int, ifIP [4]byte) error {
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return fmt.Errorf("IP_HDRINCL: %w", err)
	}
	if err := syscall.SetsockoptByte(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0); err != nil {
		return fmt.Errorf("IP_MULTICAST_LOOP: %w", err)
	}
	if err := syscall.SetsockoptInet4Addr(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ifIP); err != nil {
		return fmt.Errorf("IP_MULTICAST_IF: %w", err)
	}
	return nil
}

// PutRawIPv4TotalLen writes the IPv4 total length field in Darwin's IP_HDRINCL
// host byte order.
func PutRawIPv4TotalLen(b []byte, totalLen uint16) {
	binary.NativeEndian.PutUint16(b, totalLen)
}
