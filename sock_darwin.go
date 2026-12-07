//go:build darwin

package main

import (
	"fmt"
	"syscall"
)

const (
	soReusePort     = syscall.SO_REUSEPORT
	ipv6RecvPktInfo = 0x3d // IPV6_RECVPKTINFO
	ipv6PktInfo     = 0x2e // IPV6_PKTINFO
)

func ipv6RxSockaddr() syscall.Sockaddr {
	return &syscall.SockaddrInet6{Port: mdnsPort, Addr: mdnsIPv6}
}

func setIPv4RxOpts(fd int) error {
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1); err != nil {
		return fmt.Errorf("IP_PKTINFO: %w", err)
	}
	return nil
}

func setIPv4TxOpts(fd int, _ int, ifIP [4]byte) error {
	if err := syscall.SetsockoptByte(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255); err != nil {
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

func joinIPv4Multicast(fd int, _ int, ifIP [4]byte) error {
	return syscall.SetsockoptIPMreq(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreq{
		Multiaddr: mdnsIPv4,
		Interface: ifIP,
	})
}
