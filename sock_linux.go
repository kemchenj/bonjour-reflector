//go:build linux

package main

import (
	"fmt"
	"syscall"
)

const (
	soReusePort     = 15 // SO_REUSEPORT
	ipv6RecvPktInfo = syscall.IPV6_RECVPKTINFO
	ipv6PktInfo     = syscall.IPV6_PKTINFO
)

func ipv6RxSockaddr() syscall.Sockaddr {
	return &syscall.SockaddrInet6{Port: mdnsPort}
}

func setIPv4RxOpts(fd int) error {
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1); err != nil {
		return fmt.Errorf("IP_PKTINFO: %w", err)
	}
	return nil
}

func setIPv4TxOpts(fd int, ifIndex int, _ [4]byte) error {
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255); err != nil {
		return fmt.Errorf("IP_MULTICAST_TTL: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0); err != nil {
		return fmt.Errorf("IP_MULTICAST_LOOP: %w", err)
	}
	if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &syscall.IPMreqn{
		Ifindex: int32(ifIndex),
	}); err != nil {
		return fmt.Errorf("IP_MULTICAST_IF: %w", err)
	}
	return nil
}

func joinIPv4Multicast(fd int, ifIndex int, _ [4]byte) error {
	return syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreqn{
		Multiaddr: mdnsIPv4,
		Ifindex:   int32(ifIndex),
	})
}
