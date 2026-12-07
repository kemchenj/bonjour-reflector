package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

func parseInterfaceArgs(args []string) ([2]string, error) {
	if len(args) != 2 {
		return [2]string{}, fmt.Errorf("expected two distinct interface names (e.g. en0 vlan0)")
	}
	a, b := strings.TrimSpace(args[0]), strings.TrimSpace(args[1])
	if a == "" || b == "" || a == b {
		return [2]string{}, fmt.Errorf("interfaces must be two distinct, nonempty names")
	}
	return [2]string{a, b}, nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds | log.Lmsgprefix)
	log.SetPrefix("   ")
	debug := flag.Bool("debug", false, "Enable pprof server on /debug/pprof/")
	mdnsDebug := flag.Bool("mdns-debug", false, "Include received mDNS records, multicast destinations and DNS details in live logs")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-debug] [-mdns-debug] <ifaceA> <ifaceB>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	names, err := parseInterfaceArgs(flag.Args())
	if err != nil {
		log.Fatalf("Invalid arguments: %v", err)
	}
	if *debug {
		go func() { log.Fatalf("pprof server failed: %v", http.ListenAndServe("localhost:6060", nil)) }()
	}

	ep, err := newEndpoints(names)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn4, err := openIPv4MDNS(ctx, ep)
	if err != nil {
		log.Fatalf("Could not open IPv4 mDNS socket: %v", err)
	}
	conn6, err6 := openIPv6MDNS(ctx, ep)
	if err6 != nil {
		log.Printf("IPv6 mDNS disabled: %v", err6)
	}

	if *mdnsDebug {
		log.Printf("mdns debug ipv4=%v ipv6=%v %s(idx=%d,mtu=%d) <-> %s(idx=%d,mtu=%d)",
			true, conn6 != nil,
			ep.ifs[0].name, ep.ifs[0].index, ep.ifs[0].mtu,
			ep.ifs[1].name, ep.ifs[1].index, ep.ifs[1].mtu)
	}
	log.Printf("reflecting mDNS: %s <-> %s", ep.ifs[0].name, ep.ifs[1].name)

	logger := newAsyncLogger(os.Stderr, 1024)
	go refreshLoop(ctx, ep)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := serveIPv4(ctx, conn4, ep, *mdnsDebug, logger); err != nil {
			errCh <- err
			stop()
		}
	}()
	if conn6 != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serveIPv6(ctx, conn6, ep, *mdnsDebug, logger); err != nil {
				errCh <- err
				stop()
			}
		}()
	}

	<-ctx.Done()
	conn4.Close()
	if conn6 != nil {
		conn6.Close()
	}
	wg.Wait()
	logger.close()

	select {
	case err := <-errCh:
		log.Fatal(err)
	default:
	}
}

func refreshLoop(ctx context.Context, ep *mdnsEndpoints) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = ep.refresh()
		}
	}
}

type udpSender struct {
	conn     *net.UDPConn
	raw      syscall.RawConn
	isIPv6   bool
	lastIf   int
	lastIPv4 [4]byte
	dstIndex int
	dstIPv4  [4]byte
	dstAddr  netip.AddrPort
	oob      []byte
}

func (s *udpSender) WriteDatagram(payload []byte) error {
	if s.lastIf != s.dstIndex || (!s.isIPv6 && s.lastIPv4 != s.dstIPv4) {
		var optErr error
		if err := s.raw.Control(func(fd uintptr) {
			if s.isIPv6 {
				optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, s.dstIndex)
			} else {
				optErr = setIPv4MulticastIf(int(fd), s.dstIndex, s.dstIPv4)
			}
		}); err != nil {
			return err
		}
		if optErr != nil {
			return optErr
		}
		s.lastIf, s.lastIPv4 = s.dstIndex, s.dstIPv4
	}
	_, _, err := s.conn.WriteMsgUDPAddrPort(payload, s.oob, s.dstAddr)
	if err != nil {
		s.lastIf = 0
	}
	return err
}

func serveIPv4(ctx context.Context, conn *net.UDPConn, ep *mdnsEndpoints, debug bool, logger *asyncLogger) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	dst4 := netip.AddrPortFrom(netip.AddrFrom4(mdnsIPv4), mdnsPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	var r dnsReflector
	sender := udpSender{conn: conn, raw: raw, dstAddr: dst4}

	for {
		n, oobn, flags, srcAddr, err := conn.ReadMsgUDPAddrPort(rxBuf, oobBuf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ipv4 read: %w", err)
		}
		if n == 0 || flags&syscall.MSG_TRUNC != 0 {
			continue
		}
		inIf, dstIP, ok := parseIPv4PktInfo(oobBuf[:oobn])
		if !ok || dstIP != mdnsIPv4 {
			continue
		}
		srcIdx, dstIdx, ok := ep.peerFor(inIf)
		if !ok || ep.isLocalIP(srcAddr.Addr()) {
			continue
		}
		msg := rxBuf[:n]
		info, ok := scanDNS(msg)
		if !ok {
			continue
		}
		dstIf := &ep.ifs[dstIdx]
		snap := ep.local.Load()
		sender.dstIndex = dstIf.index
		sender.dstIPv4 = snap.ipv4[dstIdx]
		sender.oob = snap.ipv4OOB[dstIdx]
		skipped, sendErr := r.reflect(&sender, msg, info, dstIf.mtu-28)
		if sendErr != nil {
			_ = ep.refresh()
		}
		logger.logPacket(ep.ifs[srcIdx].name, dstIf.name, srcAddr, dst4, msg, info, &r, debug, skipped, sendErr)
	}
}

func serveIPv6(ctx context.Context, conn *net.UDPConn, ep *mdnsEndpoints, debug bool, logger *asyncLogger) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	dst6Log := netip.AddrPortFrom(netip.AddrFrom16(mdnsIPv6), mdnsPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	var r dnsReflector
	sender := udpSender{conn: conn, raw: raw, isIPv6: true}

	for {
		n, oobn, flags, srcAddr, err := conn.ReadMsgUDPAddrPort(rxBuf, oobBuf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ipv6 read: %w", err)
		}
		if n == 0 || flags&syscall.MSG_TRUNC != 0 {
			continue
		}
		inIf, dstIP, ok := parseIPv6PktInfo(oobBuf[:oobn])
		if !ok || dstIP != mdnsIPv6 {
			continue
		}
		srcIdx, dstIdx, ok := ep.peerFor(inIf)
		if !ok || ep.isLocalIP(srcAddr.Addr()) {
			continue
		}
		msg := rxBuf[:n]
		info, ok := scanDNS(msg)
		if !ok {
			continue
		}
		dstIf := &ep.ifs[dstIdx]
		sender.dstIndex = dstIf.index
		sender.dstAddr = dstIf.ipv6Dst
		sender.oob = dstIf.ipv6OOB
		skipped, sendErr := r.reflect(&sender, msg, info, dstIf.mtu-48)
		logger.logPacket(ep.ifs[srcIdx].name, dstIf.name, srcAddr, dst6Log, msg, info, &r, debug, skipped, sendErr)
	}
}
