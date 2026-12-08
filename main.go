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
	localSend := flag.Bool("localsend", false, "Also reflect LocalSend IPv4 multicast discovery (224.0.0.167:53317); requires root or CAP_NET_RAW")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-debug] [-mdns-debug] [-localsend] <ifaceA> <ifaceB>\n", os.Args[0])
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

	rx4, err := openIPv4MDNSRx(ctx, ep)
	if err != nil {
		log.Fatalf("Could not open IPv4 mDNS socket: %v", err)
	}
	tx4, err := openIPv4TxPair(ctx, ep)
	if err != nil {
		rx4.Close()
		log.Fatalf("Could not open IPv4 mDNS TX sockets: %v", err)
	}
	rx6, err6 := openIPv6MDNSRx(ctx, ep)
	var tx6 [2]*net.UDPConn
	if err6 == nil {
		tx6, err6 = openIPv6TxPair(ctx, ep)
		if err6 != nil {
			rx6.Close()
			rx6 = nil
		}
	}
	if err6 != nil {
		log.Printf("IPv6 mDNS disabled: %v", err6)
	}

	var rxLS *net.UDPConn
	txLS := [2]int{-1, -1}
	if *localSend {
		rxLS, err = openIPv4LocalSendRx(ctx, ep)
		if err != nil {
			rx4.Close()
			if rx6 != nil {
				rx6.Close()
			}
			log.Fatalf("Could not open LocalSend RX socket: %v", err)
		}
		txLS, err = openIPv4LocalSendTxPair(ep)
		if err != nil {
			rxLS.Close()
			rx4.Close()
			if rx6 != nil {
				rx6.Close()
			}
			log.Fatalf("Could not open LocalSend TX sockets: %v", err)
		}
	}

	if *mdnsDebug {
		log.Printf("mdns debug ipv4=%v ipv6=%v localsend=%v %s(idx=%d,mtu=%d) <-> %s(idx=%d,mtu=%d)",
			true, rx6 != nil, *localSend,
			ep.ifs[0].name, ep.ifs[0].index, ep.ifs[0].mtu,
			ep.ifs[1].name, ep.ifs[1].index, ep.ifs[1].mtu)
	}
	log.Printf("reflecting mDNS: %s <-> %s", ep.ifs[0].name, ep.ifs[1].name)
	if *localSend {
		log.Printf("reflecting LocalSend (224.0.0.167:%d): %s <-> %s", localSendPort, ep.ifs[0].name, ep.ifs[1].name)
	}

	logger := newAsyncLogger(os.Stderr, 1024)
	go refreshLoop(ctx, ep)

	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := serveIPv4(ctx, rx4, tx4, ep, *mdnsDebug, logger); err != nil {
			errCh <- err
			stop()
		}
	}()
	if rx6 != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serveIPv6(ctx, rx6, tx6, ep, *mdnsDebug, logger); err != nil {
				errCh <- err
				stop()
			}
		}()
	}
	if rxLS != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serveLocalSend(ctx, rxLS, txLS, ep, *mdnsDebug, logger); err != nil {
				errCh <- err
				stop()
			}
		}()
	}

	<-ctx.Done()
	rx4.Close()
	if rx6 != nil {
		rx6.Close()
	}
	if rxLS != nil {
		rxLS.Close()
	}
	wg.Wait()
	logger.close()

	select {
	case err := <-errCh:
		log.Fatal(err)
	default:
	}
}

func openIPv4TxPair(ctx context.Context, ep *mdnsEndpoints) ([2]*net.UDPConn, error) {
	var tx [2]*net.UDPConn
	snap := ep.local.Load()
	for i := range 2 {
		c, err := dialIPv4MDNSTx(ctx, ep.ifs[i].index, snap.ipv4[i])
		if err != nil {
			for j := range i {
				tx[j].Close()
			}
			return [2]*net.UDPConn{}, fmt.Errorf("%s: %w", ep.ifs[i].name, err)
		}
		tx[i] = c
	}
	return tx, nil
}

func openIPv6TxPair(ctx context.Context, ep *mdnsEndpoints) ([2]*net.UDPConn, error) {
	var tx [2]*net.UDPConn
	for i := range 2 {
		c, err := dialIPv6MDNSTx(ctx, ep.ifs[i].index, ep.ifs[i].name)
		if err != nil {
			for j := range i {
				tx[j].Close()
			}
			return [2]*net.UDPConn{}, fmt.Errorf("%s: %w", ep.ifs[i].name, err)
		}
		tx[i] = c
	}
	return tx, nil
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

type connWriter struct {
	ctx    context.Context
	ep     *mdnsEndpoints
	isIPv6 bool
	tx     [2]*net.UDPConn
	txIPv4 [2][4]byte
	dstIdx int
}

func (w *connWriter) closeAll() {
	for i := range 2 {
		if w.tx[i] != nil {
			w.tx[i].Close()
			w.tx[i] = nil
		}
	}
}

func (w *connWriter) ensureConn() (*net.UDPConn, error) {
	i := w.dstIdx
	if !w.isIPv6 {
		curIP := w.ep.local.Load().ipv4[i]
		if w.tx[i] != nil && w.txIPv4[i] == curIP {
			return w.tx[i], nil
		}
		if w.tx[i] != nil {
			w.tx[i].Close()
			w.tx[i] = nil
		}
		c, err := dialIPv4MDNSTx(w.ctx, w.ep.ifs[i].index, curIP)
		if err != nil {
			return nil, err
		}
		w.tx[i], w.txIPv4[i] = c, curIP
		return c, nil
	}
	if w.tx[i] != nil {
		return w.tx[i], nil
	}
	c, err := dialIPv6MDNSTx(w.ctx, w.ep.ifs[i].index, w.ep.ifs[i].name)
	if err != nil {
		return nil, err
	}
	w.tx[i] = c
	return c, nil
}

func (w *connWriter) WriteDatagram(payload []byte) error {
	c, err := w.ensureConn()
	if err != nil {
		return err
	}
	if _, err = c.Write(payload); err != nil {
		c.Close()
		w.tx[w.dstIdx] = nil
		return err
	}
	return nil
}

func serveIPv4(ctx context.Context, rx *net.UDPConn, tx [2]*net.UDPConn, ep *mdnsEndpoints, debug bool, logger *asyncLogger) error {
	dst4 := netip.AddrPortFrom(netip.AddrFrom4(mdnsIPv4), mdnsPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	var r dnsReflector
	snap := ep.local.Load()
	sender := connWriter{ctx: ctx, ep: ep, tx: tx, txIPv4: snap.ipv4}
	defer sender.closeAll()

	for {
		n, oobn, flags, srcAddr, err := rx.ReadMsgUDPAddrPort(rxBuf, oobBuf)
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
		sender.dstIdx = dstIdx
		skipped, sendErr := r.reflect(&sender, msg, info, dstIf.mtu-28)
		if sendErr != nil {
			_ = ep.refresh()
		}
		logger.logPacket(ep.ifs[srcIdx].name, dstIf.name, srcAddr, dst4, msg, info, &r, debug, skipped, sendErr)
	}
}

func serveIPv6(ctx context.Context, rx *net.UDPConn, tx [2]*net.UDPConn, ep *mdnsEndpoints, debug bool, logger *asyncLogger) error {
	dst6Log := netip.AddrPortFrom(netip.AddrFrom16(mdnsIPv6), mdnsPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	var r dnsReflector
	sender := connWriter{ctx: ctx, ep: ep, isIPv6: true, tx: tx}
	defer sender.closeAll()

	for {
		n, oobn, flags, srcAddr, err := rx.ReadMsgUDPAddrPort(rxBuf, oobBuf)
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
		sender.dstIdx = dstIdx
		skipped, sendErr := r.reflect(&sender, msg, info, dstIf.mtu-48)
		if sendErr != nil {
			_ = ep.refresh()
		}
		logger.logPacket(ep.ifs[srcIdx].name, dstIf.name, srcAddr, dst6Log, msg, info, &r, debug, skipped, sendErr)
	}
}
