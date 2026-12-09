package protocol

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/kemchenj/bonjour-reflector/internal"
)

type mdnsProtocol struct{}

func NewMDNS() Protocol { return mdnsProtocol{} }

func (mdnsProtocol) Name() string { return "mdns" }

func (mdnsProtocol) Open(ctx context.Context, rt Runtime) (Runner, error) {
	ep := rt.Endpoints
	rx4, err := internal.OpenIPv4MulticastRx(ep, mdnsIPv4, mdnsPort, "mdns-rx4")
	if err != nil {
		return nil, fmt.Errorf("IPv4 RX socket: %w", err)
	}
	tx4, err := openIPv4MDNSTxPair(ctx, ep)
	if err != nil {
		rx4.Close()
		return nil, fmt.Errorf("IPv4 TX sockets: %w", err)
	}
	rx6, err6 := internal.OpenIPv6MulticastRx(ep, mdnsIPv6, mdnsPort, "mdns-rx6")
	var tx6 [2]*net.UDPConn
	if err6 == nil {
		tx6, err6 = openIPv6MDNSTxPair(ctx, ep)
		if err6 != nil {
			rx6.Close()
			rx6 = nil
		}
	}
	if err6 != nil {
		log.Printf("IPv6 mDNS disabled: %v", err6)
	}
	if rt.Debug {
		log.Printf("mdns debug ipv4=%v ipv6=%v %s(idx=%d,mtu=%d) <-> %s(idx=%d,mtu=%d)",
			true, rx6 != nil,
			ep.Ifs[0].Name, ep.Ifs[0].Index, ep.Ifs[0].MTU,
			ep.Ifs[1].Name, ep.Ifs[1].Index, ep.Ifs[1].MTU)
	}
	log.Printf("reflecting mDNS: %s <-> %s", ep.Ifs[0].Name, ep.Ifs[1].Name)

	return &mdnsRunner{
		rt:  rt,
		rx4: rx4,
		tx4: tx4,
		rx6: rx6,
		tx6: tx6,
	}, nil
}

type mdnsRunner struct {
	rt        Runtime
	rx4       *net.UDPConn
	tx4       [2]*net.UDPConn
	rx6       *net.UDPConn
	tx6       [2]*net.UDPConn
	closeOnce sync.Once
}

func (r *mdnsRunner) Close() {
	r.closeOnce.Do(func() {
		if r.rx4 != nil {
			r.rx4.Close()
		}
		if r.rx6 != nil {
			r.rx6.Close()
		}
	})
}

func (r *mdnsRunner) Run(ctx context.Context) error {
	if r.rx6 == nil {
		return serveMDNSIPv4(ctx, r.rx4, r.tx4, r.rt.Endpoints, r.rt.Debug, r.rt.Logger)
	}

	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := serveMDNSIPv4(subCtx, r.rx4, r.tx4, r.rt.Endpoints, r.rt.Debug, r.rt.Logger); err != nil {
			errCh <- err
			cancel()
			r.Close()
		}
	}()
	go func() {
		defer wg.Done()
		if err := serveMDNSIPv6(subCtx, r.rx6, r.tx6, r.rt.Endpoints, r.rt.Debug, r.rt.Logger); err != nil {
			errCh <- err
			cancel()
			r.Close()
		}
	}()
	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

func openIPv4MDNSTxPair(ctx context.Context, ep *internal.Endpoints) ([2]*net.UDPConn, error) {
	var tx [2]*net.UDPConn
	snap := ep.Local.Load()
	for i := range 2 {
		c, err := internal.DialIPv4MulticastTx(ctx, ep.Ifs[i].Index, snap.IPv4[i], mdnsIPv4, mdnsPort, 255)
		if err != nil {
			for j := range i {
				tx[j].Close()
			}
			return [2]*net.UDPConn{}, fmt.Errorf("%s: %w", ep.Ifs[i].Name, err)
		}
		tx[i] = c
	}
	return tx, nil
}

func openIPv6MDNSTxPair(ctx context.Context, ep *internal.Endpoints) ([2]*net.UDPConn, error) {
	var tx [2]*net.UDPConn
	for i := range 2 {
		c, err := internal.DialIPv6MulticastTx(ctx, ep.Ifs[i].Index, ep.Ifs[i].Name, mdnsIPv6, mdnsPort, 255)
		if err != nil {
			for j := range i {
				tx[j].Close()
			}
			return [2]*net.UDPConn{}, fmt.Errorf("%s: %w", ep.Ifs[i].Name, err)
		}
		tx[i] = c
	}
	return tx, nil
}

type mdnsConnWriter struct {
	ctx    context.Context
	ep     *internal.Endpoints
	isIPv6 bool
	tx     [2]*net.UDPConn
	txIPv4 [2][4]byte
	dstIdx int
}

func (w *mdnsConnWriter) closeAll() {
	for i := range 2 {
		if w.tx[i] != nil {
			w.tx[i].Close()
			w.tx[i] = nil
		}
	}
}

func (w *mdnsConnWriter) ensureConn() (*net.UDPConn, error) {
	i := w.dstIdx
	if !w.isIPv6 {
		curIP := w.ep.Local.Load().IPv4[i]
		if w.tx[i] != nil && w.txIPv4[i] == curIP {
			return w.tx[i], nil
		}
		if w.tx[i] != nil {
			w.tx[i].Close()
			w.tx[i] = nil
		}
		c, err := internal.DialIPv4MulticastTx(w.ctx, w.ep.Ifs[i].Index, curIP, mdnsIPv4, mdnsPort, 255)
		if err != nil {
			return nil, err
		}
		w.tx[i], w.txIPv4[i] = c, curIP
		return c, nil
	}
	if w.tx[i] != nil {
		return w.tx[i], nil
	}
	c, err := internal.DialIPv6MulticastTx(w.ctx, w.ep.Ifs[i].Index, w.ep.Ifs[i].Name, mdnsIPv6, mdnsPort, 255)
	if err != nil {
		return nil, err
	}
	w.tx[i] = c
	return c, nil
}

func (w *mdnsConnWriter) WriteDatagram(payload []byte) error {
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

func serveMDNSIPv4(ctx context.Context, rx *net.UDPConn, tx [2]*net.UDPConn, ep *internal.Endpoints, debug bool, logger *internal.AsyncLogger) error {
	dst4 := netip.AddrPortFrom(netip.AddrFrom4(mdnsIPv4), mdnsPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	var r dnsReflector
	snap := ep.Local.Load()
	sender := mdnsConnWriter{ctx: ctx, ep: ep, tx: tx, txIPv4: snap.IPv4}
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
		inIf, dstIP, ok := internal.ParseIPv4PktInfo(oobBuf[:oobn])
		if !ok || dstIP != mdnsIPv4 {
			continue
		}
		srcIdx, dstIdx, ok := ep.PeerFor(inIf)
		if !ok || ep.IsLocalIP(srcAddr.Addr()) {
			continue
		}
		msg := rxBuf[:n]
		info, ok := scanDNS(msg)
		if !ok {
			continue
		}
		dstIf := &ep.Ifs[dstIdx]
		sender.dstIdx = dstIdx
		skipped, sendErr := r.reflect(&sender, msg, info, dstIf.MTU-28)
		if sendErr != nil {
			_ = ep.Refresh()
		}
		logMDNSPacket(logger, ep.Ifs[srcIdx].Name, dstIf.Name, srcAddr, dst4, msg, info, &r, debug, skipped, sendErr)
	}
}

func serveMDNSIPv6(ctx context.Context, rx *net.UDPConn, tx [2]*net.UDPConn, ep *internal.Endpoints, debug bool, logger *internal.AsyncLogger) error {
	dst6Log := netip.AddrPortFrom(netip.AddrFrom16(mdnsIPv6), mdnsPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	var r dnsReflector
	sender := mdnsConnWriter{ctx: ctx, ep: ep, isIPv6: true, tx: tx}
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
		inIf, dstIP, ok := internal.ParseIPv6PktInfo(oobBuf[:oobn])
		if !ok || dstIP != mdnsIPv6 {
			continue
		}
		srcIdx, dstIdx, ok := ep.PeerFor(inIf)
		if !ok || ep.IsLocalIP(srcAddr.Addr()) {
			continue
		}
		msg := rxBuf[:n]
		info, ok := scanDNS(msg)
		if !ok {
			continue
		}
		dstIf := &ep.Ifs[dstIdx]
		sender.dstIdx = dstIdx
		skipped, sendErr := r.reflect(&sender, msg, info, dstIf.MTU-48)
		if sendErr != nil {
			_ = ep.Refresh()
		}
		logMDNSPacket(logger, ep.Ifs[srcIdx].Name, dstIf.Name, srcAddr, dst6Log, msg, info, &r, debug, skipped, sendErr)
	}
}
