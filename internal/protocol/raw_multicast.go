package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/kemchenj/bonjour-reflector/internal"
)

// rawMulticastSpec is a reusable Protocol implementation for homogeneous IPv4
// multicast discovery protocols that receive on a standard UDP multicast socket
// and re-emit via an IP_HDRINCL raw socket preserving the original sender IP/port.
type rawMulticastSpec struct {
	name     string
	label    string
	group    [4]byte
	port     uint16
	ttl      byte
	validate func(payload []byte, debug bool) (summary string, ok bool)
}

func (s rawMulticastSpec) Name() string { return s.name }

func (s rawMulticastSpec) Open(_ context.Context, rt Runtime) (Runner, error) {
	rx, err := internal.OpenIPv4MulticastRx(rt.Endpoints, s.group, s.port, s.name+"-rx4")
	if err != nil {
		return nil, fmt.Errorf("RX socket: %w", err)
	}
	txFDs, err := internal.OpenIPv4RawTxPair(rt.Endpoints)
	if err != nil {
		rx.Close()
		return nil, fmt.Errorf("TX sockets: %w", err)
	}
	log.Printf("reflecting %s (%s:%d): %s <-> %s",
		s.label, netip.AddrFrom4(s.group), s.port,
		rt.Endpoints.Ifs[0].Name, rt.Endpoints.Ifs[1].Name)
	return &rawMulticastRunner{
		spec:  s,
		rt:    rt,
		rx:    rx,
		txFDs: txFDs,
	}, nil
}

type rawMulticastRunner struct {
	spec      rawMulticastSpec
	rt        Runtime
	rx        *net.UDPConn
	txFDs     [2]int
	closeOnce sync.Once
}

func (r *rawMulticastRunner) Close() {
	r.closeOnce.Do(func() {
		if r.rx != nil {
			r.rx.Close()
		}
	})
}

func (r *rawMulticastRunner) Run(ctx context.Context) error {
	ep := r.rt.Endpoints
	dstAddr := netip.AddrPortFrom(netip.AddrFrom4(r.spec.group), r.spec.port)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	txBuf := make([]byte, 0, 1500)
	snap := ep.Local.Load()
	sender := rawTxWriter{
		ep:     ep,
		fds:    r.txFDs,
		txIPv4: snap.IPv4,
		dst:    syscall.SockaddrInet4{Addr: r.spec.group},
	}
	defer sender.closeAll()

	for {
		n, oobn, flags, srcAddr, err := r.rx.ReadMsgUDPAddrPort(rxBuf, oobBuf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("%s ipv4 read: %w", r.spec.name, err)
		}
		if n == 0 || flags&syscall.MSG_TRUNC != 0 {
			continue
		}
		inIf, dstIP, ok := internal.ParseIPv4PktInfo(oobBuf[:oobn])
		if !ok || dstIP != r.spec.group {
			continue
		}
		srcIdx, dstIdx, ok := ep.PeerFor(inIf)
		if !ok {
			continue
		}
		srcIP, ok := ep.ShouldReflectSourceIPv4(srcIdx, dstIdx, srcAddr.Addr())
		if !ok {
			continue
		}
		payload := rxBuf[:n]
		dstIf := &ep.Ifs[dstIdx]
		if len(payload) > dstIf.MTU-28 {
			continue
		}
		var summary string
		if r.spec.validate != nil {
			var valid bool
			summary, valid = r.spec.validate(payload, r.rt.Debug)
			if !valid {
				continue
			}
		} else {
			summary = fmt.Sprintf("%d bytes", len(payload))
		}
		pkt, ok := buildRawIPv4UDPPacket(txBuf, srcIP, srcAddr.Port(), r.spec.group, r.spec.port, r.spec.ttl, payload)
		if !ok {
			continue
		}
		txBuf = pkt
		sendErr := sender.send(dstIdx, pkt)
		if sendErr != nil {
			_ = ep.Refresh()
		}
		r.rt.Logger.LogRelay(r.spec.name, ep.Ifs[srcIdx].Name, dstIf.Name, srcAddr, dstAddr, r.spec.port, summary, r.rt.Debug, sendErr)
	}
}

type rawTxWriter struct {
	ep     *internal.Endpoints
	fds    [2]int
	txIPv4 [2][4]byte
	dst    syscall.SockaddrInet4
}

func (w *rawTxWriter) closeAll() {
	for i := range 2 {
		if w.fds[i] >= 0 {
			syscall.Close(w.fds[i])
			w.fds[i] = -1
		}
	}
}

func (w *rawTxWriter) ensureFD(dstIdx int) (int, error) {
	curIP := w.ep.Local.Load().IPv4[dstIdx]
	if w.fds[dstIdx] >= 0 && w.txIPv4[dstIdx] == curIP {
		return w.fds[dstIdx], nil
	}
	if w.fds[dstIdx] >= 0 {
		syscall.Close(w.fds[dstIdx])
		w.fds[dstIdx] = -1
	}
	fd, err := internal.OpenIPv4RawTx(w.ep.Ifs[dstIdx].Index, curIP)
	if err != nil {
		return -1, err
	}
	w.fds[dstIdx], w.txIPv4[dstIdx] = fd, curIP
	return fd, nil
}

func (w *rawTxWriter) send(dstIdx int, pkt []byte) error {
	fd, err := w.ensureFD(dstIdx)
	if err != nil {
		return err
	}
	for {
		err = syscall.Sendto(fd, pkt, 0, &w.dst)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		syscall.Close(fd)
		w.fds[dstIdx] = -1
		return err
	}
	return nil
}

func ipv4UDPChecksum(srcIP, dstIP [4]byte, udpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(syscall.IPPROTO_UDP)
	sum += uint32(len(udpSeg))

	n := len(udpSeg)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(udpSeg[i])<<8 | uint32(udpSeg[i+1])
	}
	if n&1 != 0 {
		sum += uint32(udpSeg[n-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}

// buildRawIPv4UDPPacket writes an IPv4 + UDP packet with the given source IP/port
// and destination IP/port into buf (reusing its backing array when large enough).
// The IPv4 total length field uses the host platform's raw-socket convention.
func buildRawIPv4UDPPacket(buf []byte, srcIP [4]byte, srcPort uint16, dstIP [4]byte, dstPort uint16, ttl byte, payload []byte) ([]byte, bool) {
	totalLen := 20 + 8 + len(payload)
	if totalLen > 0xffff {
		return nil, false
	}
	if cap(buf) < totalLen {
		buf = make([]byte, totalLen)
	} else {
		buf = buf[:totalLen]
	}

	// IPv4 header (20 bytes). Identification and checksum are left 0 for the kernel.
	buf[0] = 0x45
	buf[1] = 0
	internal.PutRawIPv4TotalLen(buf[2:4], uint16(totalLen))
	buf[4], buf[5] = 0, 0
	buf[6], buf[7] = 0, 0
	buf[8] = ttl
	buf[9] = syscall.IPPROTO_UDP
	buf[10], buf[11] = 0, 0
	copy(buf[12:16], srcIP[:])
	copy(buf[16:20], dstIP[:])

	// UDP header (8 bytes) + payload.
	udpLen := uint16(8 + len(payload))
	binary.BigEndian.PutUint16(buf[20:22], srcPort)
	binary.BigEndian.PutUint16(buf[22:24], dstPort)
	binary.BigEndian.PutUint16(buf[24:26], udpLen)
	buf[26], buf[27] = 0, 0
	copy(buf[28:], payload)
	binary.BigEndian.PutUint16(buf[26:28], ipv4UDPChecksum(srcIP, dstIP, buf[20:totalLen]))

	return buf, true
}
