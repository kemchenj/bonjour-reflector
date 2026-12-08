package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
)

const (
	localSendPort       = 53317
	localSendTTL        = 1
	localSendMaxPayload = 4096
)

var localSendIPv4 = [4]byte{224, 0, 0, 167}

type localSendAnnouncement struct {
	Alias        string
	Version      string
	DeviceModel  string
	DeviceType   string
	Fingerprint  string
	Port         int
	Protocol     string
	Download     bool
	Announcement bool
	Announce     bool
}

func (a localSendAnnouncement) isAnnounce() bool {
	return a.Announce || a.Announcement
}

func parseLocalSendMsg(payload []byte) (localSendAnnouncement, bool) {
	if len(payload) == 0 || len(payload) > localSendMaxPayload {
		return localSendAnnouncement{}, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(payload))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != jsontext.KindBeginObject {
		return localSendAnnouncement{}, false
	}
	var msg localSendAnnouncement
	for dec.PeekKind() != jsontext.KindEndObject {
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != jsontext.KindString {
			return localSendAnnouncement{}, false
		}
		switch keyTok.String() {
		case "alias":
			v, ok := readJSONNullableString(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Alias = v
		case "version":
			v, ok := readJSONNullableString(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Version = v
		case "deviceModel":
			v, ok := readJSONNullableString(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.DeviceModel = v
		case "deviceType":
			v, ok := readJSONNullableString(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.DeviceType = v
		case "fingerprint":
			v, ok := readJSONNullableString(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Fingerprint = v
		case "protocol":
			v, ok := readJSONNullableString(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Protocol = v
		case "port":
			v, ok := readJSONNullablePort(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Port = v
		case "download":
			v, ok := readJSONNullableBool(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Download = v
		case "announcement":
			v, ok := readJSONNullableBool(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Announcement = v
		case "announce":
			v, ok := readJSONNullableBool(dec)
			if !ok {
				return localSendAnnouncement{}, false
			}
			msg.Announce = v
		default:
			if err := dec.SkipValue(); err != nil {
				return localSendAnnouncement{}, false
			}
		}
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != jsontext.KindEndObject {
		return localSendAnnouncement{}, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return localSendAnnouncement{}, false
	}
	if msg.Fingerprint == "" || msg.Port < 1 || msg.Port > 65535 {
		return localSendAnnouncement{}, false
	}
	return msg, true
}

func readJSONNullableString(dec *jsontext.Decoder) (string, bool) {
	tok, err := dec.ReadToken()
	if err != nil {
		return "", false
	}
	switch tok.Kind() {
	case jsontext.KindString:
		return tok.String(), true
	case jsontext.KindNull:
		return "", true
	default:
		return "", false
	}
}

func readJSONNullableBool(dec *jsontext.Decoder) (bool, bool) {
	tok, err := dec.ReadToken()
	if err != nil {
		return false, false
	}
	switch tok.Kind() {
	case jsontext.KindTrue:
		return true, true
	case jsontext.KindFalse, jsontext.KindNull:
		return false, true
	default:
		return false, false
	}
}

func readJSONNullablePort(dec *jsontext.Decoder) (int, bool) {
	tok, err := dec.ReadToken()
	if err != nil {
		return 0, false
	}
	switch tok.Kind() {
	case jsontext.KindNull:
		return 0, true
	case jsontext.KindNumber:
		n, err := tok.Int()
		if err != nil || n < 0 || n > 65535 {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

func shouldReflectLocalSend(ep *mdnsEndpoints, srcIdx, dstIdx int, srcAddr netip.Addr) ([4]byte, bool) {
	addr := srcAddr.Unmap().WithZone("")
	if !addr.Is4() || ep.isLocalIP(addr) {
		return [4]byte{}, false
	}
	if !ep.inIPv4Subnet(srcIdx, addr) || ep.inIPv4Subnet(dstIdx, addr) {
		return [4]byte{}, false
	}
	return addr.As4(), true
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
	putRawIPv4TotalLen(buf[2:4], uint16(totalLen))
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

func openIPv4LocalSendRx(_ context.Context, ep *mdnsEndpoints) (*net.UDPConn, error) {
	snap := ep.local.Load()
	return openBoundUDP(
		syscall.AF_INET,
		&syscall.SockaddrInet4{Port: localSendPort, Addr: localSendIPv4},
		"localsend-rx4",
		setIPv4RxOpts,
		func(fd int) error {
			for i := range 2 {
				if err := joinIPv4Multicast(fd, ep.ifs[i].index, snap.ipv4[i], localSendIPv4); err != nil {
					return fmt.Errorf("join 224.0.0.167 on %s: %w", ep.ifs[i].name, err)
				}
			}
			return nil
		},
	)
}

func openIPv4RawTx(ifIndex int, ifIP [4]byte) (int, error) {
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

func openIPv4LocalSendTxPair(ep *mdnsEndpoints) ([2]int, error) {
	fds := [2]int{-1, -1}
	snap := ep.local.Load()
	for i := range 2 {
		fd, err := openIPv4RawTx(ep.ifs[i].index, snap.ipv4[i])
		if err != nil {
			for j := range i {
				syscall.Close(fds[j])
			}
			return [2]int{-1, -1}, fmt.Errorf("%s: %w", ep.ifs[i].name, err)
		}
		fds[i] = fd
	}
	return fds, nil
}

type rawTxWriter struct {
	ep     *mdnsEndpoints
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
	curIP := w.ep.local.Load().ipv4[dstIdx]
	if w.fds[dstIdx] >= 0 && w.txIPv4[dstIdx] == curIP {
		return w.fds[dstIdx], nil
	}
	if w.fds[dstIdx] >= 0 {
		syscall.Close(w.fds[dstIdx])
		w.fds[dstIdx] = -1
	}
	fd, err := openIPv4RawTx(w.ep.ifs[dstIdx].index, curIP)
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

func serveLocalSend(ctx context.Context, rx *net.UDPConn, txFDs [2]int, ep *mdnsEndpoints, debug bool, logger *asyncLogger) error {
	dstAddr := netip.AddrPortFrom(netip.AddrFrom4(localSendIPv4), localSendPort)
	rxBuf, oobBuf := make([]byte, 65536), make([]byte, 128)
	txBuf := make([]byte, 0, 1500)
	snap := ep.local.Load()
	sender := rawTxWriter{
		ep:     ep,
		fds:    txFDs,
		txIPv4: snap.ipv4,
		dst:    syscall.SockaddrInet4{Addr: localSendIPv4},
	}
	defer sender.closeAll()

	for {
		n, oobn, flags, srcAddr, err := rx.ReadMsgUDPAddrPort(rxBuf, oobBuf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("localsend ipv4 read: %w", err)
		}
		if n == 0 || flags&syscall.MSG_TRUNC != 0 {
			continue
		}
		inIf, dstIP, ok := parseIPv4PktInfo(oobBuf[:oobn])
		if !ok || dstIP != localSendIPv4 {
			continue
		}
		srcIdx, dstIdx, ok := ep.peerFor(inIf)
		if !ok {
			continue
		}
		srcIP, ok := shouldReflectLocalSend(ep, srcIdx, dstIdx, srcAddr.Addr())
		if !ok {
			continue
		}
		payload := rxBuf[:n]
		dstIf := &ep.ifs[dstIdx]
		if len(payload) > dstIf.mtu-28 {
			continue
		}
		msg, ok := parseLocalSendMsg(payload)
		if !ok {
			continue
		}
		pkt, ok := buildRawIPv4UDPPacket(txBuf, srcIP, srcAddr.Port(), localSendIPv4, localSendPort, localSendTTL, payload)
		if !ok {
			continue
		}
		txBuf = pkt
		sendErr := sender.send(dstIdx, pkt)
		if sendErr != nil {
			_ = ep.refresh()
		}
		logger.logLocalSend(ep.ifs[srcIdx].name, dstIf.name, srcAddr, dstAddr, msg, debug, sendErr)
	}
}
