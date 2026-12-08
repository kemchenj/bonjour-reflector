package main

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const logTimeFmt = "2006/01/02 15:04:05.000000"

var (
	dnsTypes   = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 47: "NSEC", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
	dnsClasses = map[uint16]string{1: "IN", 2: "CS", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}
)

type logJob struct {
	ts                       time.Time
	srcIf, dstIf             string
	srcAddr, dstAddr         netip.AddrPort
	removedAAAA, updatedNSEC int
	sendErr                  error
	debug                    bool
	rxLen                    int
	buf                      *[]byte // [rxLen rxDNS][u16+txDNS]...
	isLocalSend              bool
	localSend                localSendAnnouncement
}

type asyncLogger struct {
	out     io.Writer
	jobs    chan logJob
	dropped atomic.Int64
	pool    sync.Pool
	done    chan struct{}
}

func newAsyncLogger(out io.Writer, size int) *asyncLogger {
	l := &asyncLogger{out: out, jobs: make(chan logJob, size), done: make(chan struct{})}
	l.pool.New = func() any { b := make([]byte, 0, 2048); return &b }
	go func() {
		defer close(l.done)
		var outBuf bytes.Buffer
		outBuf.Grow(4096)
		for j := range l.jobs {
			outBuf.Reset()
			if n := l.dropped.Swap(0); n > 0 {
				fmt.Fprintf(&outBuf, "%s    Dropped %d mDNS log lines\n", j.ts.Format(logTimeFmt), n)
			}
			formatLogJob(&outBuf, j)
			if outBuf.Len() > 0 {
				_, _ = l.out.Write(outBuf.Bytes())
			}
			l.recycle(j.buf)
		}
		if n := l.dropped.Swap(0); n > 0 {
			fmt.Fprintf(l.out, "%s    Dropped %d mDNS log lines\n", time.Now().Format(logTimeFmt), n)
		}
	}()
	return l
}

func (l *asyncLogger) close() { close(l.jobs); <-l.done }

func (l *asyncLogger) recycle(bp *[]byte) {
	if bp != nil && cap(*bp) <= 65536 {
		*bp = (*bp)[:0]
		l.pool.Put(bp)
	}
}

func (l *asyncLogger) logPacket(srcIf, dstIf string, srcAddr, dstAddr netip.AddrPort, rx []byte, info dnsInfo, r *dnsReflector, debug, skipped bool, sendErr error) {
	if !debug && sendErr == nil && (skipped || (!info.isResp && u16(rx[4:]) == 0)) {
		return
	}
	bp := l.pool.Get().(*[]byte)
	b, rxLen := (*bp)[:0], 0
	if debug {
		b, rxLen = append(b, rx...), len(rx)
	}
	if sendErr == nil && !skipped {
		for i, start := 0, 0; i < len(r.ends); i++ {
			part := r.buf[start:r.ends[i]]
			b = append(append(b, byte(len(part)>>8), byte(len(part))), part...)
			start = r.ends[i]
		}
	}
	*bp = b
	j := logJob{
		ts: time.Now(), srcIf: srcIf, dstIf: dstIf, srcAddr: srcAddr, dstAddr: dstAddr,
		removedAAAA: info.removedAAAA, updatedNSEC: info.updatedNSEC,
		sendErr: sendErr, debug: debug, rxLen: rxLen, buf: bp,
	}
	l.enqueue(j)
}

func (l *asyncLogger) logLocalSend(srcIf, dstIf string, srcAddr, dstAddr netip.AddrPort, msg localSendAnnouncement, debug bool, sendErr error) {
	l.enqueue(logJob{
		ts: time.Now(), srcIf: srcIf, dstIf: dstIf, srcAddr: srcAddr, dstAddr: dstAddr,
		sendErr: sendErr, debug: debug, isLocalSend: true, localSend: msg,
	})
}

func (l *asyncLogger) enqueue(j logJob) {
	for {
		select {
		case l.jobs <- j:
			return
		default:
			select {
			case old := <-l.jobs:
				l.recycle(old.buf)
				l.dropped.Add(1)
			default:
			}
		}
	}
}

func formatLogJob(out *bytes.Buffer, j logJob) {
	if j.isLocalSend {
		formatLocalSendJob(out, j)
		return
	}
	ts := j.ts.Format(logTimeFmt)
	srcStr := formatAddrPort(j.srcAddr)
	dstStr := ""
	if j.debug {
		dstStr = formatAddrPort(j.dstAddr)
	}
	data := *j.buf
	if j.debug && j.rxLen > 0 {
		formatDNS(out, ts, fmt.Sprintf("%s rx (%s -> %s)", j.srcIf, srcStr, dstStr), true, data[:j.rxLen])
	}
	path := fmt.Sprintf("%s (%s) -> %s", j.srcIf, srcStr, j.dstIf)
	if dstStr != "" {
		path = fmt.Sprintf("%s (%s) -> %s (%s)", j.srcIf, srcStr, j.dstIf, dstStr)
	}
	if j.sendErr != nil {
		fmt.Fprintf(out, "%s    %s    mDNS forwarding error: %v\n", ts, path, j.sendErr)
		return
	}
	if j.debug && (j.removedAAAA > 0 || j.updatedNSEC > 0) {
		fmt.Fprintf(out, "%s    %s    rewrite removed_aaaa=%d updated_nsec=%d\n", ts, path, j.removedAAAA, j.updatedNSEC)
	}
	for off := j.rxLen; off+2 <= len(data); {
		n := int(u16(data[off:]))
		if off += 2; off+n > len(data) {
			break
		}
		formatDNS(out, ts, path, j.debug, data[off:off+n])
		off += n
	}
}

func formatDNS(out *bytes.Buffer, ts, path string, debug bool, msg []byte) {
	if len(msg) < 12 {
		return
	}
	off, qd, isResp := 12, int(u16(msg[4:])), msg[2]&0x80 != 0
	for range qd {
		name, next, ok := formatWireName(msg, off, len(msg))
		if !ok || next+4 > len(msg) {
			return
		}
		if !isResp {
			qtype, qclass := u16(msg[next:]), u16(msg[next+2:])
			fmt.Fprintf(out, "%s    %s    query %s %s", ts, path, dnsLabel(dnsTypes, qtype, "TYPE"), name)
			if debug {
				mode := "QM"
				if qclass&mdnsClassFlagBit != 0 {
					mode = "QU"
				}
				fmt.Fprintf(out, " q=%s class=%s", mode, dnsLabel(dnsClasses, qclass&^mdnsClassFlagBit, "CLASS"))
			}
			out.WriteByte('\n')
		}
		off = next + 4
	}
	if !isResp {
		return
	}
	for range int(u16(msg[6:])) + int(u16(msg[8:])) + int(u16(msg[10:])) {
		name, next, ok := formatWireName(msg, off, len(msg))
		if !ok || next+10 > len(msg) {
			return
		}
		rrType, rrClass := u16(msg[next:]), u16(msg[next+2:])
		ttl := uint32(u16(msg[next+4:]))<<16 | uint32(u16(msg[next+6:]))
		rdata, end := next+10, next+10+int(u16(msg[next+8:]))
		if end > len(msg) {
			return
		}
		off = end
		if val, ok := formatRRValue(msg, rrType, rdata, end); ok {
			kind := "response"
			if ttl == 0 {
				kind = "goodbye"
			}
			fmt.Fprintf(out, "%s    %s    %s %s %s -> %s", ts, path, kind, dnsLabel(dnsTypes, rrType, "TYPE"), name, val)
			if debug {
				fmt.Fprintf(out, " ttl=%d cache_flush=%t class=%s", ttl, rrClass&mdnsClassFlagBit != 0, dnsLabel(dnsClasses, rrClass&^mdnsClassFlagBit, "CLASS"))
			}
			out.WriteByte('\n')
		}
	}
}

func formatRRValue(msg []byte, rrType uint16, rdata, end int) (string, bool) {
	switch rrType {
	case dnsTypeA:
		if end-rdata == 4 {
			return netip.AddrFrom4([4]byte(msg[rdata:end])).String(), true
		}
	case dnsTypeAAAA:
		if end-rdata == 16 {
			return netip.AddrFrom16([16]byte(msg[rdata:end])).String(), true
		}
	case dnsTypePTR:
		name, _, ok := formatWireName(msg, rdata, end)
		return name, ok
	case dnsTypeSRV:
		if end-rdata >= 7 {
			if target, _, ok := formatWireName(msg, rdata+6, end); ok {
				return fmt.Sprintf("%s:%d", target, u16(msg[rdata+4:])), true
			}
		}
	case dnsTypeTXT:
		var keys []string
		for pos := rdata; pos < end; {
			l := int(msg[pos])
			if pos+1+l > end {
				break
			}
			k := msg[pos+1 : pos+1+l]
			if i := bytes.IndexByte(k, '='); i >= 0 {
				k = k[:i]
			}
			if len(k) > 0 {
				var kb strings.Builder
				writeSanitized(&kb, k)
				keys = append(keys, kb.String())
			}
			pos += 1 + l
		}
		if len(keys) == 0 {
			return "keys=0", true
		}
		slices.Sort(keys)
		return "keys=" + strings.Join(keys, ","), true
	}
	return "", false
}

func formatLocalSendJob(out *bytes.Buffer, j logJob) {
	ts := j.ts.Format(logTimeFmt)
	srcStr := formatAddrPortDefault(j.srcAddr, localSendPort)
	path := fmt.Sprintf("%s (%s) -> %s", j.srcIf, srcStr, j.dstIf)
	if j.debug {
		path = fmt.Sprintf("%s (%s) -> %s (%s)", j.srcIf, srcStr, j.dstIf, formatAddrPortDefault(j.dstAddr, localSendPort))
	}
	if j.sendErr != nil {
		fmt.Fprintf(out, "%s    %s    localsend forwarding error: %v\n", ts, path, j.sendErr)
		return
	}
	kind := "response"
	if j.localSend.isAnnounce() {
		kind = "announce"
	}
	var proto strings.Builder
	writeSanitized(&proto, []byte(j.localSend.Protocol))
	fmt.Fprintf(out, "%s    %s    localsend %s %q", ts, path, kind, j.localSend.Alias)
	if proto.Len() > 0 {
		fmt.Fprintf(out, " (%s:%d)", proto.String(), j.localSend.Port)
	} else {
		fmt.Fprintf(out, " (:%d)", j.localSend.Port)
	}
	if j.debug {
		if j.localSend.Version != "" {
			var v strings.Builder
			writeSanitized(&v, []byte(j.localSend.Version))
			fmt.Fprintf(out, " version=%s", v.String())
		}
		if j.localSend.DeviceModel != "" {
			fmt.Fprintf(out, " model=%q", j.localSend.DeviceModel)
		}
		if j.localSend.DeviceType != "" {
			var t strings.Builder
			writeSanitized(&t, []byte(j.localSend.DeviceType))
			fmt.Fprintf(out, " type=%s", t.String())
		}
	}
	out.WriteByte('\n')
}

func formatAddrPort(ap netip.AddrPort) string {
	return formatAddrPortDefault(ap, mdnsPort)
}

func formatAddrPortDefault(ap netip.AddrPort, defaultPort uint16) string {
	addr := ap.Addr().Unmap().WithZone("")
	if ap.Port() == defaultPort {
		return addr.String()
	}
	return netip.AddrPortFrom(addr, ap.Port()).String()
}

func formatWireName(msg []byte, off, limit int) (string, int, bool) {
	end, cur, curLim, jumps := -1, off, limit, 0
	var b strings.Builder
	for cur < curLim {
		c := msg[cur]
		if c == 0 {
			if end < 0 {
				end = cur + 1
			}
			if b.Len() == 0 {
				return ".", end, true
			}
			return b.String(), end, true
		}
		if c&0xc0 == 0 {
			l := int(c)
			if cur+1+l > curLim {
				return "", 0, false
			}
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			writeSanitized(&b, msg[cur+1:cur+1+l])
			cur += 1 + l
			continue
		}
		if c&0xc0 != 0xc0 || cur+2 > curLim || jumps >= 128 {
			return "", 0, false
		}
		if end < 0 {
			end = cur + 2
		}
		ptr := int(c&0x3f)<<8 | int(msg[cur+1])
		if ptr < 12 || ptr >= len(msg) {
			return "", 0, false
		}
		jumps++
		cur, curLim = ptr, len(msg)
	}
	return "", 0, false
}

func writeSanitized(b *strings.Builder, s []byte) {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			fmt.Fprintf(b, `\x%02x`, c)
		} else {
			b.WriteByte(c)
		}
	}
}

func dnsLabel(table map[uint16]string, v uint16, prefix string) string {
	if s, ok := table[v]; ok {
		return s
	}
	return fmt.Sprintf("%s%d", prefix, v)
}
