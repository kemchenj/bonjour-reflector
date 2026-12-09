package protocol

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kemchenj/bonjour-reflector/internal"
)

var (
	dnsTypes   = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 47: "NSEC", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
	dnsClasses = map[uint16]string{1: "IN", 2: "CS", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}
)

func logMDNSPacket(l *internal.AsyncLogger, srcIf, dstIf string, srcAddr, dstAddr netip.AddrPort, rx []byte, info dnsInfo, r *dnsReflector, debug, skipped bool, sendErr error) {
	if !debug && sendErr == nil && (skipped || (!info.isResp && u16(rx[4:]) == 0)) {
		return
	}
	bp := l.GetBuf()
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
	removedAAAA, updatedNSEC := info.removedAAAA, info.updatedNSEC
	l.Enqueue(internal.LogJob{
		TS:  time.Now(),
		Buf: bp,
		Format: func(out *bytes.Buffer, ts string, data []byte) {
			formatMDNSJob(out, ts, srcIf, dstIf, srcAddr, dstAddr, removedAAAA, updatedNSEC, sendErr, debug, rxLen, data)
		},
	})
}

func formatMDNSJob(out *bytes.Buffer, ts, srcIf, dstIf string, srcAddr, dstAddr netip.AddrPort, removedAAAA, updatedNSEC int, sendErr error, debug bool, rxLen int, data []byte) {
	srcStr := internal.FormatAddrPort(srcAddr, mdnsPort)
	dstStr := ""
	if debug {
		dstStr = internal.FormatAddrPort(dstAddr, mdnsPort)
	}
	if debug && rxLen > 0 {
		formatDNS(out, ts, fmt.Sprintf("%s rx (%s -> %s)", srcIf, srcStr, dstStr), true, data[:rxLen])
	}
	path := fmt.Sprintf("%s (%s) -> %s", srcIf, srcStr, dstIf)
	if dstStr != "" {
		path = fmt.Sprintf("%s (%s) -> %s (%s)", srcIf, srcStr, dstIf, dstStr)
	}
	if sendErr != nil {
		fmt.Fprintf(out, "%s    %s    mDNS forwarding error: %v\n", ts, path, sendErr)
		return
	}
	if debug && (removedAAAA > 0 || updatedNSEC > 0) {
		fmt.Fprintf(out, "%s    %s    rewrite removed_aaaa=%d updated_nsec=%d\n", ts, path, removedAAAA, updatedNSEC)
	}
	for off := rxLen; off+2 <= len(data); {
		n := int(u16(data[off:]))
		if off += 2; off+n > len(data) {
			break
		}
		formatDNS(out, ts, path, debug, data[off:off+n])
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
				internal.WriteSanitized(&kb, k)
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
			internal.WriteSanitized(&b, msg[cur+1:cur+1+l])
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

func dnsLabel(table map[uint16]string, v uint16, prefix string) string {
	if s, ok := table[v]; ok {
		return s
	}
	return fmt.Sprintf("%s%d", prefix, v)
}
