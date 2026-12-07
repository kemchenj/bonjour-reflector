package main

import (
	"encoding/binary"
	"fmt"
)

const (
	mdnsPort         = 5353
	mdnsClassFlagBit = 0x8000
	dnsTypeA         = 1
	dnsTypePTR       = 12
	dnsTypeTXT       = 16
	dnsTypeAAAA      = 28
	dnsTypeSRV       = 33
	dnsTypeOPT       = 41
	dnsTypeNSEC      = 47
)

var (
	mdnsIPv4 = [4]byte{224, 0, 0, 251}
	mdnsIPv6 = [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb}
)

type datagramWriter interface {
	WriteDatagram([]byte) error
}

type dnsInfo struct {
	secOff                   [4]int
	isResp, hasQU            bool
	removedAAAA, updatedNSEC int
	keptNonOPT               int
}

type srcMapSlot struct {
	gen            uint32
	srcOff, dstOff uint16
}

type dnsReflector struct {
	buf    []byte
	ends   []int
	srcMap [512]srcMapSlot
	gen    uint32
}

func u16(b []byte) uint16       { return binary.BigEndian.Uint16(b) }
func putU16(b []byte, v uint16) { binary.BigEndian.PutUint16(b, v) }

// rrNameLayout returns (prefixBytes, domainNameCount, trailerBytes) for RR types
// whose RDATA may carry compressed domain names (RFC 1035, RFC 3597, RFC 6762 §18.14).
func rrNameLayout(t uint16) (int, int, int) {
	switch t {
	case 2, 3, 4, 5, 7, 8, 9, dnsTypePTR:
		return 0, 1, 0
	case 6: // SOA
		return 0, 2, 20
	case 14, 17: // MINFO, RP
		return 0, 2, 0
	case 15, 18, 21, 36: // MX, AFSDB, RT, KX
		return 2, 1, 0
	case 26: // PX
		return 2, 2, 0
	case dnsTypeSRV:
		return 6, 1, 0
	}
	return 0, 0, 0
}

func scanDNS(msg []byte) (dnsInfo, bool) {
	if len(msg) < 12 {
		return dnsInfo{}, false
	}
	info := dnsInfo{isResp: msg[2]&0x80 != 0}
	off := 12
	var valid64 uint64
	for sec := range 4 {
		info.secOff[sec] = off
		for range int(u16(msg[4+2*sec:])) {
			next, ok := skipDNSName(msg, off, len(msg), &valid64)
			if !ok {
				return dnsInfo{}, false
			}
			if sec == 0 {
				if next+4 > len(msg) {
					return dnsInfo{}, false
				}
				if !info.isResp && msg[next+2]&0x80 != 0 {
					info.hasQU = true
				}
				info.keptNonOPT++
				off = next + 4
				continue
			}
			if next+10 > len(msg) {
				return dnsInfo{}, false
			}
			rrType, rdata := u16(msg[next:]), next+10
			end := rdata + int(u16(msg[next+8:]))
			if end > len(msg) {
				return dnsInfo{}, false
			}
			switch rrType {
			case dnsTypeA, dnsTypeTXT:
				info.keptNonOPT++
			case dnsTypeOPT:
			case dnsTypeAAAA:
				info.removedAAAA++
			case dnsTypeNSEC:
				bmOff, ok := skipDNSName(msg, rdata, end, &valid64)
				if !ok {
					return dnsInfo{}, false
				}
				_, hadAAAA, ok := processNSECBitmap(msg[bmOff:end], nil, false)
				if !ok {
					return dnsInfo{}, false
				}
				if hadAAAA {
					info.updatedNSEC++
				}
				info.keptNonOPT++
			default:
				if prefix, names, tail := rrNameLayout(rrType); names > 0 {
					pos := rdata + prefix
					if pos > end {
						return dnsInfo{}, false
					}
					for range names {
						if pos, ok = skipDNSName(msg, pos, end, &valid64); !ok {
							return dnsInfo{}, false
						}
					}
					if pos+tail != end {
						return dnsInfo{}, false
					}
				}
				info.keptNonOPT++
			}
			off = end
		}
	}
	return info, true
}

func skipDNSName(msg []byte, off, limit int, valid64 *uint64) (int, bool) {
	end, cur, curLim, jumps, wLen := -1, off, limit, 0, 0
	var seen uint64
	for cur < curLim {
		b := msg[cur]
		if b == 0 {
			if end < 0 {
				end = cur + 1
			}
			if wLen >= 255 {
				return 0, false
			}
			if valid64 != nil && wLen < 128 {
				*valid64 |= seen
			}
			return end, true
		}
		if b&0xc0 == 0 {
			l := int(b) + 1
			if cur+l > curLim || wLen+l >= 255 {
				return 0, false
			}
			if d := uint(cur - 12); d < 64 {
				seen |= 1 << d
			}
			wLen, cur = wLen+l, cur+l
			continue
		}
		if b&0xc0 != 0xc0 || cur+2 > curLim {
			return 0, false
		}
		if end < 0 {
			end = cur + 2
		}
		ptr := int(b&0x3f)<<8 | int(msg[cur+1])
		if valid64 != nil && wLen < 127 {
			if d := uint(ptr - 12); d < 64 && (*valid64)&(1<<d) != 0 {
				return end, true
			}
		}
		if ptr < 12 || ptr >= len(msg) || jumps >= 128 {
			return 0, false
		}
		jumps++
		cur, curLim = ptr, len(msg)
	}
	return 0, false
}

// inlineNameEnd returns the offset immediately after an already-validated DNS name.
func inlineNameEnd(src []byte, off int) int {
	for src[off] != 0 && src[off]&0xc0 == 0 {
		off += int(src[off]) + 1
	}
	if src[off] == 0 {
		return off + 1
	}
	return off + 2
}

func processNSECBitmap(src, dst []byte, write bool) (out []byte, hadAAAA, ok bool) {
	out, prevWin := dst, -1
	for off := 0; off < len(src); {
		if off+2 > len(src) {
			return nil, false, false
		}
		win, n := int(src[off]), int(src[off+1])
		if n == 0 || n > 32 || win <= prevWin || off+2+n > len(src) {
			return nil, false, false
		}
		prevWin, off = win, off+2+n
		bm := src[off-n : off]
		if win == 0 && n >= 4 && bm[3]&0x08 != 0 {
			hadAAAA = true
			if write {
				var tmp [32]byte
				copy(tmp[:n], bm)
				tmp[3] &^= 0x08
				for n > 0 && tmp[n-1] == 0 {
					n--
				}
				if n > 0 {
					out = append(append(out, 0, byte(n)), tmp[:n]...)
				}
			}
			continue
		}
		if write {
			out = append(append(out, byte(win), byte(n)), bm...)
		}
	}
	return out, hadAAAA, true
}

func (r *dnsReflector) reflect(out datagramWriter, msg []byte, info dnsInfo, maxDNSLen int) (skipped bool, err error) {
	if maxDNSLen > 65507 {
		maxDNSLen = 65507
	}
	if info.removedAAAA > 0 && info.keptNonOPT == 0 && info.isResp {
		return true, nil
	}
	r.buf, r.ends = r.buf[:0], r.ends[:0]
	if info.removedAAAA == 0 && info.updatedNSEC == 0 && len(msg) <= maxDNSLen {
		r.buf = append(r.buf, msg...)
		if info.hasQU {
			for off, qd := 12, int(u16(r.buf[4:])); qd > 0; qd-- {
				next := inlineNameEnd(r.buf, off)
				r.buf[next+2] &^= 0x80
				off = next + 4
			}
		}
		r.ends = append(r.ends, len(r.buf))
		if err := out.WriteDatagram(r.buf); err != nil {
			return false, fmt.Errorf("write %d-byte DNS payload (limit %d): %w", len(r.buf), maxDNSLen, err)
		}
		return false, nil
	}
	return false, r.packAndWrite(out, msg, info, maxDNSLen)
}

func (r *dnsReflector) startPart(src []byte, isResp bool) int {
	base := len(r.buf)
	r.buf = append(r.buf, src[:12]...)
	clear(r.buf[base+4 : base+12])
	if isResp {
		r.buf[base+2] &^= 0x02
	}
	if r.gen++; r.gen == 0 {
		clear(r.srcMap[:])
		r.gen = 1
	}
	return base
}

func (r *dnsReflector) packAndWrite(out datagramWriter, src []byte, info dnsInfo, maxDNSLen int) error {
	if maxDNSLen < 12 {
		return fmt.Errorf("split %d-byte DNS payload (limit %d): budget too small", len(src), maxDNSLen)
	}
	base := r.startPart(src, info.isResp)
	packSec := func(sec int, split, setTC bool) error {
		pos := info.secOff[sec]
		for range int(u16(src[4+2*sec:])) {
			saved := len(r.buf)
			next, wrote := r.emitItem(base, src, sec, pos, !info.isResp)
			if split && len(r.buf)-base > maxDNSLen {
				if saved == base+12 {
					return fmt.Errorf("split %d-byte DNS payload (limit %d): single DNS record exceeds %d-byte budget", len(src), maxDNSLen, maxDNSLen)
				}
				r.buf = r.buf[:saved]
				if setTC {
					r.buf[base+2] |= 0x02
				}
				r.ends = append(r.ends, len(r.buf))
				base = r.startPart(src, info.isResp)
				next, wrote = r.emitItem(base, src, sec, pos, !info.isResp)
				if len(r.buf)-base > maxDNSLen {
					return fmt.Errorf("split %d-byte DNS payload (limit %d): single DNS record exceeds %d-byte budget", len(src), maxDNSLen, maxDNSLen)
				}
			}
			if wrote {
				p := r.buf[base+4+2*sec:]
				putU16(p, u16(p)+1)
			}
			pos = next
		}
		return nil
	}

	if !info.isResp && (u16(src[6:]) > 0 || u16(src[8:]) > 0 || u16(src[10:]) > 0) {
		// RFC 6762 §7.2: keep questions, probe authority, and extra in the first query packet.
		for _, sec := range [3]int{0, 2, 3} {
			_ = packSec(sec, false, false)
		}
		if len(r.buf)-base > maxDNSLen {
			return fmt.Errorf("split %d-byte DNS payload (limit %d): DNS questions and query metadata exceed %d-byte budget", len(src), maxDNSLen, maxDNSLen)
		}
		if err := packSec(1, true, true); err != nil {
			return err
		}
	} else {
		for sec := range 4 {
			if err := packSec(sec, true, false); err != nil {
				return err
			}
		}
	}
	r.ends = append(r.ends, len(r.buf))

	start := 0
	for i, end := range r.ends {
		if err := out.WriteDatagram(r.buf[start:end]); err != nil {
			if len(r.ends) == 1 {
				return fmt.Errorf("write %d-byte DNS payload (limit %d): %w", end-start, maxDNSLen, err)
			}
			return fmt.Errorf("write split DNS payload %d/%d (%d bytes): %w", i+1, len(r.ends), end-start, err)
		}
		start = end
	}
	return nil
}

func (r *dnsReflector) emitItem(base int, src []byte, sec, off int, clearQU bool) (int, bool) {
	dst := r.buf
	if sec == 0 {
		var next int
		dst, next = r.writeDNSName(dst, base, src, off)
		dst = append(dst, src[next:next+4]...)
		if clearQU {
			dst[len(dst)-2] &^= 0x80
		}
		r.buf = dst
		return next + 4, true
	}
	next := inlineNameEnd(src, off)
	rrType, rdata := u16(src[next:]), next+10
	rrEnd := rdata + int(u16(src[next+8:]))
	if rrType == dnsTypeAAAA {
		return rrEnd, false
	}
	dst, _ = r.writeDNSName(dst, base, src, off)
	dst = append(dst, src[next:next+8]...)
	rdLenPos := len(dst)
	dst = append(dst, 0, 0)
	if rrType == dnsTypeNSEC {
		var bmOff int
		dst, bmOff = r.writeDNSName(dst, base, src, rdata)
		dst, _, _ = processNSECBitmap(src[bmOff:rrEnd], dst, true)
	} else if prefix, names, tail := rrNameLayout(rrType); names > 0 {
		dst = append(dst, src[rdata:rdata+prefix]...)
		pos := rdata + prefix
		for range names {
			dst, pos = r.writeDNSName(dst, base, src, pos)
		}
		dst = append(dst, src[pos:pos+tail]...)
	} else {
		dst = append(dst, src[rdata:rrEnd]...)
	}
	putU16(dst[rdLenPos:], uint16(len(dst)-rdLenPos-2))
	r.buf = dst
	return rrEnd, true
}

func (r *dnsReflector) writeDNSName(dst []byte, base int, src []byte, off int) ([]byte, int) {
	end, cur := -1, off
	for {
		b := src[cur]
		if b == 0 {
			if end < 0 {
				end = cur + 1
			}
			return append(dst, 0), end
		}
		if b&0xc0 == 0xc0 {
			if end < 0 {
				end = cur + 2
			}
			cur = int(b&0x3f)<<8 | int(src[cur+1])
			continue
		}
		slot := &r.srcMap[cur&511]
		if slot.gen == r.gen && int(slot.srcOff) == cur {
			if end < 0 {
				end = inlineNameEnd(src, cur)
			}
			return append(dst, 0xc0|byte(slot.dstOff>>8), byte(slot.dstOff)), end
		}
		if rel := len(dst) - base; rel < 0x4000 {
			*slot = srcMapSlot{r.gen, uint16(cur), uint16(rel)}
		}
		l := int(b) + 1
		dst = append(dst, src[cur:cur+l]...)
		cur += l
	}
}
