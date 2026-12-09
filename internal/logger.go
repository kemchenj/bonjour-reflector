package internal

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const LogTimeFmt = "2006/01/02 15:04:05.000000"

type LogJob struct {
	TS     time.Time
	Buf    *[]byte
	Format func(out *bytes.Buffer, ts string, buf []byte)
}

type AsyncLogger struct {
	out     io.Writer
	jobs    chan LogJob
	dropped atomic.Int64
	pool    sync.Pool
	done    chan struct{}
}

func NewAsyncLogger(out io.Writer, size int) *AsyncLogger {
	l := &AsyncLogger{out: out, jobs: make(chan LogJob, size), done: make(chan struct{})}
	l.pool.New = func() any { b := make([]byte, 0, 2048); return &b }
	go func() {
		defer close(l.done)
		var outBuf bytes.Buffer
		outBuf.Grow(4096)
		for j := range l.jobs {
			outBuf.Reset()
			ts := j.TS.Format(LogTimeFmt)
			if n := l.dropped.Swap(0); n > 0 {
				fmt.Fprintf(&outBuf, "%s    Dropped %d log lines\n", ts, n)
			}
			var data []byte
			if j.Buf != nil {
				data = *j.Buf
			}
			if j.Format != nil {
				j.Format(&outBuf, ts, data)
			}
			if outBuf.Len() > 0 {
				_, _ = l.out.Write(outBuf.Bytes())
			}
			l.recycle(j.Buf)
		}
		if n := l.dropped.Swap(0); n > 0 {
			fmt.Fprintf(l.out, "%s    Dropped %d log lines\n", time.Now().Format(LogTimeFmt), n)
		}
	}()
	return l
}

func (l *AsyncLogger) Close() { close(l.jobs); <-l.done }

func (l *AsyncLogger) GetBuf() *[]byte {
	bp := l.pool.Get().(*[]byte)
	*bp = (*bp)[:0]
	return bp
}

func (l *AsyncLogger) recycle(bp *[]byte) {
	if bp != nil && cap(*bp) <= 65536 {
		*bp = (*bp)[:0]
		l.pool.Put(bp)
	}
}

func (l *AsyncLogger) Enqueue(j LogJob) {
	if j.TS.IsZero() {
		j.TS = time.Now()
	}
	for {
		select {
		case l.jobs <- j:
			return
		default:
			select {
			case old := <-l.jobs:
				l.recycle(old.Buf)
				l.dropped.Add(1)
			default:
			}
		}
	}
}

func (l *AsyncLogger) LogRelay(proto, srcIf, dstIf string, srcAddr, dstAddr netip.AddrPort, defaultPort uint16, summary string, debug bool, sendErr error) {
	l.Enqueue(LogJob{
		TS: time.Now(),
		Format: func(out *bytes.Buffer, ts string, _ []byte) {
			srcStr := FormatAddrPort(srcAddr, defaultPort)
			path := fmt.Sprintf("%s (%s) -> %s", srcIf, srcStr, dstIf)
			if debug && dstAddr.IsValid() {
				path = fmt.Sprintf("%s (%s) -> %s (%s)", srcIf, srcStr, dstIf, FormatAddrPort(dstAddr, defaultPort))
			}
			if sendErr != nil {
				fmt.Fprintf(out, "%s    %s    %s forwarding error: %v\n", ts, path, proto, sendErr)
				return
			}
			fmt.Fprintf(out, "%s    %s    %s %s\n", ts, path, proto, summary)
		},
	})
}

func FormatAddrPort(ap netip.AddrPort, defaultPort uint16) string {
	addr := ap.Addr().Unmap().WithZone("")
	if ap.Port() == defaultPort {
		return addr.String()
	}
	return netip.AddrPortFrom(addr, ap.Port()).String()
}

func WriteSanitized(b *strings.Builder, s []byte) {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			fmt.Fprintf(b, `\x%02x`, c)
		} else {
			b.WriteByte(c)
		}
	}
}
