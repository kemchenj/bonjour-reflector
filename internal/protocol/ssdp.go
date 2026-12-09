package protocol

import (
	"bytes"
	"strings"

	"github.com/kemchenj/bonjour-reflector/internal"
)

const (
	ssdpPort       = 1900
	ssdpTTL        = 1
	ssdpMaxPayload = 4096
)

var ssdpIPv4 = [4]byte{239, 255, 255, 250}

func NewSSDP() Protocol {
	return rawMulticastSpec{
		name:     "ssdp",
		label:    "SSDP",
		group:    ssdpIPv4,
		port:     ssdpPort,
		ttl:      ssdpTTL,
		validate: validateSSDP,
	}
}

type ssdpMsg struct {
	Method   string
	Target   string // ST for M-SEARCH, NT for NOTIFY
	NTS      string
	Location string
}

func validateSSDP(payload []byte, debug bool) (string, bool) {
	msg, ok := parseSSDPMsg(payload)
	if !ok {
		return "", false
	}
	return formatSSDPSummary(msg, debug), true
}

func parseSSDPMsg(payload []byte) (ssdpMsg, bool) {
	if len(payload) == 0 || len(payload) > ssdpMaxPayload {
		return ssdpMsg{}, false
	}
	line, rest, _ := bytes.Cut(payload, []byte{'\n'})
	line = bytes.TrimSuffix(line, []byte{'\r'})

	var msg ssdpMsg
	switch {
	case bytes.HasPrefix(line, []byte("M-SEARCH ")):
		msg.Method = "M-SEARCH"
	case bytes.HasPrefix(line, []byte("NOTIFY ")):
		msg.Method = "NOTIFY"
	default:
		return ssdpMsg{}, false
	}
	if !bytes.Contains(line, []byte("HTTP/")) {
		return ssdpMsg{}, false
	}

	for len(rest) > 0 {
		var hdr []byte
		hdr, rest, _ = bytes.Cut(rest, []byte{'\n'})
		hdr = bytes.TrimSuffix(hdr, []byte{'\r'})
		if len(hdr) == 0 {
			break
		}
		k, v, ok := bytes.Cut(hdr, []byte{':'})
		if !ok {
			continue
		}
		key := strings.TrimSpace(string(k))
		val := strings.TrimSpace(string(v))
		switch {
		case msg.Method == "M-SEARCH" && strings.EqualFold(key, "ST"):
			msg.Target = val
		case msg.Method == "NOTIFY" && strings.EqualFold(key, "NT"):
			msg.Target = val
		case strings.EqualFold(key, "NTS"):
			msg.NTS = val
		case strings.EqualFold(key, "LOCATION"):
			msg.Location = val
		}
	}
	return msg, true
}

func formatSSDPSummary(msg ssdpMsg, debug bool) string {
	var b strings.Builder
	b.WriteString(msg.Method)
	if msg.NTS != "" {
		b.WriteByte(' ')
		internal.WriteSanitized(&b, []byte(msg.NTS))
	}
	if msg.Target != "" {
		if msg.Method == "M-SEARCH" {
			b.WriteString(" st=")
		} else {
			b.WriteString(" nt=")
		}
		internal.WriteSanitized(&b, []byte(msg.Target))
	}
	if debug && msg.Location != "" {
		b.WriteString(" location=")
		internal.WriteSanitized(&b, []byte(msg.Location))
	}
	return b.String()
}
