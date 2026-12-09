package protocol

import (
	"bytes"
	"strings"

	"github.com/kemchenj/bonjour-reflector/internal"
)

const (
	wsdPort       = 3702
	wsdTTL        = 1
	wsdMaxPayload = 8192
)

var (
	wsdIPv4 = [4]byte{239, 255, 255, 250}
	wsdNS10 = []byte("schemas.xmlsoap.org/ws/2005/04/discovery")
	wsdNS11 = []byte("docs.oasis-open.org/ws-dd/ns/discovery/2009/01")
	utf8BOM = []byte{0xEF, 0xBB, 0xBF}
)

func NewWSD() Protocol {
	return rawMulticastSpec{
		name:     "wsd",
		label:    "WSD",
		group:    wsdIPv4,
		port:     wsdPort,
		ttl:      wsdTTL,
		validate: validateWSD,
	}
}

type wsdMsg struct {
	Action string
	Types  string
}

func validateWSD(payload []byte, debug bool) (string, bool) {
	msg, ok := parseWSDMsg(payload)
	if !ok {
		return "", false
	}
	return formatWSDSummary(msg, debug), true
}

func parseWSDMsg(payload []byte) (wsdMsg, bool) {
	if len(payload) == 0 || len(payload) > wsdMaxPayload {
		return wsdMsg{}, false
	}
	trimmed := bytes.TrimPrefix(payload, utf8BOM)
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) < 2 || trimmed[0] != '<' || trimmed[len(trimmed)-1] != '>' {
		return wsdMsg{}, false
	}
	if !bytes.Contains(trimmed, []byte("Envelope")) {
		return wsdMsg{}, false
	}
	if !bytes.Contains(trimmed, wsdNS10) && !bytes.Contains(trimmed, wsdNS11) {
		return wsdMsg{}, false
	}

	var msg wsdMsg
	if actionURI := extractXMLTagText(trimmed, "Action"); actionURI != "" {
		if i := strings.LastIndexByte(actionURI, '/'); i >= 0 && i+1 < len(actionURI) {
			msg.Action = actionURI[i+1:]
		} else {
			msg.Action = actionURI
		}
	}
	if msg.Action == "" {
		for _, candidate := range []string{"ProbeMatches", "ResolveMatches", "Probe", "Resolve", "Hello", "Bye"} {
			if hasXMLElement(trimmed, candidate) {
				msg.Action = candidate
				break
			}
		}
	}
	if msg.Action == "" {
		msg.Action = "message"
	}
	msg.Types = extractXMLTagText(trimmed, "Types")
	return msg, true
}

func hasXMLElement(doc []byte, localName string) bool {
	return extractXMLTagBounds(doc, localName) >= 0
}

func extractXMLTagText(doc []byte, localName string) string {
	start := extractXMLTagBounds(doc, localName)
	if start < 0 {
		return ""
	}
	end := bytes.IndexByte(doc[start:], '<')
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(string(doc[start : start+end]))
}

// extractXMLTagBounds returns the byte offset immediately after the opening tag
// matching <localName...> or <prefix:localName...>, or -1 if not found.
func extractXMLTagBounds(doc []byte, localName string) int {
	name := []byte(localName)
	for i := 0; i < len(doc); {
		rel := bytes.IndexByte(doc[i:], '<')
		if rel < 0 {
			return -1
		}
		pos := i + rel + 1
		if pos >= len(doc) {
			return -1
		}
		if doc[pos] == '/' || doc[pos] == '?' || doc[pos] == '!' {
			i = pos
			continue
		}
		gt := bytes.IndexByte(doc[pos:], '>')
		if gt < 0 {
			return -1
		}
		tagEnd := pos + gt
		header := doc[pos:tagEnd]
		tagName := header
		for j, c := range header {
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/' {
				tagName = header[:j]
				break
			}
		}
		if colon := bytes.LastIndexByte(tagName, ':'); colon >= 0 {
			tagName = tagName[colon+1:]
		}
		if bytes.Equal(tagName, name) {
			return tagEnd + 1
		}
		i = tagEnd + 1
	}
	return -1
}

func formatWSDSummary(msg wsdMsg, debug bool) string {
	var b strings.Builder
	internal.WriteSanitized(&b, []byte(msg.Action))
	if debug && msg.Types != "" {
		b.WriteString(" types=")
		internal.WriteSanitized(&b, []byte(msg.Types))
	}
	return b.String()
}
