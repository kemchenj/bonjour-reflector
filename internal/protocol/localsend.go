package protocol

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kemchenj/bonjour-reflector/internal"
)

const (
	localSendPort       = 53317
	localSendTTL        = 1
	localSendMaxPayload = 4096
)

var localSendIPv4 = [4]byte{224, 0, 0, 167}

func NewLocalSend() Protocol {
	return rawMulticastSpec{
		name:     "localsend",
		label:    "LocalSend",
		group:    localSendIPv4,
		port:     localSendPort,
		ttl:      localSendTTL,
		validate: validateLocalSend,
	}
}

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

func validateLocalSend(payload []byte, debug bool) (string, bool) {
	msg, ok := parseLocalSendMsg(payload)
	if !ok {
		return "", false
	}
	return formatLocalSendSummary(msg, debug), true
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

func formatLocalSendSummary(msg localSendAnnouncement, debug bool) string {
	var b strings.Builder
	if msg.isAnnounce() {
		b.WriteString("announce ")
	} else {
		b.WriteString("response ")
	}
	fmt.Fprintf(&b, "%q ", msg.Alias)
	var proto strings.Builder
	internal.WriteSanitized(&proto, []byte(msg.Protocol))
	if proto.Len() > 0 {
		fmt.Fprintf(&b, "(%s:%d)", proto.String(), msg.Port)
	} else {
		fmt.Fprintf(&b, "(:%d)", msg.Port)
	}
	if debug {
		if msg.Version != "" {
			b.WriteString(" version=")
			internal.WriteSanitized(&b, []byte(msg.Version))
		}
		if msg.DeviceModel != "" {
			fmt.Fprintf(&b, " model=%q", msg.DeviceModel)
		}
		if msg.DeviceType != "" {
			b.WriteString(" type=")
			internal.WriteSanitized(&b, []byte(msg.DeviceType))
		}
	}
	return b.String()
}
