package protocol

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/kemchenj/bonjour-reflector/internal"
)

func TestProtocolConstructors(t *testing.T) {
	want := []struct {
		p    Protocol
		name string
	}{
		{NewMDNS(), "mdns"},
		{NewLocalSend(), "localsend"},
		{NewSSDP(), "ssdp"},
		{NewWSD(), "wsd"},
	}
	for _, tc := range want {
		if tc.p.Name() != tc.name {
			t.Fatalf("Name() = %q, want %q", tc.p.Name(), tc.name)
		}
	}
}

func TestParseSSDPMsg(t *testing.T) {
	msearch := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 3\r\n" +
		"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
	msg, ok := parseSSDPMsg([]byte(msearch))
	if !ok {
		t.Fatal("expected valid SSDP M-SEARCH")
	}
	if msg.Method != "M-SEARCH" || msg.Target != "urn:schemas-upnp-org:device:MediaRenderer:1" {
		t.Fatalf("unexpected M-SEARCH parsed: %+v", msg)
	}
	if s := formatSSDPSummary(msg, false); s != "M-SEARCH st=urn:schemas-upnp-org:device:MediaRenderer:1" {
		t.Fatalf("unexpected M-SEARCH summary: %q", s)
	}

	notify := "NOTIFY * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"NT: upnp:rootdevice\r\n" +
		"NTS: ssdp:alive\r\n" +
		"location: http://10.0.20.30:49152/description.xml\r\n\r\n"
	msg, ok = parseSSDPMsg([]byte(notify))
	if !ok {
		t.Fatal("expected valid SSDP NOTIFY")
	}
	if msg.Method != "NOTIFY" || msg.NTS != "ssdp:alive" || msg.Target != "upnp:rootdevice" || msg.Location != "http://10.0.20.30:49152/description.xml" {
		t.Fatalf("unexpected NOTIFY parsed: %+v", msg)
	}
	if s := formatSSDPSummary(msg, false); s != "NOTIFY ssdp:alive nt=upnp:rootdevice" {
		t.Fatalf("unexpected NOTIFY summary: %q", s)
	}
	if s := formatSSDPSummary(msg, true); !strings.Contains(s, "location=http://10.0.20.30:49152/description.xml") {
		t.Fatalf("expected location in debug summary: %q", s)
	}

	for _, bad := range []string{
		"",
		"HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n",
		"GET / HTTP/1.1\r\n\r\n",
		"M-SEARCH * INVALID\r\n\r\n",
		"garbage",
		"M-SEARCH * HTTP/1.1\r\n" + strings.Repeat("A", ssdpMaxPayload),
	} {
		if got, ok := parseSSDPMsg([]byte(bad)); ok {
			t.Fatalf("parseSSDPMsg(%q) = %+v, want false", bad, got)
		}
	}
}

func TestParseWSDMsg(t *testing.T) {
	probe10 := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Probe><wsd:Types>dn:NetworkVideoTransmitter</wsd:Types></wsd:Probe></soap:Body>` +
		`</soap:Envelope>`
	msg, ok := parseWSDMsg([]byte(probe10))
	if !ok {
		t.Fatal("expected valid WS-Discovery 1.0 Probe")
	}
	if msg.Action != "Probe" || msg.Types != "dn:NetworkVideoTransmitter" {
		t.Fatalf("unexpected WSD 1.0 parsed: %+v", msg)
	}
	if s := formatWSDSummary(msg, false); s != "Probe" {
		t.Fatalf("unexpected WSD summary: %q", s)
	}
	if s := formatWSDSummary(msg, true); s != "Probe types=dn:NetworkVideoTransmitter" {
		t.Fatalf("unexpected WSD debug summary: %q", s)
	}

	hello11 := "\xEF\xBB\xBF<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:d=\"http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01\"><s:Body><d:Hello/></s:Body></s:Envelope>"
	msg, ok = parseWSDMsg([]byte(hello11))
	if !ok || msg.Action != "Hello" {
		t.Fatalf("expected WSD 1.1 Hello, got ok=%v msg=%+v", ok, msg)
	}

	for _, bad := range []string{
		"",
		"not xml",
		`<Envelope>no discovery namespace</Envelope>`,
		`<Other xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"/>`,
		`<Envelope xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">` + strings.Repeat("a", wsdMaxPayload) + `</Envelope>`,
	} {
		if got, ok := parseWSDMsg([]byte(bad)); ok {
			t.Fatalf("parseWSDMsg(%q) = %+v, want false", bad, got)
		}
	}
}

func TestRelayLogFormats(t *testing.T) {
	var out bytes.Buffer
	l := internal.NewAsyncLogger(&out, 16)
	l.LogRelay("ssdp", "en0", "vlan0",
		netip.MustParseAddrPort("192.168.1.50:48123"),
		netip.MustParseAddrPort("239.255.255.250:1900"),
		ssdpPort, "M-SEARCH st=ssdp:all", false, nil)
	l.LogRelay("wsd", "en0", "vlan0",
		netip.MustParseAddrPort("192.168.1.50:51234"),
		netip.MustParseAddrPort("239.255.255.250:3702"),
		wsdPort, "Probe", true, nil)
	l.Close()

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "en0 (192.168.1.50:48123) -> vlan0    ssdp M-SEARCH st=ssdp:all") {
		t.Fatalf("unexpected ssdp log: %s", lines[0])
	}
	if !strings.Contains(lines[1], "en0 (192.168.1.50:51234) -> vlan0 (239.255.255.250)    wsd Probe") {
		t.Fatalf("unexpected wsd log: %s", lines[1])
	}
}
