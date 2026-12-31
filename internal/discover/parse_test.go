package discover

import (
	"encoding/binary"
	"strings"
	"testing"
)

func dnsWireName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

type dnsTestBuilder struct {
	buf []byte
}

func (b *dnsTestBuilder) u16(v uint16) { b.buf = append(b.buf, byte(v>>8), byte(v)) }
func (b *dnsTestBuilder) u32(v uint32) {
	b.buf = append(b.buf, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
func (b *dnsTestBuilder) rr(name []byte, typ uint16, ttl uint32, rdata []byte) (rdataOff int) {
	b.buf = append(b.buf, name...)
	b.u16(typ)
	b.u16(1)
	b.u32(ttl)
	b.u16(uint16(len(rdata)))
	rdataOff = len(b.buf)
	b.buf = append(b.buf, rdata...)
	return
}
func ptrAt(off int) []byte { return []byte{0xc0 | byte(off>>8), byte(off)} }

func TestParseDNSMessageAndAggregate(t *testing.T) {
	b := &dnsTestBuilder{}
	b.u16(0)      // id
	b.u16(0x8400) // response, authoritative
	b.u16(0)      // qd
	b.u16(4)      // an
	b.u16(0)      // ns
	b.u16(0)      // ar
	// 1) PTR _http._tcp.local -> MyPrinter._http._tcp.local
	instOff := b.rr(dnsWireName("_http._tcp.local"), dnsTypePTR, 120, dnsWireName("MyPrinter._http._tcp.local"))
	// 2) SRV (pointer to instance) -> myprinter.local:80
	srvRdata := []byte{0, 0, 0, 0, 0, 80}
	targetOffInStream := len(b.buf) + len(ptrAt(instOff)) + 10 + 6
	srvRdata = append(srvRdata, dnsWireName("myprinter.local")...)
	_ = b.rr(ptrAt(instOff), dnsTypeSRV, 120, srvRdata)
	// 3) TXT (pointer to instance)
	txt := append([]byte{byte(len("model=HP LaserJet M404"))}, []byte("model=HP LaserJet M404")...)
	_ = b.rr(ptrAt(instOff), dnsTypeTXT, 120, txt)
	// 4) A (pointer to target name in the SRV rdata) -> 192.168.1.50
	_ = b.rr(ptrAt(targetOffInStream), dnsTypeA, 120, []byte{192, 168, 1, 50})

	rrs, _, ok := parseDNSMessage(b.buf)
	if !ok {
		t.Fatal("parseDNSMessage failed")
	}
	if len(rrs) != 4 {
		t.Fatalf("want 4 records, got %d: %+v", len(rrs), rrs)
	}
	var a *dnsRR
	for i := range rrs {
		if rrs[i].Type == dnsTypeA {
			a = &rrs[i]
		}
	}
	if a == nil || a.IP != "192.168.1.50" || a.Name != "myprinter.local" {
		t.Fatalf("bad A record: %+v", a)
	}
	if rrs[0].Target != "MyPrinter._http._tcp.local" {
		t.Fatalf("bad PTR target: %q", rrs[0].Target)
	}
	if rrs[1].Port != 80 || rrs[1].Target != "myprinter.local" {
		t.Fatalf("bad SRV: %+v", rrs[1])
	}
	if rrs[2].TXT["model"] != "HP LaserJet M404" {
		t.Fatalf("bad TXT: %+v", rrs[2].TXT)
	}

	devs := map[string]Device{}
	a2 := newAgg(func(d Device) { devs[d.IP] = d })
	a2.onDNS("192.168.1.50", "mDNS", rrs)
	d, ok := devs["192.168.1.50"]
	if !ok {
		t.Fatalf("device not aggregated; devs=%+v", devs)
	}
	t.Logf("device: %+v", d)
	if d.Name != "MyPrinter" {
		t.Errorf("name = %q, want MyPrinter", d.Name)
	}
	if d.Model != "HP LaserJet M404" {
		t.Errorf("model = %q", d.Model)
	}
	if len(d.Services) != 1 || d.Services[0] != "Web (HTTP)" {
		t.Errorf("services = %v", d.Services)
	}
	if !strings.Contains(d.Detail, "端口 80") {
		t.Errorf("detail = %q", d.Detail)
	}
}

func TestParseSSDPAndUPnP(t *testing.T) {
	resp := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:1900/desc.xml\r\nSERVER: Linux/3.10 UPnP/1.0 MiniUPnPd/2.1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	info, ok := parseSSDP([]byte(resp))
	if !ok || !info.IsResponse || info.Location != "http://192.168.1.1:1900/desc.xml" || !strings.Contains(info.Server, "MiniUPnPd") {
		t.Fatalf("bad ssdp: %+v ok=%v", info, ok)
	}
	if _, ok := parseSSDP([]byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n")); ok {
		t.Fatal("M-SEARCH request must not be parsed as device info")
	}
	if lbl := ssdpTypeLabel(info.NT); lbl != "路由器 / 网关 (UPnP)" {
		t.Errorf("label = %q", lbl)
	}

	xmlDoc := `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Office Router</friendlyName><manufacturer>TP-LINK</manufacturer><modelName>TL-XDR3010</modelName><modelNumber>1.0</modelNumber></device></root>`
	ui := parseUPnPXML([]byte(xmlDoc))
	if ui == nil || ui.FriendlyName != "Office Router" || ui.Manufacturer != "TP-LINK" || ui.ModelName != "TL-XDR3010" {
		t.Fatalf("bad upnp xml: %+v", ui)
	}
	devs := map[string]Device{}
	a := newAgg(func(d Device) { devs[d.IP] = d })
	a.onSSDP("192.168.1.1", info)
	a.onUPnP("192.168.1.1", info.Location, ui)
	d := devs["192.168.1.1"]
	t.Logf("device: %+v", d)
	if d.Name != "Office Router" {
		t.Errorf("name = %q", d.Name)
	}
	if d.Model != "TP-LINK TL-XDR3010 1.0" {
		t.Errorf("model = %q", d.Model)
	}
	if len(d.Services) == 0 || d.Services[0] != "路由器 / 网关 (UPnP)" {
		t.Errorf("services = %v", d.Services)
	}
	if len(d.Sources) != 1 || d.Sources[0] != "SSDP" {
		t.Errorf("sources = %v", d.Sources)
	}
	if !strings.Contains(d.Detail, "MiniUPnPd") {
		t.Errorf("detail = %q", d.Detail)
	}
}

func TestParseWSD(t *testing.T) {
	msg := `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>
<wsa:EndpointReference><wsa:Address>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:Address></wsa:EndpointReference>
<wsd:Types>dn:NetworkVideoTransmitter</wsd:Types>
<wsd:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/IPC-01 onvif://www.onvif.org/hardware/DS-2CD2143 onvif://www.onvif.org/location/Floor1</wsd:Scopes>
<wsd:XAddrs>http://192.168.1.64/onvif/device_service</wsd:XAddrs>
</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>`
	msgs := parseWSD([]byte(msg), "192.168.1.99")
	if len(msgs) != 1 {
		t.Fatalf("want 1 wsd device, got %d", len(msgs))
	}
	m := msgs[0]
	t.Logf("wsd: %+v", m)
	if m.IP != "192.168.1.64" || m.Name != "IPC-01" || m.Model != "DS-2CD2143" || m.Kind != "网络摄像机 (ONVIF)" {
		t.Fatalf("bad wsd parse: %+v", m)
	}
	devs := map[string]Device{}
	a := newAgg(func(d Device) { devs[d.IP] = d })
	a.onWSD(m.IP, m)
	d := devs["192.168.1.64"]
	if d.Name != "IPC-01" || !strings.Contains(d.Model, "DS-2CD2143") || len(d.Services) != 1 || d.Services[0] != "网络摄像机 (ONVIF)" {
		t.Fatalf("bad wsd device: %+v", d)
	}
	if !strings.Contains(d.Detail, "位置: Floor1") {
		t.Errorf("detail = %q", d.Detail)
	}
	// Hello without XAddrs falls back to source IP
	hello := `<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><e:Body><d:Hello><a:EndpointReference><a:Address>urn:uuid:x</a:Address></a:EndpointReference><d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>onvif://www.onvif.org/name/Cam2</d:Scopes></d:Hello></e:Body></e:Envelope>`
	hm := parseWSD([]byte(hello), "192.168.1.65")
	if len(hm) != 1 || hm[0].IP != "192.168.1.65" || hm[0].Name != "Cam2" {
		t.Fatalf("bad hello parse: %+v", hm)
	}
}

func TestServiceLabel(t *testing.T) {
	cases := map[string]string{
		"_http._tcp.local":     "Web (HTTP)",
		"_rtsp._tcp.local":     "视频流 (RTSP)",
		"_ipp._tcp.local":      "打印机 (IPP)",
		"_googlecast._tcp":     "Chromecast 投屏",
		"_customproto._udp.":   "_customproto._udp",
		"":                     "",
	}
	for in, want := range cases {
		if got := serviceLabel(in); got != want {
			t.Errorf("serviceLabel(%q) = %q, want %q", in, got, want)
		}
	}
	if got := serviceFromInstance("MyPrinter._ipp._tcp.local"); got != "打印机 (IPP)" {
		t.Errorf("serviceFromInstance = %q", got)
	}
	if got := mdnsQuery("_http._tcp.local"); len(got) < 12 || binary.BigEndian.Uint16(got[4:6]) != 1 {
		t.Errorf("bad mdns query: %x", got)
	}
}

func TestParseNBNS(t *testing.T) {
	name15 := func(s string) []byte {
		b := make([]byte, 15)
		for i := range b { b[i] = ' ' }
		copy(b, s)
		return b
	}
	rd := []byte{2}
	rd = append(rd, name15("DESKTOP-ABC123")...)
	rd = append(rd, 0x00, 0x04, 0x00)
	rd = append(rd, name15("DESKTOP-ABC123")...)
	rd = append(rd, 0x20, 0x04, 0x00)
	var b []byte
	b = append(b, 0x4e, 0x50, 0x85, 0x00, 0, 0, 0, 1, 0, 0, 0, 0)
	b = append(b, 0x20, 'C', 'K')
	for i := 0; i < 30; i++ { b = append(b, 'A') }
	b = append(b, 0x00, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0)
	b = append(b, byte(len(rd)>>8), byte(len(rd)))
	b = append(b, rd...)
	name, suffixes, ok := parseNBNS(b)
	if !ok || name != "DESKTOP-ABC123" {
		t.Fatalf("parseNBNS: ok=%v name=%q suffixes=%v", ok, name, suffixes)
	}
	if len(suffixes) != 2 || !strings.Contains(suffixes[0], "工作站") || !strings.Contains(suffixes[1], "文件服务器") {
		t.Fatalf("suffixes = %v", suffixes)
	}
	t.Logf("name=%q suffixes=%v", name, suffixes)
	q := nbnsQuery()
	if len(q) != 12+34+4 || q[12] != 0x20 || q[len(q)-3] != 0x21 {
		t.Fatalf("bad nbns query: len=%d % x", len(q), q)
	}
}
