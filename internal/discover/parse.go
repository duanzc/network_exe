package discover

import (
	"encoding/binary"
	"encoding/xml"
	"net"
	"net/url"
	"strings"
)

/* ============================ SSDP / UPnP ============================ */

type ssdpInfo struct {
	IsResponse bool
	IsNotify   bool
	Server     string
	Location   string
	USN        string
	NT         string
}

// parseSSDP parses an SSDP NOTIFY or M-SEARCH response.
func parseSSDP(data []byte) (*ssdpInfo, bool) {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) == 0 {
		return nil, false
	}
	up := strings.ToUpper(strings.TrimSpace(lines[0]))
	info := &ssdpInfo{}
	switch {
	case strings.HasPrefix(up, "NOTIFY"):
		info.IsNotify = true
	case strings.HasPrefix(up, "HTTP/1.1 200") || strings.HasPrefix(up, "HTTP/1.0 200"):
		info.IsResponse = true
	default:
		return nil, false
	}
	for _, ln := range lines[1:] {
		i := strings.Index(ln, ":")
		if i <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(ln[:i]))
		v := strings.TrimSpace(ln[i+1:])
		if v == "" {
			continue
		}
		switch k {
		case "server":
			info.Server = v
		case "location":
			info.Location = v
		case "usn":
			info.USN = v
		case "nt":
			if info.NT == "" {
				info.NT = v
			}
		case "st":
			if info.NT == "" {
				info.NT = v
			}
		}
	}
	if !info.IsNotify && info.Location == "" && info.Server == "" && info.USN == "" && info.NT == "" {
		return nil, false
	}
	return info, true
}

// ssdpTypeLabel maps UPnP device/service types to a readable label.
func ssdpTypeLabel(t string) string {
	lt := strings.ToLower(strings.TrimSpace(t))
	if lt == "" {
		return ""
	}
	switch {
	case strings.Contains(lt, "internetgatewaydevice") || strings.Contains(lt, "wanipconnection") || strings.Contains(lt, "wanpppconnection"):
		return "路由器 / 网关 (UPnP)"
	case strings.Contains(lt, "mediarenderer"):
		return "媒体渲染器 (DLNA)"
	case strings.Contains(lt, "mediaserver"):
		return "媒体服务器 (DLNA)"
	case strings.Contains(lt, "printer") || strings.Contains(lt, "printbasic"):
		return "网络打印机 (UPnP)"
	case strings.Contains(lt, "multiscreen") || strings.Contains(lt, "dial"):
		return "投屏 (DIAL)"
	case strings.Contains(lt, "avtransport") || strings.Contains(lt, "contentdirectory") || strings.Contains(lt, "renderingcontrol"):
		return "影音设备 (UPnP AV)"
	case strings.Contains(lt, "scanner"):
		return "扫描仪 (UPnP)"
	case strings.Contains(lt, "layer3forwarding") || strings.Contains(lt, "wandevice") || strings.Contains(lt, "lanhostconfig"):
		return "网关服务 (UPnP)"
	case strings.Contains(lt, "rootdevice") || strings.Contains(lt, "basic:1") || strings.Contains(lt, "basic:2") || lt == "upnp:rootdevice":
		return "UPnP 设备"
	}
	return ""
}

// upnpDeviceInfo holds the fields we read from a UPnP device description XML.
type upnpDeviceInfo struct {
	FriendlyName string `xml:"device>friendlyName"`
	Manufacturer string `xml:"device>manufacturer"`
	ModelName    string `xml:"device>modelName"`
	ModelNumber  string `xml:"device>modelNumber"`
	DeviceType   string `xml:"device>deviceType"`
}

func parseUPnPXML(data []byte) *upnpDeviceInfo {
	var info upnpDeviceInfo
	if err := xml.Unmarshal(data, &info); err != nil {
		return nil
	}
	if info.FriendlyName == "" && info.Manufacturer == "" && info.ModelName == "" && info.DeviceType == "" {
		return nil
	}
	return &info
}

/* ============================ mDNS / LLMNR (DNS wire format) ============================ */

type dnsRR struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	Target string // PTR target / SRV target / TXT raw
	IP     string // A record
	Port   int    // SRV port
	TXT    map[string]string
}

const (
	dnsTypeA   = 1
	dnsTypePTR = 12
	dnsTypeTXT = 16
	dnsTypeSRV = 33
)

// readDNSName decodes a (possibly compressed) DNS name starting at off.
// It returns the dotted name and the offset right after the name in the original stream.
func readDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	next := off
	jumped := false
	jumps := 0
	for {
		if off < 0 || off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		if l == 0 {
			if !jumped {
				next = off + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, false
			}
			ptr := ((l & 0x3f) << 8) | int(msg[off+1])
			if !jumped {
				next = off + 2
				jumped = true
			}
			jumps++
			if jumps > 32 {
				return "", 0, false
			}
			off = ptr
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, false
		}
		off++
		if off+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), next, true
}

// parseDNSMessage parses a DNS response (mDNS / LLMNR). Queries return no records.
func parseDNSMessage(msg []byte) (rrs []dnsRR, questions []string, ok bool) {
	if len(msg) < 12 {
		return nil, nil, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		name, n, ok2 := readDNSName(msg, off)
		if !ok2 || n+4 > len(msg) {
			return nil, questions, len(questions) > 0
		}
		questions = append(questions, name)
		off = n + 4
	}
	if flags&0x8000 == 0 { // query, no records
		return nil, questions, len(questions) > 0
	}
	total := an + ns + ar
	if total > 512 {
		total = 512
	}
	for i := 0; i < total; i++ {
		name, n, ok2 := readDNSName(msg, off)
		if !ok2 {
			break
		}
		off = n
		if off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		class := binary.BigEndian.Uint16(msg[off+2:off+4]) & 0x7fff
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		rstart := off
		rend := off + rdlen
		if rend > len(msg) || rdlen < 0 {
			break
		}
		rr := dnsRR{Name: name, Type: typ, Class: class, TTL: ttl}
		switch typ {
		case dnsTypePTR:
			if t, _, ok3 := readDNSName(msg, rstart); ok3 {
				rr.Target = t
				rrs = append(rrs, rr)
			}
		case dnsTypeSRV:
			if rdlen >= 7 {
				rr.Port = int(binary.BigEndian.Uint16(msg[rstart+4 : rstart+6]))
				if t, _, ok3 := readDNSName(msg, rstart+6); ok3 {
					rr.Target = t
					rrs = append(rrs, rr)
				}
			}
		case dnsTypeTXT:
			txt := map[string]string{}
			var parts []string
			p := rstart
			for p < rend {
				l := int(msg[p])
				p++
				if l == 0 || p+l > rend {
					break
				}
				s := string(msg[p : p+l])
				p += l
				parts = append(parts, s)
				if i := strings.Index(s, "="); i > 1 {
					txt[strings.ToLower(s[:i])] = s[i+1:]
				}
			}
			rr.TXT = txt
			rr.Target = strings.Join(parts, " · ")
			rrs = append(rrs, rr)
		case dnsTypeA:
			if rdlen == 4 {
				rr.IP = net.IPv4(msg[rstart], msg[rstart+1], msg[rstart+2], msg[rstart+3]).String()
				rrs = append(rrs, rr)
			}
		}
		off = rend
	}
	return rrs, questions, true
}

var serviceLabels = map[string]string{
	"http":              "Web (HTTP)",
	"https":             "Web (HTTPS)",
	"rtsp":              "视频流 (RTSP)",
	"ipp":               "打印机 (IPP)",
	"printer":           "打印机 (LPD)",
	"pdl-datastream":    "打印机 (RAW 9100)",
	"airplay":           "AirPlay 投屏",
	"raop":              "AirPlay 音频",
	"googlecast":        "Chromecast 投屏",
	"spotify-connect":   "Spotify Connect",
	"ssh":               "SSH",
	"sftp-ssh":          "SFTP",
	"smb":               "文件共享 (SMB)",
	"afpovertcp":        "文件共享 (AFP)",
	"nfs":               "文件共享 (NFS)",
	"webdav":            "WebDAV",
	"workstation":       "工作站 (NetBIOS)",
	"device-info":       "设备信息",
	"companion-link":    "Apple 设备互联",
	"touch-able":        "iOS 遥控",
	"dacp":              "AirPlay 控制",
	"homekit":           "HomeKit",
	"hap":               "HomeKit",
	"onvif":             "视频监控 (ONVIF)",
	"axis-video":        "Axis 摄像机",
	"daap":              "音乐共享 (DAAP)",
	"androidtvremote2":  "Android TV 遥控",
	"adb":               "ADB 调试",
	"ftp":               "FTP",
	"telnet":            "Telnet",
	"rdp":               "远程桌面 (RDP)",
	"qdiscover":         "QNAP 发现",
	"sleep-proxy":       "睡眠代理",
	"meshcop":           "Thread 边界路由器",
	"matter":            "Matter 设备",
	"esphome":           "ESPHome 设备",
	"home-assistant":    "Home Assistant",
	"http-alt":          "Web (HTTP-Alt)",
	"uscans":            "扫描仪 (eSCL)",
	"scanner":           "扫描仪",
	"ipp-usb":           "打印机 (IPP-USB)",
	"snmp":              "SNMP",
	"mqtt":              "MQTT",
	"coap":              "CoAP",
	"opcua":             "OPC UA",
	"modbus":            "Modbus TCP",
	"dosvc":             "Windows 传递优化 (DoSvc)",
	"wsd":               "WS-Discovery",
	"amzn-wplay":        "Amazon 投屏",
	"androidtvremote":   "Android TV",
	"miio":              "米家设备",
	"hap-ip":            "HomeKit (IP)",
	"shelly":            "Shelly 设备",
}

// serviceLabel converts a service type like "_http._tcp.local" to a readable label.
func serviceLabel(svc string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(svc), "."), ".local"))
	proto := ""
	switch {
	case strings.HasSuffix(s, "._tcp"):
		proto = "tcp"
		s = strings.TrimSuffix(s, "._tcp")
	case strings.HasSuffix(s, "._udp"):
		proto = "udp"
		s = strings.TrimSuffix(s, "._udp")
	}
	name := strings.TrimPrefix(s, "_")
	if name == "" {
		return ""
	}
	if l, ok := serviceLabels[name]; ok {
		return l
	}
	if proto != "" {
		return "_" + name + "._" + proto
	}
	return "_" + name
}

// serviceFromInstance derives the service label from an instance full name like
// "MyPrinter._ipp._tcp.local" → serviceLabel("_ipp._tcp.local").
func serviceFromInstance(instanceFull string) string {
	i := strings.Index(instanceFull, ".")
	if i < 0 || i+1 >= len(instanceFull) {
		return ""
	}
	rest := instanceFull[i+1:]
	if !strings.HasPrefix(rest, "_") {
		return ""
	}
	return serviceLabel(rest)
}

func firstLabel(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if i := strings.Index(name, "."); i > 0 {
		return name[:i]
	}
	return name
}

func isServiceTypeName(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "_") && (strings.Contains(n, "._tcp") || strings.Contains(n, "._udp"))
}

/* ============================ WS-Discovery (ONVIF / WSD) ============================ */

type wsdMatch struct {
	EndpointAddress string `xml:"EndpointReference>Address"`
	Types           string `xml:"Types"`
	Scopes          string `xml:"Scopes"`
	XAddrs          string `xml:"XAddrs"`
}

type wsdEnvelope struct {
	ProbeMatches []wsdMatch `xml:"Body>ProbeMatches>ProbeMatch"`
	Hello        *wsdMatch  `xml:"Body>Hello"`
}

// wsdDevice is the decoded result of one WS-Discovery message.
type wsdDevice struct {
	IP     string
	Name   string
	Model  string
	Kind   string
	Detail []string
}

// parseWSD parses a WS-Discovery ProbeMatches / Hello message. srcIP is used when
// XAddrs carries no IPv4 literal.
func parseWSD(data []byte, srcIP string) []wsdDevice {
	var env wsdEnvelope
	if err := xml.Unmarshal(data, &env); err != nil {
		return nil
	}
	matches := env.ProbeMatches
	if env.Hello != nil {
		matches = append(matches, *env.Hello)
	}
	if len(matches) == 0 {
		return nil
	}
	var out []wsdDevice
	for _, m := range matches {
		name, hardware, location, extras := parseWSDScopes(m.Scopes)
		d := wsdDevice{
			IP:    srcIP,
			Name:  name,
			Model: hardware,
			Kind:  wsdTypeLabel(m.Types),
		}
		if location != "" {
			d.Detail = append(d.Detail, "位置: "+location)
		}
		for _, e := range extras {
			d.Detail = append(d.Detail, e)
		}
		for _, a := range strings.Fields(m.XAddrs) {
			if ip := ipv4FromURL(a); ip != "" {
				d.IP = ip
				break
			}
		}
		if d.IP == "" {
			continue
		}
		out = append(out, d)
	}
	return out
}

func wsdTypeLabel(types string) string {
	lt := strings.ToLower(types)
	switch {
	case strings.Contains(lt, "networkvideotransmitter"):
		return "网络摄像机 (ONVIF)"
	case strings.Contains(lt, "networkvideodisplay"):
		return "视频显示设备 (ONVIF)"
	case strings.Contains(lt, "printer"):
		return "网络打印机 (WSD)"
	case strings.Contains(lt, "mediarenderer"):
		return "媒体渲染器 (DLNA)"
	case strings.Contains(lt, "mediaserver"):
		return "媒体服务器 (DLNA)"
	case strings.Contains(lt, "imager"):
		return "扫描仪 (WSD)"
	}
	if strings.TrimSpace(types) == "" {
		return "WS-Discovery 设备"
	}
	return "WS-Discovery 设备 (" + firstLabel(types) + ")"
}

func parseWSDScopes(scopes string) (name, hardware, location string, extras []string) {
	for _, tok := range strings.Fields(scopes) {
		lt := strings.ToLower(tok)
		if strings.HasPrefix(lt, "onvif://") || strings.HasPrefix(lt, "http://") {
			u, err := url.Parse(tok)
			if err != nil {
				continue
			}
			segs := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(segs) >= 2 {
				v, _ := url.PathUnescape(segs[1])
				switch strings.ToLower(segs[0]) {
				case "name":
					name = v
				case "hardware":
					hardware = v
				case "location":
					location = v
				default:
					// keep onvif type info short (e.g. type/video_encoder) but skip noise
					if segs[0] != "type" && segs[0] != "profile" && segs[0] != "mac" && segs[0] != "serial" {
						extras = append(extras, segs[0]+": "+v)
					}
				}
			}
		}
	}
	return
}

// ipv4FromURL extracts an IPv4 literal from a URL like http://192.168.1.20/onvif/device_service.
func ipv4FromURL(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	h := u.Hostname()
	if ip := net.ParseIP(h); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return ""
}

/* ============================ NBNS (NetBIOS 名称服务) ============================ */

// nbnsQuery builds a NetBIOS node status (NBSTAT, wildcard "*") query.
func nbnsQuery() []byte {
	q := []byte{
		0x4e, 0x50, // transaction id
		0x00, 0x00, // flags: query
		0x00, 0x01, // questions: 1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, // encoded length 32
		'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		0x00,       // root
		0x00, 0x21, // QTYPE NBSTAT (0x21)
		0x00, 0x01, // QCLASS IN
	}
	return q
}

func nbSuffixWord(suf byte) string {
	switch suf {
	case 0x00:
		return "工作站"
	case 0x01:
		return "消息服务"
	case 0x03:
		return "信使"
	case 0x06:
		return "RAS 服务"
	case 0x1b:
		return "域主浏览器"
	case 0x1c:
		return "域控制器"
	case 0x1d:
		return "主浏览器"
	case 0x1e:
		return "浏览器选举"
	case 0x1f:
		return "NetDDE"
	case 0x20:
		return "文件服务器"
	case 0x21:
		return "RAS 客户端"
	case 0x43:
		return "SMS 客户端"
	case 0x44:
		return "SMS 管理"
	case 0x45:
		return "网络监视"
	}
	return "其它"
}

// parseNBNS parses a NetBIOS node status response.
// Returns the primary NetBIOS name and a readable list of name suffixes.
func parseNBNS(data []byte) (name string, suffixes []string, ok bool) {
	if len(data) < 12 {
		return "", nil, false
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	if flags&0x8000 == 0 { // query, not response
		return "", nil, false
	}
	qd := int(binary.BigEndian.Uint16(data[4:6]))
	an := int(binary.BigEndian.Uint16(data[6:8]))
	if an == 0 || an > 64 {
		return "", nil, false
	}
	off := 12
	for i := 0; i < qd; i++ {
		_, no, nok := readDNSName(data, off)
		if !nok || no+4 > len(data) {
			return "", nil, false
		}
		off = no + 4
	}
	for i := 0; i < an; i++ {
		_, no, nok := readDNSName(data, off)
		if !nok || no+10 > len(data) {
			return "", nil, false
		}
		typ := binary.BigEndian.Uint16(data[no : no+2])
		rdlen := int(binary.BigEndian.Uint16(data[no+8 : no+10]))
		if no+10+rdlen > len(data) {
			return "", nil, false
		}
		rdata := data[no+10 : no+10+rdlen]
		off = no + 10 + rdlen
		if typ != 0x0021 || len(rdata) < 1 {
			continue
		}
		n := int(rdata[0])
		if n*18+1 > len(rdata) {
			n = (len(rdata) - 1) / 18
		}
		seen := map[string]bool{}
		for j := 0; j < n; j++ {
			ent := rdata[1+j*18 : 1+j*18+18]
			nm := strings.TrimRight(string(ent[:15]), " \x00")
			suf := ent[15]
			if j == 0 && nm != "" {
				name = nm
			}
			key := nm + "\x00" + string([]byte{suf})
			if nm != "" && !seen[key] {
				seen[key] = true
				if len(suffixes) < 8 {
					suffixes = append(suffixes, nm+" <"+hexByte(suf)+" "+nbSuffixWord(suf)+">")
				}
			}
		}
		if name != "" {
			return name, suffixes, true
		}
	}
	return "", nil, false
}

func hexByte(b byte) string {
	const hx = "0123456789ABCDEF"
	return string([]byte{hx[b>>4], hx[b&0x0f]})
}
