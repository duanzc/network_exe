package fingerprint

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// probeInfo is the outcome of one protocol probe against an open port.
type probeInfo struct {
	Protocol   string
	Device     string
	Title      string
	Detail     []string
	Confidence string // high | medium | low
}

func setDL(c net.Conn, d time.Duration) { _ = c.SetDeadline(time.Now().Add(d)) }

var (
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reOrderN = regexp.MustCompile(`6(?:ES7|AG1|AV2|GK|NH|FX|SY)[0-9A-Za-z \-\.]{8,28}`)
	reVer    = regexp.MustCompile(`\b\d+\.\d+(?:\.\d+)?\b`)
)

func cleanText(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func readAtMost(c net.Conn, n int, wait time.Duration) []byte {
	setDL(c, wait)
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 1024)
	for len(buf) < n {
		m, err := c.Read(tmp)
		if m > 0 {
			buf = append(buf, tmp[:m]...)
			// 已经拿到一整行 / 响应头后不无限等待
			if bytes.Contains(buf, []byte("\r\n\r\n")) || bytes.Contains(buf, []byte("\n\n")) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	return buf
}

func readHTTPResponse(c net.Conn, wait time.Duration) []byte {
	setDL(c, wait)
	var buf bytes.Buffer
	tmp := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && buf.Len() < 32768 {
		m, err := c.Read(tmp)
		if m > 0 {
			buf.Write(tmp[:m])
			b := buf.Bytes()
			if idx := bytes.Index(b, []byte("\r\n\r\n")); idx >= 0 {
				head := string(b[:idx])
				cl := 0
				for _, line := range strings.Split(head, "\r\n") {
					if strings.HasPrefix(strings.ToLower(line), "content-length:") {
						cl, _ = strconv.Atoi(strings.TrimSpace(strings.SplitN(line, ":", 2)[1]))
					}
				}
				if cl <= 0 || len(b)-idx-4 >= cl || len(b) > 16384 {
					break
				}
			}
		}
		if err != nil {
			break
		}
	}
	return buf.Bytes()
}

type httpParsed struct {
	statusLine string
	statusCode int
	headers    map[string]string
	body       string
	raw        string
}

func parseHTTP(raw []byte) httpParsed {
	p := httpParsed{headers: map[string]string{}}
	text := string(raw)
	parts := strings.SplitN(text, "\r\n\r\n", 2)
	head := parts[0]
	if len(parts) == 2 {
		p.body = parts[1]
	}
	lines := strings.Split(head, "\r\n")
	if len(lines) > 0 {
		p.statusLine = cleanText(lines[0])
		fl := strings.Fields(lines[0])
		if len(fl) >= 2 {
			p.statusCode, _ = strconv.Atoi(fl[1])
		}
	}
	for _, l := range lines[1:] {
		if i := strings.Index(l, ":"); i > 0 {
			k := strings.ToLower(strings.TrimSpace(l[:i]))
			if _, ok := p.headers[k]; !ok {
				p.headers[k] = strings.TrimSpace(l[i+1:])
			}
		}
	}
	p.raw = text
	return p
}

func httpGet(c net.Conn, host string, port int, path, scheme string, wait time.Duration) httpParsed {
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetProbe-Fingerprint/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, hostHeader(host, port, scheme))
	setDL(c, wait)
	_, _ = c.Write([]byte(req))
	raw := readHTTPResponse(c, wait)
	return parseHTTP(raw)
}

func hostHeader(host string, port int, scheme string) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return host
	}
	return host + ":" + strconv.Itoa(port)
}

// onvifProbe posts the standard (unauthenticated) GetSystemDateAndTime request.
func onvifProbe(c net.Conn, host string, port int, scheme string, wait time.Duration) (bool, string) {
	body := `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetSystemDateAndTime xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>`
	req := fmt.Sprintf("POST /onvif/device_service HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetProbe-Fingerprint/1.0\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", hostHeader(host, port, scheme), len(body), body)
	setDL(c, wait)
	_, _ = c.Write([]byte(req))
	raw := readHTTPResponse(c, wait)
	s := string(raw)
	code := parseHTTP(raw).statusCode
	if code == 200 && strings.Contains(s, "GetSystemDateAndTimeResponse") {
		return true, "ONVIF GetSystemDateAndTime 成功（设备为 ONVIF 兼容摄像机 / NVR / 视频设备）"
	}
	if (code == 400 || code == 401 || code == 500) && (strings.Contains(strings.ToLower(s), "onvif") || strings.Contains(s, "ter:") || strings.Contains(s, "soap")) {
		return true, "ONVIF 服务端点存在（HTTP " + strconv.Itoa(code) + "）"
	}
	return false, ""
}

func deviceFromWeb(host string, p httpParsed) string {
	blob := strings.ToLower(p.headers["server"] + " " + p.headers["www-authenticate"] + " " + p.headers["x-powered-by"] + " " + host + " " + p.body[:min(len(p.body), 6000)])
	cams := []string{"hikvision", "dahua", "uniview", "axis", "onvif", "ipc", "nvr", "dvr", "webcam", "camera", "yushi", "tiandy", "tp-link 网络摄像机"}
	for _, k := range cams {
		if strings.Contains(blob, k) {
			return "网络摄像机 / 视频监控设备（Web 管理页）"
		}
	}
	routers := []string{"router", "openwrt", "tp-link", "tenda", "mercury", "netcore", "netgear", "d-link", "huawei", "zte", "h3c", "cisco", "ruijie", "ikuai", "ros", "routeros", "asus", "xiaomi"}
	for _, k := range routers {
		if strings.Contains(blob, k) || strings.Contains(p.headers["www-authenticate"], "realm=\""+k+"\"") {
			return "路由器 / 网关 / 交换机管理页"
		}
	}
	servers := []string{"idrac", "ilo", "ipmi", "imm", "bmc", "supermicro", "ipmi"}
	for _, k := range servers {
		if strings.Contains(blob, k) {
			return "服务器带外管理（iDRAC / iLO / BMC）"
		}
	}
	printers := []string{"printer", "jetdirect", "ipp", "hp ", "canon", "epson", "brother", "kyocera", "ricoh"}
	for _, k := range printers {
		if strings.Contains(blob, k) {
			return "网络打印机 / 打印服务器"
		}
	}
	pacs := []string{"plc", "siemens", "rockwell", "schneider", "modbus", "scada", "hmi", "moxa", "advantech", "wago", "beckhoff"}
	for _, k := range pacs {
		if strings.Contains(blob, k) {
			return "工业控制设备 Web 页（PLC / HMI / 网关）"
		}
	}
	nas := []string{"synology", "qnap", "truenas", "freenas", "unraid", "openmediavault", "nas"}
	for _, k := range nas {
		if strings.Contains(blob, k) {
			return "NAS 网络存储"
		}
	}
	if strings.Contains(blob, "nginx") || strings.Contains(blob, "apache") || strings.Contains(blob, "iis") || strings.Contains(blob, "tomcat") {
		return "Web 服务 / 中间件"
	}
	return "Web 服务"
}

// probeHTTPPlain probes an HTTP (or HTTPS via tlsConn) service.
func probeHTTPPlain(c net.Conn, host string, port int, tlsMode bool, wait time.Duration) *probeInfo {
	scheme := "http"
	proto := "HTTP"
	conf := "high"
	if tlsMode {
		scheme = "https"
		proto = "HTTPS（TLS）"
	}
	p := httpGet(c, host, port, "/", scheme, wait)
	if p.statusLine == "" {
		return &probeInfo{Protocol: proto, Device: "Web 服务 / 网关管理页（未返回 HTTP 响应）", Title: proto + " 端口开放（未返回响应）", Confidence: "low"}
	}
	dev := deviceFromWeb(host, p)
	info := &probeInfo{Protocol: proto, Device: dev, Confidence: conf}
	title := p.statusLine
	if s := p.headers["server"]; s != "" {
		info.Detail = append(info.Detail, "Server: "+cleanText(s))
	}
	if pw := p.headers["x-powered-by"]; pw != "" {
		info.Detail = append(info.Detail, "X-Powered-By: "+cleanText(pw))
	}
	if wa := p.headers["www-authenticate"]; wa != "" {
		info.Detail = append(info.Detail, "WWW-Authenticate: "+cleanText(wa))
	}
	if loc := p.headers["location"]; loc != "" {
		info.Detail = append(info.Detail, "Location: "+cleanText(loc))
	}
	if m := reTitle.FindStringSubmatch(p.body); len(m) > 1 {
		t := cleanText(m[1])
		if t != "" {
			info.Detail = append(info.Detail, "网页标题: "+t)
			title += " · " + t
		}
	}
	info.Title = cleanText(title)
	info.Detail = append(info.Detail, "HTTP 响应: "+p.statusLine)
	// ONVIF：只对 Web 端口做标准无鉴权 GetSystemDateAndTime 探测（新开连接，避免 Connection: close 影响）
	if ok, msg := onvifProbeFresh(host, port, tlsMode, wait); ok {
		info.Protocol = proto + " / ONVIF"
		info.Device = "网络摄像机 / 视频监控设备（ONVIF 兼容）"
		info.Detail = append(info.Detail, "ONVIF: "+msg)
		info.Confidence = "high"
	}
	return info
}

func onvifProbeFresh(host string, port int, tlsMode bool, wait time.Duration) (bool, string) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), wait)
	if err != nil {
		return false, ""
	}
	defer conn.Close()
	var c net.Conn = conn
	scheme := "http"
	if tlsMode {
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		setDL(tc, wait)
		if err := tc.Handshake(); err != nil {
			return false, ""
		}
		c = tc
		scheme = "https"
	}
	return onvifProbe(c, host, port, scheme, wait)
}

// probeTLS handles ports where the first bytes are a TLS handshake.
func probeTLS(host, ip string, port int, timeout time.Duration, conn net.Conn) *probeInfo {
	cfg := &tls.Config{InsecureSkipVerify: true}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	tc := tls.Client(conn, cfg)
	setDL(tc, timeout)
	if err := tc.Handshake(); err != nil {
		return nil
	}
	defer tc.Close()
	info := &probeInfo{Protocol: "TLS", Confidence: "high"}
	cs := tc.ConnectionState()
	ver := map[uint16]string{tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}[cs.Version]
	if ver == "" {
		ver = fmt.Sprintf("0x%04x", cs.Version)
	}
	info.Detail = append(info.Detail, "TLS 版本: "+ver)
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		info.Detail = append(info.Detail, "证书主题: "+cleanText(leaf.Subject.String()))
		info.Detail = append(info.Detail, "证书签发者: "+cleanText(leaf.Issuer.String()))
		info.Detail = append(info.Detail, "证书有效期: "+leaf.NotBefore.Format("2006-01-02")+" ~ "+leaf.NotAfter.Format("2006-01-02"))
		if len(leaf.DNSNames) > 0 {
			info.Detail = append(info.Detail, "SAN: "+strings.Join(leaf.DNSNames, ", "))
		}
		info.Protocol = "TLS（" + ver + "）"
		info.Device = "TLS 加密服务"
		info.Title = "证书 CN: " + leaf.Subject.CommonName
		if strings.Contains(strings.ToLower(leaf.Subject.String()+strings.Join(leaf.DNSNames, " ")), "camera") {
			info.Device = "TLS 加密设备（证书含 camera 标识）"
		}
	}
	// 根据端口尝试应用层
	switch port {
	case 443, 8443, 9443, 4443, 8080:
		if hi := probeHTTPPlain(tc, host, port, true, timeout); hi != nil {
			hi.Detail = append(hi.Detail, info.Detail...)
			if info.Protocol != "" && hi.Confidence != "" {
				hi.Protocol = "HTTPS（" + strings.TrimSuffix(strings.TrimPrefix(info.Protocol, "TLS（"), "）") + "）"
			}
			return hi
		}
	case 993:
		b := readAtMost(tc, 512, timeout)
		if len(b) > 0 {
			return &probeInfo{Protocol: "IMAPS", Device: "邮件服务（IMAP over TLS）", Title: cleanText(string(b)), Detail: append(info.Detail, "Banner: "+cleanText(string(b))), Confidence: "high"}
		}
	case 995:
		b := readAtMost(tc, 512, timeout)
		if len(b) > 0 {
			return &probeInfo{Protocol: "POP3S", Device: "邮件服务（POP3 over TLS）", Title: cleanText(string(b)), Detail: append(info.Detail, "Banner: "+cleanText(string(b))), Confidence: "high"}
		}
	case 465:
		b := readAtMost(tc, 512, timeout)
		if len(b) > 0 {
			return &probeInfo{Protocol: "SMTPS", Device: "邮件服务（SMTP over TLS）", Title: cleanText(string(b)), Detail: append(info.Detail, "Banner: "+cleanText(string(b))), Confidence: "high"}
		}
	case 8883:
		if mi := probeMQTT(tc, timeout); mi != nil {
			mi.Detail = append(mi.Detail, info.Detail...)
			return mi
		}
	}
	return info
}

func probeRTSP(c net.Conn, host string, port int, timeout time.Duration) *probeInfo {
	setDL(c, timeout)
	req := fmt.Sprintf("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetProbe-Fingerprint/1.0\r\n\r\n", host, port)
	_, _ = c.Write([]byte(req))
	raw := readAtMost(c, 4096, timeout)
	s := string(raw)
	if !strings.HasPrefix(s, "RTSP/") {
		return nil
	}
	info := &probeInfo{Protocol: "RTSP", Device: "流媒体服务 / 网络摄像机", Confidence: "high"}
	info.Title = cleanText(strings.SplitN(s, "\r\n", 2)[0])
	hdrs := map[string]string{}
	for _, l := range strings.Split(s, "\r\n")[1:] {
		if i := strings.Index(l, ":"); i > 0 {
			hdrs[strings.ToLower(strings.TrimSpace(l[:i]))] = strings.TrimSpace(l[i+1:])
		}
	}
	if sv := hdrs["server"]; sv != "" {
		info.Detail = append(info.Detail, "Server: "+cleanText(sv))
		low := strings.ToLower(sv)
		switch {
		case strings.Contains(low, "hikvision") || strings.Contains(low, "app-webs"):
			info.Device = "海康威视（Hikvision）网络摄像机 / NVR"
		case strings.Contains(low, "dahua") || strings.Contains(low, "dh-"):
			info.Device = "大华（Dahua）网络摄像机 / NVR"
		case strings.Contains(low, "uniview") || strings.Contains(low, "unv"):
			info.Device = "宇视（Uniview）网络摄像机"
		case strings.Contains(low, "live555") || strings.Contains(low, "vlc"):
			info.Device = "通用 RTSP 流媒体服务（Live555 等）"
		}
	}
	if pub := hdrs["public"]; pub != "" {
		info.Detail = append(info.Detail, "支持方法: "+cleanText(pub))
	}
	if wa := hdrs["www-authenticate"]; wa != "" {
		info.Detail = append(info.Detail, "鉴权: "+cleanText(wa))
	}
	return info
}

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

// probeModbus sends a Modbus TCP "Read Device Identification" (FC 0x2B / MEI 0x0E).
func probeModbus(c net.Conn, timeout time.Duration) *probeInfo {
	// MBAP: txid=1, proto=0, len=5, unit=1 | FC=0x2B, MEI=0x0E, ReadDevId=0x01(basic), ObjId=0x00
	req := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2B, 0x0E, 0x01, 0x00}
	setDL(c, timeout)
	_, _ = c.Write(req)
	raw := readAtMost(c, 1024, timeout)
	if len(raw) < 9 || raw[7] != 0x2B {
		return nil
	}
	info := &probeInfo{Protocol: "Modbus TCP", Device: "工业控制设备（PLC / 网关 / 仪表）", Confidence: "medium"}
	info.Title = "Modbus TCP 设备（FC 0x2B 读设备标识应答）"
	// 解析对象：7 字节 MBAP + FC + MEI + readCode + conformity + more + nextObj + numObj = 偏移 14
	// 之后循环 [id(1) len(1) value(len)]，遇到 0xFF 结束
	if len(raw) > 14 && raw[8] == 0x0E {
		info.Confidence = "high"
		names := map[byte]string{0x00: "厂商", 0x01: "产品代码", 0x02: "主/次版本", 0x03: "厂商网址", 0x04: "产品名称", 0x05: "型号", 0x06: "应用名称"}
		var parts []string
		numObj := int(raw[13])
		off := 14
		for i := 0; i < numObj && off+2 <= len(raw); i++ {
			id := raw[off]
			l := int(raw[off+1])
			if off+2+l > len(raw) {
				break
			}
			val := cleanText(string(raw[off+2 : off+2+l]))
			if val != "" {
				label := names[id]
				if label == "" {
					label = fmt.Sprintf("对象0x%02X", id)
				}
				info.Detail = append(info.Detail, label+": "+val)
				if id == 0x00 || id == 0x01 || id == 0x04 || id == 0x05 {
					parts = append(parts, val)
				}
			}
			off += 2 + l
		}
		if len(parts) > 0 {
			info.Title = "Modbus 设备: " + strings.Join(parts, " / ")
		}
	}
	return info
}

// probeS7 performs a Siemens S7 COTP connect + setup + SZL 0x001C read (module identification).
func probeS7(c net.Conn, timeout time.Duration) *probeInfo {
	// COTP Connection Request (rack 0, slot 2)
	cr, _ := hex.DecodeString("0300001611e00000000100c1020100c2020102c0010a")
	setDL(c, timeout)
	_, _ = c.Write(cr)
	resp := readAtMost(c, 64, timeout)
	if len(resp) < 6 || resp[5] != 0xD0 {
		return nil
	}
	// S7 Setup Communication (PDU 960)
	setup, _ := hex.DecodeString("0300001902f08032010000000100080000f0000001000103c0")
	setDL(c, timeout)
	_, _ = c.Write(setup)
	_ = readAtMost(c, 64, 800*time.Millisecond)
	// S7 Read SZL 0x001C (component identification) index 0
	szl, _ := hex.DecodeString("0300002102f080320700000000000800080001120411440100ff090004001c0000")
	setDL(c, timeout)
	_, _ = c.Write(szl)
	raw := readAtMost(c, 1024, timeout)
	info := &probeInfo{Protocol: "Siemens S7 (ISO-TSAP 102)", Device: "西门子 S7 系列 PLC", Confidence: "high"}
	info.Title = "Siemens S7 PLC"
	if m := reOrderN.FindString(string(raw)); m != "" {
		info.Title = "Siemens S7 PLC · 订货号 " + strings.TrimSpace(m)
		info.Detail = append(info.Detail, "模块订货号: "+strings.TrimSpace(m))
	}
	if len(raw) > 0 {
		info.Detail = append(info.Detail, fmt.Sprintf("SZL 应答 %d 字节", len(raw)))
	}
	return info
}

// probeEIP sends an EtherNet/IP ListIdentity request and parses CIP identity.
func probeEIP(c net.Conn, timeout time.Duration) *probeInfo {
	req := make([]byte, 24)
	req[0] = 0x63 // ListIdentity
	setDL(c, timeout)
	_, _ = c.Write(req)
	raw := readAtMost(c, 1024, timeout)
	if len(raw) < 24 || raw[0] != 0x63 {
		return nil
	}
	info := &probeInfo{Protocol: "EtherNet/IP (CIP)", Device: "工业以太网设备（EtherNet/IP）", Confidence: "high"}
	// 24 header + itemCount(2) + typeID(2)=0x000C + len(2) → CIP identity starts at 30
	if len(raw) >= 30 {
		typeID := binary.LittleEndian.Uint16(raw[24+2:])
		body := raw[24+6:]
		if typeID == 0x000C && len(body) >= 26 {
			// encap ver(2) family(2) port(2) addr(4) zero(8) vendor(2) devtype(2) productcode(2) rev(2) status(2) serial(4) nameLen(1) name
			vendor := binary.LittleEndian.Uint16(body[14:16])
			devType := binary.LittleEndian.Uint16(body[16:18])
			prodCode := binary.LittleEndian.Uint16(body[18:20])
			rev := binary.LittleEndian.Uint16(body[20:22])
			serial := binary.LittleEndian.Uint32(body[22:26])
			info.Detail = append(info.Detail, fmt.Sprintf("Vendor ID: %d · Device Type: 0x%02X · Product Code: %d · Revision: %d.%d", vendor, devType, int(prodCode), rev>>8, rev&0xff))
			info.Detail = append(info.Detail, fmt.Sprintf("Serial: 0x%08X", serial))
			if len(body) >= 27 {
				n := int(body[26])
				if 27+n <= len(body) && n > 0 {
					name := cleanText(string(body[27 : 27+n]))
					info.Title = "EtherNet/IP 设备: " + name
					info.Detail = append(info.Detail, "产品名称: "+name)
					if strings.Contains(strings.ToLower(name), "controllogix") || strings.Contains(strings.ToLower(name), "compactlogix") {
						info.Device = "罗克韦尔 Allen-Bradley PLC（Logix 系列）"
					}
				}
			}
		}
	}
	if info.Title == "" {
		info.Title = "EtherNet/IP 设备（ListIdentity 应答）"
	}
	return info
}

func probeMQTT(c net.Conn, timeout time.Duration) *probeInfo {
	var txid [2]byte
	_, _ = rand.Read(txid[:])
	cid := "netprobe-" + hex.EncodeToString(txid[:])
	payload := []byte{0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3C}
	payload = append(payload, byte(len(cid)))
	payload = append(payload, []byte(cid)...)
	pkt := append([]byte{0x10, byte(len(payload))}, payload...)
	setDL(c, timeout)
	_, _ = c.Write(pkt)
	raw := readAtMost(c, 16, timeout)
	if len(raw) < 4 || raw[0] != 0x20 {
		return nil
	}
	code := int(raw[3])
	desc := map[int]string{0: "连接已接受（匿名/免鉴权）", 1: "协议版本不支持", 2: "客户端标识被拒绝", 3: "服务不可用", 4: "用户名或密码错误", 5: "未授权"}[code]
	if desc == "" {
		desc = "返回码 " + strconv.Itoa(code)
	}
	return &probeInfo{Protocol: "MQTT", Device: "MQTT Broker（物联网消息服务）", Title: "MQTT Broker · CONNACK " + desc, Detail: []string{"CONNACK 返回码: " + strconv.Itoa(code) + "（" + desc + "）"}, Confidence: "high"}
}

func probeRDP(c net.Conn, timeout time.Duration) *probeInfo {
	req, _ := hex.DecodeString("030000130ee000000000000100080003000000")
	setDL(c, timeout)
	_, _ = c.Write(req)
	raw := readAtMost(c, 64, timeout)
	if len(raw) >= 6 && raw[0] == 0x03 && raw[1] == 0x00 && (raw[5] == 0xD0 || raw[5] == 0xD1) {
		res := "接受连接"
		if raw[5] == 0xD1 {
			res = "拒绝连接（可能要求 NLA）"
		}
		return &probeInfo{Protocol: "RDP (MS-RDPBCGR)", Device: "Windows 远程桌面 / 终端服务器", Title: "RDP 服务 · X.224 Connection Confirm（" + res + "）", Detail: []string{"X.224 协商应答: " + res}, Confidence: "high"}
	}
	return nil
}

func probeRedis(c net.Conn, timeout time.Duration) *probeInfo {
	setDL(c, timeout)
	_, _ = c.Write([]byte("PING\r\n"))
	raw := readAtMost(c, 64, timeout)
	s := string(raw)
	if strings.HasPrefix(s, "+PONG") {
		return &probeInfo{Protocol: "Redis (RESP)", Device: "Redis 内存数据库", Title: "Redis 服务 · PING → +PONG", Detail: []string{"PING 应答: +PONG"}, Confidence: "high"}
	}
	if strings.HasPrefix(s, "-NOAUTH") || strings.HasPrefix(s, "-DENIED") {
		return &probeInfo{Protocol: "Redis (RESP)", Device: "Redis 内存数据库（已启用鉴权）", Title: "Redis 服务 · 需要鉴权", Detail: []string{"PING 应答: " + cleanText(s)}, Confidence: "high"}
	}
	return nil
}

func probeMySQL(c net.Conn, timeout time.Duration) *probeInfo {
	// MySQL 服务端会主动发送握手包
	raw := readAtMost(c, 256, timeout)
	if len(raw) < 6 {
		return nil
	}
	// 4 字节包头 + 1 字节协议版本 0x0a + server version NUL 结尾
	if raw[4] != 0x0a {
		return nil
	}
	rest := raw[5:]
	if i := bytes.IndexByte(rest, 0); i > 0 {
		ver := cleanText(string(rest[:i]))
		return &probeInfo{Protocol: "MySQL", Device: "MySQL / MariaDB 数据库", Title: "MySQL 服务 · " + ver, Detail: []string{"服务端版本: " + ver}, Confidence: "high"}
	}
	return nil
}

func probeSIP(c net.Conn, host string, timeout time.Duration) *probeInfo {
	setDL(c, timeout)
	msg := fmt.Sprintf("OPTIONS sip:%s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-netprobe\r\nMax-Forwards: 0\r\nFrom: <sip:netprobe@localhost>\r\nTo: <sip:%s>\r\nCall-ID: netprobe@localhost\r\nCSeq: 1 OPTIONS\r\nUser-Agent: NetProbe-Fingerprint/1.0\r\nContent-Length: 0\r\n\r\n", host, host)
	_, _ = c.Write([]byte(msg))
	raw := readAtMost(c, 2048, timeout)
	s := string(raw)
	if !strings.HasPrefix(s, "SIP/2.0") {
		return nil
	}
	info := &probeInfo{Protocol: "SIP", Device: "VoIP / 视频会议 / 对讲设备", Title: cleanText(strings.SplitN(s, "\r\n", 2)[0]), Confidence: "high"}
	for _, l := range strings.Split(s, "\r\n") {
		if i := strings.Index(l, ":"); i > 0 {
			k := strings.ToLower(l[:i])
			if k == "server" || k == "user-agent" || k == "allow" {
				info.Detail = append(info.Detail, l[:i]+": "+cleanText(l[i+1:]))
			}
		}
	}
	return info
}

// probeBanner reads a server-first banner (SSH/FTP/SMTP/Telnet/VNC/POP3/IMAP...).
func probeBanner(c net.Conn, port int, timeout time.Duration) *probeInfo {
	raw := readAtMost(c, 512, timeout)
	if len(raw) == 0 {
		return nil
	}
	s := string(raw)
	if info := classifyBannerText(s, port); info != nil {
		return info
	}
	if port == 9100 {
		return nil
	}
	line := cleanText(strings.SplitN(strings.ReplaceAll(s, "\r\n", "\n"), "\n", 2)[0])
	if line == "" {
		return nil
	}
	// 不可识别的服务端先发数据：仅作为低置信度原始 banner
	return &probeInfo{Protocol: "未知应用层协议", Device: "开放服务（返回了非标准 banner）", Title: line, Detail: []string{"Banner: " + line}, Confidence: "low"}
}

var portHints = map[int][2]string{
	102:   {"Siemens S7（端口 102）", "西门子 S7 PLC / 工业网关（未完成 S7 握手）"},
	445:   {"SMB over TCP（端口 445）", "Windows 主机 / Samba 文件共享 / NAS"},
	20000: {"DNP3（端口 20000）", "电力 / 工业远动设备（DNP3 常见端口）"},
	9100:  {"RAW/JetDirect 打印（端口 9100）", "网络打印机（无应用层应答）"},
	502:   {"Modbus TCP（端口 502）", "工业控制设备（未响应设备标识读取，部分设备不支持 FC 0x2B）"},
	161:   {"SNMP（UDP 161）", "网络设备 / 打印机（SNMP 管理）"},
}

func portHint(port int) *probeInfo {
	if h, ok := portHints[port]; ok {
		return &probeInfo{Protocol: h[0], Device: h[1], Title: "端口开放（未见应用层应答）", Confidence: "low"}
	}
	return nil
}

// classifyBannerText classifies a server-first text banner.
func classifyBannerText(s string, port int) *probeInfo {
	line := cleanText(strings.SplitN(strings.ReplaceAll(s, "\r\n", "\n"), "\n", 2)[0])
	if line == "" {
		return nil
	}
	mk := func(proto, dev, conf string, extra ...string) *probeInfo {
		d := []string{"Banner: " + line}
		d = append(d, extra...)
		return &probeInfo{Protocol: proto, Device: dev, Title: line, Detail: d, Confidence: conf}
	}
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(s, "SSH-"):
		dev := "SSH 服务（Linux / Unix / 网络设备 / 跳板机）"
		if strings.Contains(low, "dropbear") {
			dev = "SSH 服务（Dropbear，常见于嵌入式设备 / 路由器 / 摄像头）"
		}
		return mk("SSH", dev, "high")
	case strings.HasPrefix(s, "RFB "):
		return mk("VNC (RFB)", "远程桌面（VNC 服务端）", "high")
	case strings.HasPrefix(s, "220 ") || strings.HasPrefix(s, "220-"):
		if strings.Contains(low, "smtp") || strings.Contains(low, "esmtp") || strings.Contains(low, "mail") || port == 25 || port == 587 {
			return mk("SMTP", "邮件服务（SMTP）", "high")
		}
		return mk("FTP", "FTP 文件服务", "high")
	case strings.HasPrefix(s, "+OK"):
		return mk("POP3", "邮件服务（POP3）", "high")
	case strings.HasPrefix(s, "* OK"):
		return mk("IMAP", "邮件服务（IMAP）", "high")
	case strings.HasPrefix(s, "HTTP/"):
		return mk("HTTP", "Web 服务", "high")
	case strings.HasPrefix(s, "RTSP/"):
		return mk("RTSP", "流媒体 / 网络摄像机", "high")
	case strings.Contains(low, "login:") || strings.Contains(low, "username:"):
		return mk("Telnet", "Telnet 服务（网络设备 / 嵌入式设备 / 交换机）", "medium")
	}
	return nil
}

// genericProbe handles non-standard ports: it tries to recognise the service
// by speaking HTTP and RTSP (each on a fresh connection), then TLS, then a
// passive banner read. All probes are read-only/handshake-level.
func genericProbe(host, ip string, port int, timeout time.Duration) *probeInfo {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	// 1) 服务端先发 banner（SSH / FTP / SMTP / VNC / MySQL / Telnet / POP3 / IMAP ...）
	if c, err := net.DialTimeout("tcp", addr, timeout); err == nil {
		raw := readAtMost(c, 512, 600*time.Millisecond)
		_ = c.Close()
		if len(raw) > 0 {
			if strings.HasPrefix(string(raw), "HTTP/") || strings.HasPrefix(string(raw), "RTSP/") {
				// 极少见：服务端先发协议行，按 HTTP/RTSP 处理
				if strings.HasPrefix(string(raw), "RTSP/") {
					if c2, err := net.DialTimeout("tcp", addr, timeout); err == nil {
						if info := probeRTSP(c2, host, port, timeout); info != nil {
							_ = c2.Close()
							return info
						}
						_ = c2.Close()
					}
				}
			} else if info := classifyBannerText(string(raw), port); info != nil {
				return info
			}
		}
	}
	// 2) HTTP GET（客户端先发）
	if c, err := net.DialTimeout("tcp", addr, timeout); err == nil {
		setDL(c, 800*time.Millisecond)
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetProbe-Fingerprint/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", addr)
		_, _ = c.Write([]byte(req))
		raw := readHTTPResponse(c, 900*time.Millisecond)
		_ = c.Close()
		if bytes.HasPrefix(raw, []byte("HTTP/")) {
			if c2, err := net.DialTimeout("tcp", addr, timeout); err == nil {
				info := probeHTTPPlain(c2, host, port, false, timeout)
				_ = c2.Close()
				if info != nil {
					info.Detail = append(info.Detail, "非标准端口探测（HTTP）")
					return info
				}
			}
		}
		if bytes.HasPrefix(raw, []byte("RTSP/")) {
			if c2, err := net.DialTimeout("tcp", addr, timeout); err == nil {
				if info := probeRTSP(c2, host, port, timeout); info != nil {
					_ = c2.Close()
					info.Detail = append(info.Detail, "非标准端口探测（RTSP）")
					return info
				}
				_ = c2.Close()
			}
		}
	}
	// 3) RTSP OPTIONS（客户端先发）
	if c, err := net.DialTimeout("tcp", addr, timeout); err == nil {
		if info := probeRTSP(c, host, port, 800*time.Millisecond); info != nil {
			_ = c.Close()
			info.Detail = append(info.Detail, "非标准端口探测（RTSP）")
			return info
		}
		_ = c.Close()
	}
	// 4) TLS
	if c, err := net.DialTimeout("tcp", addr, timeout); err == nil {
		if info := probeTLS(host, ip, port, timeout, c); info != nil {
			_ = c.Close()
			info.Protocol = strings.TrimPrefix(info.Protocol, "TLS")
			info.Protocol = "TLS" + info.Protocol
			info.Detail = append(info.Detail, "非标准端口探测（TLS 握手成功）")
			return info
		}
		_ = c.Close()
	}
	return nil
}
