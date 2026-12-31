// Package fingerprint performs protocol-level fingerprinting on open TCP/UDP
// ports: it goes beyond "port open" and identifies what service/device is there
// (HTTP/HTTPS, RTSP cameras, ONVIF, Modbus TCP, Siemens S7, EtherNet/IP, BACnet,
// MQTT, RDP, Redis, MySQL, SIP, SSH/FTP/SMTP/Telnet/VNC banners...).
package fingerprint

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Request describes one fingerprint task.
type Request struct {
	TaskID      string   `json:"taskId"`
	Hosts       []string `json:"hosts"`
	Ports       []int    `json:"ports"`
	TimeoutMs   int      `json:"timeoutMs"`
	Concurrency int      `json:"concurrency"`
}

// Result is the fingerprint outcome for one host:port pair.
type Result struct {
	TaskID     string  `json:"taskId"`
	Host       string  `json:"host"`
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Open       bool    `json:"open"`
	Protocol   string  `json:"protocol"`
	Device     string  `json:"device"`
	Title      string  `json:"title"`
	Detail     string  `json:"detail"`
	Confidence string  `json:"confidence"` // high | medium | low
	ConnectMs  float64 `json:"connectMs"`  // TCP 建连耗时
	ElapsedMs  float64 `json:"elapsedMs"`
	Error      string  `json:"error,omitempty"`
}

// Summary is emitted when a fingerprint task finishes.
type Summary struct {
	TaskID     string   `json:"taskId"`
	HostCount  int      `json:"hostCount"`
	Total      int      `json:"total"`
	Probed     int      `json:"probed"`
	Open       int      `json:"open"`
	Identified int      `json:"identified"` // 协议已识别（confidence != low 或协议非“未知”）
	Hosts      []string `json:"hosts"`
	Ports      []int    `json:"ports"`
	Results    []Result `json:"results"`
	DurationMs float64  `json:"durationMs"`
	Stopped    bool     `json:"stopped"`
	Error      string   `json:"error,omitempty"`
}

// Progress is emitted after each host:port probe.
type Progress struct {
	TaskID string `json:"taskId"`
	Done   int    `json:"done"`
	Total  int    `json:"total"`
	Open   int    `json:"open"`
}

// DefaultPorts is the built-in fingerprint port set covering web, remote
// management, databases, industrial and security/video protocols.
var DefaultPorts = []int{21, 22, 23, 25, 80, 102, 443, 445, 554, 502, 1883, 3306, 3389, 5060, 5900, 6379, 8000, 8080, 8443, 8883, 9100, 44818, 47808}

func isTLSFirstPort(p int) bool {
	switch p {
	case 443, 8443, 9443, 4443, 5061, 993, 995, 465, 8883, 990, 636:
		return true
	}
	return false
}

func isHTTPPort(p int) bool {
	switch p {
	case 80, 81, 8000, 8001, 8008, 8080, 8081, 8088, 8888, 8880, 8082, 8090, 9000, 9001:
		return true
	}
	return false
}

func isBannerPort(p int) bool {
	switch p {
	case 21, 22, 23, 25, 110, 143, 587, 2222, 5900, 5901, 3389:
		return true
	}
	return false
}

// probeOpenConn runs the appropriate probe on an already-connected TCP conn.
func probeOpenConn(host, ip string, port int, timeout time.Duration, conn net.Conn) *probeInfo {
	switch {
	case isTLSFirstPort(port):
		if info := probeTLS(host, ip, port, timeout, conn); info != nil {
			return info
		}
		// TLS 握手失败则回退通用 banner / HTTP
		if isHTTPPort(port) {
			if info := probeHTTPPlain(conn, host, port, false, 1500*time.Millisecond); info != nil && info.Title != "" {
				return info
			}
		}
		return &probeInfo{Protocol: "TLS 端口（握手失败）", Device: "未知服务", Title: "端口开放，但 TLS 握手失败（可能不是 TLS 服务）", Confidence: "low"}
	case isHTTPPort(port):
		return probeHTTPPlain(conn, host, port, false, timeout)
	case port == 554 || port == 8554 || port == 5554 || port == 10554:
		if info := probeRTSP(conn, host, port, timeout); info != nil {
			return info
		}
		if hint := portHint(port); hint != nil {
			return hint
		}
		return &probeInfo{Protocol: "RTSP 端口（未响应）", Device: "流媒体 / 摄像机端口", Title: "端口开放，但未返回 RTSP 响应", Confidence: "low"}
	case port == 502:
		if info := probeModbus(conn, timeout); info != nil {
			return info
		}
	case port == 102:
		if info := probeS7(conn, timeout); info != nil {
			return info
		}
	case port == 44818:
		if info := probeEIP(conn, timeout); info != nil {
			return info
		}
	case port == 1883:
		if info := probeMQTT(conn, timeout); info != nil {
			return info
		}
	case port == 3389:
		if info := probeRDP(conn, timeout); info != nil {
			return info
		}
	case port == 6379:
		if info := probeRedis(conn, timeout); info != nil {
			return info
		}
	case port == 3306:
		if info := probeMySQL(conn, timeout); info != nil {
			return info
		}
	case port == 5060:
		if info := probeSIP(conn, host, timeout); info != nil {
			return info
		}
	case port == 9100:
		if hint := portHint(9100); hint != nil {
			return hint
		}
	case port == 445 || port == 20000:
		if hint := portHint(port); hint != nil {
			return hint
		}
	}
	// 特化端口之外：先按标准端口收集被动 banner；非标准端口做通用协议识别
	if isBannerPort(port) {
		if info := probeBanner(conn, port, 900*time.Millisecond); info != nil {
			return info
		}
		if hint := portHint(port); hint != nil {
			return hint
		}
		return &probeInfo{Protocol: portProtoName(port), Device: "未知服务（端口开放但无响应）", Title: "端口开放，未在超时内返回 banner", Confidence: "low"}
	}
	if !isKnownPort(port) {
		if info := genericProbe(host, ip, port, timeout); info != nil {
			return info
		}
	}
	if info := probeBanner(conn, port, 600*time.Millisecond); info != nil {
		return info
	}
	if hint := portHint(port); hint != nil {
		return hint
	}
	return &probeInfo{Protocol: "未知 TCP 服务", Device: "未知服务", Title: "端口开放，未识别出应用层协议", Confidence: "low"}
}

func isKnownPort(p int) bool {
	switch p {
	case 502, 102, 44818, 1883, 3389, 6379, 3306, 5060, 9100, 445, 20000, 47808:
		return true
	}
	return false
}

func portProtoName(p int) string {
	switch p {
	case 21:
		return "FTP 端口"
	case 22, 2222:
		return "SSH 端口"
	case 23:
		return "Telnet 端口"
	case 25, 587:
		return "SMTP 端口"
	case 110:
		return "POP3 端口"
	case 143:
		return "IMAP 端口"
	case 5900, 5901:
		return "VNC 端口"
	}
	return "TCP 服务"
}

func probeTCP(host, ip string, port int, timeout time.Duration) Result {
	res := Result{Host: host, IP: ip, Port: port}
	start := time.Now()
	if port == 47808 {
		res.Open, res.Protocol, res.Device, res.Title, res.Detail, res.Confidence = probeBACnetUDP(ip, timeout)
		res.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000
		if res.Open && res.Protocol == "" {
			res.Protocol = "BACnet/IP 端口（未响应 Who-Is）"
			res.Device = "楼宇自控设备端口（UDP 47808）"
			res.Title = "UDP 47808 端口可达但未返回 I-Am（部分设备需单播 Who-Is 或未启用）"
			res.Confidence = "low"
		}
		return res
	}
	d := net.Dialer{Timeout: timeout}
	cstart := time.Now()
	conn, err := d.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		res.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000
		return res
	}
	res.Open = true
	res.ConnectMs = float64(time.Since(cstart).Microseconds()) / 1000
	defer conn.Close()
	info := probeOpenConn(host, ip, port, timeout, conn)
	if info == nil {
		info = &probeInfo{Protocol: "未知 TCP 服务", Device: "未知服务", Title: "端口开放（未识别）", Confidence: "low"}
	}
	res.Protocol = info.Protocol
	res.Device = info.Device
	res.Title = info.Title
	res.Detail = strings.Join(info.Detail, "\n")
	res.Confidence = info.Confidence
	if res.Confidence == "" {
		res.Confidence = "low"
	}
	res.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000
	return res
}

// probeBACnetUDP sends a BACnet/IP Who-Is broadcast-style request (unconfirmed
// request, no parameters) and parses the first I-Am to read device instance/vendor.
func probeBACnetUDP(ip string, timeout time.Duration) (open bool, protocol, device, title, detail, conf string) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "47808"), timeout)
	if err != nil {
		return
	}
	defer conn.Close()
	// BVLC: 0x81 0x0A (original-broadcast) len=8 | NPDU: 01 20 FF FF 00 FF | APDU: 10 08 (Who-Is)
	whoIs := []byte{0x81, 0x0a, 0x00, 0x08, 0x01, 0x20, 0xff, 0xff, 0x00, 0xff, 0x10, 0x08}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(whoIs); err != nil {
		return
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n < 12 || buf[0] != 0x81 {
		// UDP 无连接：写成功但无应答时不能证明端口开放
		return
	}
	pkt := buf[:n]
	protocol = "BACnet/IP"
	device = "楼宇自控 / 暖通空调设备（BACnet）"
	conf = "high"
	title = "BACnet 设备（响应 Who-Is I-Am）"
	// 在 NPDU 之后找 APDU 0x10 0x00 (I-Am)
	for i := 4; i+9 < len(pkt); i++ {
		if pkt[i] == 0x10 && pkt[i+1] == 0x00 {
			objID := binary.BigEndian.Uint32(pkt[i+2 : i+6])
			inst := objID & 0x3FFFFF
			vendor := binary.BigEndian.Uint16(pkt[len(pkt)-2 : len(pkt)])
			title = fmt.Sprintf("BACnet 设备 · Device %d · Vendor %d", inst, vendor)
			detail = fmt.Sprintf("BACnet Device 实例: %d\nVendor ID: %d", inst, vendor)
			break
		}
	}
	return true, protocol, device, title, detail, conf
}

// Run executes a fingerprint task, emitting fp:result / fp:progress / fp:done.
func Run(ctx context.Context, req Request, emit func(string, any)) {
	start := time.Now()
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	if timeout > 8*time.Second {
		timeout = 8 * time.Second
	}
	conc := req.Concurrency
	if conc <= 0 {
		conc = 32
	}
	if conc > 128 {
		conc = 128
	}
	sum := Summary{TaskID: req.TaskID, Results: []Result{}, Hosts: []string{}, Ports: []int{}}

	type job struct {
		host string
		ip   string
		port int
	}
	// 先按主机归并端口：普通主机探测全部模板端口；"host:port" 只探测指定的那个端口
	var hostOrder []string
	hostPorts := map[string][]int{}
	seenPort := map[int]bool{}
	addPort := func(h string, p int) {
		if p <= 0 || p > 65535 {
			return
		}
		for _, x := range hostPorts[h] {
			if x == p {
				return
			}
		}
		hostPorts[h] = append(hostPorts[h], p)
		if !seenPort[p] {
			seenPort[p] = true
			sum.Ports = append(sum.Ports, p)
		}
	}
	touch := func(h string) {
		if _, ok := hostPorts[h]; !ok {
			hostPorts[h] = []int{}
			hostOrder = append(hostOrder, h)
		}
	}
	for _, raw := range req.Hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if host, ps, err := net.SplitHostPort(h); err == nil {
			if pn, e2 := strconv.Atoi(ps); e2 == nil && pn > 0 && pn < 65536 {
				touch(host)
				addPort(host, pn)
				continue
			}
		}
		touch(h)
		for _, p := range req.Ports {
			addPort(h, p)
		}
	}
	sort.Ints(sum.Ports)
	sum.Hosts = hostOrder
	sum.HostCount = len(hostOrder)

	// 域名解析并行进行，避免多个域名串行等待 DNS
	type resolved struct {
		ip  string
		err bool
	}
	res := make([]resolved, len(hostOrder))
	var rwg sync.WaitGroup
	for i, h := range hostOrder {
		rwg.Add(1)
		go func(i int, h string) {
			defer rwg.Done()
			ips, err := resolveIPv4(h)
			if err != nil || len(ips) == 0 {
				res[i] = resolved{err: true}
				return
			}
			res[i] = resolved{ip: ips[0].String()}
		}(i, h)
	}
	rwg.Wait()

	var jobs []job
	var failed []Result
	for i, h := range hostOrder {
		ports := append([]int(nil), hostPorts[h]...)
		sort.Ints(ports)
		if res[i].err {
			failed = append(failed, Result{TaskID: req.TaskID, Host: h, Error: "域名解析失败"})
			continue
		}
		for _, p := range ports {
			jobs = append(jobs, job{host: h, ip: res[i].ip, port: p})
		}
	}
	sum.Total = len(jobs)
	if len(jobs) == 0 {
		sum.Results = failed
		sum.Error = "没有可探测的目标（请填写主机与端口）"
		sum.DurationMs = float64(time.Since(start).Milliseconds())
		emit("fp:done", sum)
		return
	}
	if len(failed) > 0 {
		sum.Results = append(sum.Results, failed...)
	}

	var mu sync.Mutex
	var done, open int32
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for _, j := range jobs {
		select {
		case <-ctx.Done():
			goto wait
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			r := probeTCP(j.host, j.ip, j.port, timeout)
			r.TaskID = req.TaskID
			d := atomic.AddInt32(&done, 1)
			if r.Open {
				atomic.AddInt32(&open, 1)
			}
			if r.Open || r.Error != "" {
				emit("fp:result", r)
			}
			mu.Lock()
			sum.Results = append(sum.Results, r)
			mu.Unlock()
			emit("fp:progress", Progress{TaskID: req.TaskID, Done: int(d), Total: len(jobs), Open: int(atomic.LoadInt32(&open))})
		}(j)
	}
wait:
	wg.Wait()
	sum.Stopped = ctx.Err() != nil && int(atomic.LoadInt32(&done)) < len(jobs)
	sum.Probed = int(atomic.LoadInt32(&done))
	sum.Open = int(atomic.LoadInt32(&open))
	for _, r := range sum.Results {
		if r.Open && r.Confidence != "" && r.Confidence != "low" {
			sum.Identified++
		}
	}
	sort.Slice(sum.Results, func(i, j int) bool {
		a, b := sum.Results[i], sum.Results[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		return a.Port < b.Port
	})
	sum.DurationMs = float64(time.Since(start).Milliseconds())
	emit("fp:done", sum)
}

func resolveIPv4(host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return []net.IP{v4}, nil
		}
		return []net.IP{ip}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	var v4 []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		}
	}
	if len(v4) == 0 {
		return ips, nil
	}
	return v4, nil
}
