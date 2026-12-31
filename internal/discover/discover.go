// Package discover implements passive LAN device discovery by listening to
// mDNS, SSDP (UPnP), WS-Discovery (ONVIF/WSD) and LLMNR traffic, optionally
// sending standard lightweight queries to solicit responses. No driver or
// administrator rights are required.
package discover

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"

	"netprobe/internal/scan"
	"netprobe/internal/sysinfo"
	"netprobe/internal/winapi"
)

// Request describes a passive discovery task.
type Request struct {
	TaskID      string   `json:"taskId"`
	DurationSec int      `json:"durationSec"` // 监听时长（秒），默认 8，范围 3~30
	Adapters    []string `json:"adapters,omitempty"`
	Active      bool     `json:"active"` // 同时发送 SSDP M-SEARCH / mDNS 查询 / WS-Discovery Probe
}

// Device is one discovered LAN device.
type Device struct {
	IP       string   `json:"ip"`
	MAC      string   `json:"mac,omitempty"`
	Vendor   string   `json:"vendor,omitempty"`
	Name     string   `json:"name,omitempty"`
	Model    string   `json:"model,omitempty"`
	Services []string `json:"services,omitempty"`
	Sources  []string `json:"sources"`
	Detail   string   `json:"detail,omitempty"`
	LastSeen string   `json:"lastSeen,omitempty"`
}

// Progress is emitted periodically while listening.
type Progress struct {
	TaskID     string `json:"taskId"`
	ElapsedMs  int    `json:"elapsedMs"`
	DurationMs int    `json:"durationMs"`
	Devices    int    `json:"devices"`
}

// Summary is emitted when discovery finishes.
type Summary struct {
	TaskID      string         `json:"taskId"`
	StartedAt   string         `json:"startedAt"`
	DurationMs  float64        `json:"durationMs"`
	DurationSec int            `json:"durationSec"`
	Devices     []Device       `json:"devices"`
	Counts      map[string]int `json:"counts"`
	Notes       []string       `json:"notes,omitempty"`
	Stopped     bool           `json:"stopped"`
	Error       string         `json:"error,omitempty"`
}

var (
	mdnsGroup = net.IPv4(224, 0, 0, 251)
	ssdpGroup = net.IPv4(239, 255, 255, 250)
	llmnrGrp  = net.IPv4(224, 0, 0, 252)
)

/* ============================ aggregator ============================ */

type srvRec struct {
	Instance string
	Service  string
	Port     int
}

type agg struct {
	mu        sync.Mutex
	devices   map[string]*Device
	rank      map[string]int // name quality rank per IP
	lastSig   map[string]string
	hostIP    map[string]string        // lower(hostname) -> ip
	srvByHost map[string][]srvRec      // lower(target host) -> srv records
	instHost  map[string]string        // lower(instance full) -> lower(host)
	hostInsts map[string][]string      // lower(host) -> instance full names
	txtByInst map[string]map[string]string
	ptrSvc    map[string]string // lower(instance full) -> service type
	emitFn    func(Device)
}

func newAgg(emit func(Device)) *agg {
	return &agg{
		devices:   map[string]*Device{},
		rank:      map[string]int{},
		lastSig:   map[string]string{},
		hostIP:    map[string]string{},
		srvByHost: map[string][]srvRec{},
		instHost:  map[string]string{},
		hostInsts: map[string][]string{},
		txtByInst: map[string]map[string]string{},
		ptrSvc:    map[string]string{},
		emitFn:    emit,
	}
}

func nowClock() string { return time.Now().Format("15:04:05") }

func cloneDevice(d Device) Device {
	c := d
	c.Services = append([]string(nil), d.Services...)
	c.Sources = append([]string(nil), d.Sources...)
	return c
}

func addSource(d *Device, s string) {
	if s == "" {
		return
	}
	for _, x := range d.Sources {
		if x == s {
			return
		}
	}
	d.Sources = append(d.Sources, s)
}

func addService(d *Device, s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	for _, x := range d.Services {
		if x == s {
			return
		}
	}
	if len(d.Services) < 16 {
		d.Services = append(d.Services, s)
	}
}

func appendDetail(existing, add string) string {
	add = strings.TrimSpace(add)
	if add == "" {
		return existing
	}
	if existing == "" {
		return add
	}
	for _, p := range strings.Split(existing, "；") {
		if p == add {
			return existing
		}
	}
	if len(existing) > 500 {
		return existing
	}
	return existing + "；" + add
}

func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func dedupeJoin(parts []string, sep string) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		p = cleanText(p)
		if p == "" {
			continue
		}
		lp := strings.ToLower(p)
		if seen[lp] {
			continue
		}
		seen[lp] = true
		out = append(out, p)
	}
	return strings.Join(out, sep)
}

func (a *agg) ensureLocked(ip, source string) *Device {
	d := a.devices[ip]
	if d == nil {
		d = &Device{IP: ip}
		a.devices[ip] = d
	}
	addSource(d, source)
	return d
}

func (a *agg) setNameLocked(d *Device, name string, rank int) {
	name = cleanText(name)
	if name == "" {
		return
	}
	if rank >= a.rank[d.IP] {
		d.Name = name
		a.rank[d.IP] = rank
	}
}

func (a *agg) applyTXTLocked(d *Device, txt map[string]string) {
	if fn := cleanText(txt["fn"]); fn != "" {
		a.setNameLocked(d, fn, 4)
	}
	var parts []string
	for _, k := range []string{"model", "modelname", "md", "product", "ty"} {
		if v := cleanText(txt[k]); v != "" {
			parts = append(parts, v)
		}
	}
	if m := dedupeJoin(parts, " "); m != "" {
		if d.Model == "" {
			d.Model = m
		} else if !strings.Contains(strings.ToLower(d.Model), strings.ToLower(m)) {
			d.Model = d.Model + " / " + m
		}
	}
}

// emitLocked emits the device snapshot when its visible content changed.
func (a *agg) emitLocked(d *Device) {
	if d.LastSeen == "" {
		d.LastSeen = nowClock()
	}
	sig := fmt.Sprintf("%s|%s|%s|%s|%v|%v", d.Name, d.Model, d.MAC, d.Detail, d.Services, d.Sources)
	if a.lastSig[d.IP] == sig {
		return
	}
	a.lastSig[d.IP] = sig
	if a.emitFn != nil {
		a.emitFn(cloneDevice(*d))
	}
}

func (a *agg) onSSDP(srcIP string, info *ssdpInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.ensureLocked(srcIP, "SSDP")
	if info.Server != "" {
		d.Detail = appendDetail(d.Detail, "Server: "+cleanText(info.Server))
	}
	typ := info.NT
	if typ == "" {
		if i := strings.Index(info.USN, "::"); i >= 0 && i+2 < len(info.USN) {
			typ = info.USN[i+2:]
		}
	}
	if lbl := ssdpTypeLabel(typ); lbl != "" {
		addService(d, lbl)
	}
	d.LastSeen = nowClock()
	a.emitLocked(d)
}

func (a *agg) onUPnP(ip, location string, ui *upnpDeviceInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.ensureLocked(ip, "SSDP")
	if fn := cleanText(ui.FriendlyName); fn != "" {
		a.setNameLocked(d, fn, 5)
	}
	m := dedupeJoin([]string{ui.Manufacturer, ui.ModelName, ui.ModelNumber}, " ")
	if m != "" {
		if d.Model == "" {
			d.Model = m
		} else if !strings.Contains(strings.ToLower(d.Model), strings.ToLower(m)) {
			d.Model = m + " / " + d.Model
		}
	}
	if lbl := ssdpTypeLabel(ui.DeviceType); lbl != "" {
		addService(d, lbl)
	}
	d.Detail = appendDetail(d.Detail, "描述文档: "+location)
	d.LastSeen = nowClock()
	a.emitLocked(d)
}

func (a *agg) onWSD(ip string, m wsdDevice) {
	if ip == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.ensureLocked(ip, "WS-Discovery")
	if m.Name != "" {
		a.setNameLocked(d, m.Name, 6)
	}
	if hw := cleanText(m.Model); hw != "" {
		if d.Model == "" {
			d.Model = "硬件型号: " + hw
		} else if !strings.Contains(strings.ToLower(d.Model), strings.ToLower(hw)) {
			d.Model = d.Model + " / 硬件型号: " + hw
		}
	}
	addService(d, m.Kind)
	for _, x := range m.Detail {
		d.Detail = appendDetail(d.Detail, x)
	}
	d.LastSeen = nowClock()
	a.emitLocked(d)
}

// onDNS merges mDNS / LLMNR records into the device map.
func (a *agg) onDNS(srcIP, src string, rrs []dnsRR) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// pass 0: map service instances to their service type via PTR records
	for _, rr := range rrs {
		if rr.Type != dnsTypePTR || rr.Target == "" {
			continue
		}
		nm := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
		if nm == "_services._dns-sd._udp.local" || nm == "_services._dns-sd._udp" {
			continue
		}
		if !isServiceTypeName(nm) {
			continue
		}
		inst := strings.ToLower(strings.TrimSuffix(rr.Target, "."))
		if _, ok := a.ptrSvc[inst]; !ok {
			a.ptrSvc[inst] = strings.TrimSuffix(rr.Name, ".")
		}
	}

	touched := map[string]bool{}
	for _, rr := range rrs {
		switch rr.Type {
		case dnsTypeA:
			if rr.IP == "" || net.ParseIP(rr.IP).To4() == nil {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
			if host == "" || strings.HasPrefix(host, "_") {
				continue
			}
			a.hostIP[host] = rr.IP
			d := a.ensureLocked(rr.IP, src)
			rank := 2
			if src == "LLMNR" {
				rank = 1
			}
			name := strings.TrimSuffix(rr.Name, ".")
			name = strings.TrimSuffix(strings.TrimSuffix(name, ".local"), ".LOCAL")
			a.setNameLocked(d, name, rank)
			for _, sr := range a.srvByHost[host] {
				addService(d, sr.Service)
				if sr.Instance != "" {
					a.setNameLocked(d, sr.Instance, 3)
				}
				if sr.Port > 0 && sr.Service != "" {
					d.Detail = appendDetail(d.Detail, fmt.Sprintf("%s 端口 %d", sr.Service, sr.Port))
				}
			}
			if txts, ok := a.txtByInst[host]; ok {
				a.applyTXTLocked(d, txts)
			}
			for _, instFull := range a.hostInsts[host] {
				if txt := a.txtByInst[instFull]; txt != nil {
					a.applyTXTLocked(d, txt)
				}
			}
			d.LastSeen = nowClock()
			touched[rr.IP] = true

		case dnsTypeSRV:
			if rr.Target == "" {
				continue
			}
			instFull := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
			host := strings.ToLower(strings.TrimSuffix(rr.Target, "."))
			label := ""
			if st, ok := a.ptrSvc[instFull]; ok {
				label = serviceLabel(st)
			}
			if label == "" {
				label = serviceFromInstance(rr.Name)
			}
			rec := srvRec{Instance: firstLabel(rr.Name), Service: label, Port: rr.Port}
			a.instHost[instFull] = host
			hasInst := false
			for _, x := range a.hostInsts[host] {
				if x == instFull {
					hasInst = true
					break
				}
			}
			if !hasInst && len(a.hostInsts[host]) < 16 {
				a.hostInsts[host] = append(a.hostInsts[host], instFull)
			}
			found := false
			for _, x := range a.srvByHost[host] {
				if x == rec {
					found = true
					break
				}
			}
			if !found && len(a.srvByHost[host]) < 32 {
				a.srvByHost[host] = append(a.srvByHost[host], rec)
			}
			if ip, ok := a.hostIP[host]; ok {
				d := a.ensureLocked(ip, src)
				addService(d, label)
				if rec.Instance != "" {
					a.setNameLocked(d, rec.Instance, 3)
				}
				if txt := a.txtByInst[instFull]; txt != nil {
					a.applyTXTLocked(d, txt)
				}
				if rr.Port > 0 && label != "" {
					d.Detail = appendDetail(d.Detail, fmt.Sprintf("%s 端口 %d", label, rr.Port))
				}
				d.LastSeen = nowClock()
				touched[ip] = true
			}

		case dnsTypeTXT:
			instFull := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
			if rr.TXT == nil {
				continue
			}
			if a.txtByInst[instFull] == nil {
				a.txtByInst[instFull] = map[string]string{}
			}
			for k, v := range rr.TXT {
				a.txtByInst[instFull][k] = v
			}
			if host, ok := a.instHost[instFull]; ok {
				if ip, ok2 := a.hostIP[host]; ok2 {
					d := a.ensureLocked(ip, src)
					a.applyTXTLocked(d, rr.TXT)
					d.LastSeen = nowClock()
					touched[ip] = true
				}
			}
		}
	}
	for ip := range touched {
		if d := a.devices[ip]; d != nil {
			a.emitLocked(d)
		}
	}
}

// onNBNS merges a NetBIOS node status response (hostname + suffixes).
func (a *agg) onNBNS(srcIP, name string, suffixes []string) {
	if name == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.ensureLocked(srcIP, "NBNS")
	a.setNameLocked(d, name, 2)
	addService(d, "NetBIOS 主机")
	if len(suffixes) > 0 {
		n := len(suffixes)
		if n > 4 {
			n = 4
		}
		d.Detail = appendDetail(d.Detail, "NetBIOS 名称: "+strings.Join(suffixes[:n], "、"))
	}
	d.LastSeen = nowClock()
	a.emitLocked(d)
}

// nbnsTargets returns the subnet-directed broadcast address of each local IPv4 adapter.
func nbnsTargets(info sysinfo.SysInfo, ifaces []net.Interface) []*net.UDPAddr {
	allowed := map[string]bool{}
	for _, f := range ifaces {
		allowed[f.Name] = true
	}
	var out []*net.UDPAddr
	seen := map[string]bool{}
	for _, a := range info.Adapters {
		if !a.Up || a.Loopback || !allowed[a.Name] {
			continue
		}
		for _, v := range a.IPv4 {
			if v.IP == "" || strings.HasPrefix(v.IP, "169.254.") {
				continue
			}
			ip := net.ParseIP(v.IP).To4()
			mask := net.ParseIP(v.Mask).To4()
			if ip == nil || mask == nil {
				continue
			}
			bc := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bc[i] = ip[i] | ^mask[i]
			}
			s := bc.String()
			if seen[s] || bc.Equal(net.IPv4bcast) {
				continue
			}
			seen[s] = true
			out = append(out, &net.UDPAddr{IP: bc, Port: 137})
		}
	}
	return out
}

func (a *agg) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.devices)
}

func (a *agg) snapshot() []Device {
	a.mu.Lock()
	out := make([]Device, 0, len(a.devices))
	for _, d := range a.devices {
		out = append(out, cloneDevice(*d))
	}
	a.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	for i := range out {
		sort.Slice(out[i].Sources, func(x, y int) bool { return out[i].Sources[x] < out[i].Sources[y] })
	}
	return out
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

/* ============================ active probes ============================ */

func ssdpMSearch() []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\nUSER-AGENT: NetProbe/1.4 UPnP/1.0\r\n\r\n")
}

func wsdProbe() []byte {
	const msg = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<e:Header><w:MessageID>uuid:6b1c1a7e-6e2f-4c39-9b33-6e6574707262</w:MessageID>` +
		`<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>` +
		`<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>` +
		`<e:Body><d:Probe/></e:Body></e:Envelope>`
	return []byte(msg)
}

// mdnsQuery builds a DNS query for PTR records of the given names.
func mdnsQuery(names ...string) []byte {
	buf := make([]byte, 12)
	buf[5] = byte(len(names))
	for _, name := range names {
		for _, lbl := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if lbl == "" || len(lbl) > 63 {
				continue
			}
			buf = append(buf, byte(len(lbl)))
			buf = append(buf, lbl...)
		}
		buf = append(buf, 0)
		buf = append(buf, 0, dnsTypePTR)
		buf = append(buf, 0, 1) // IN
	}
	return buf
}

var mdnsQueryNames = []string{
	"_services._dns-sd._udp.local",
	"_http._tcp.local",
	"_https._tcp.local",
	"_rtsp._tcp.local",
	"_ipp._tcp.local",
	"_airplay._tcp.local",
	"_googlecast._tcp.local",
	"_workstation._tcp.local",
	"_device-info._tcp.local",
	"_onvif._tcp.local",
}

func multicastSendLoop(ctx context.Context, pc *ipv4.PacketConn, ifaces []net.Interface, msg []byte, dst *net.UDPAddr, ttl int, interval time.Duration) {
	_ = pc.SetMulticastTTL(ttl)
	send := func() {
		for i := range ifaces {
			_ = pc.SetMulticastInterface(&ifaces[i])
			_, _ = pc.WriteTo(msg, nil, dst)
		}
	}
	send()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}

/* ============================ sockets / Run ============================ */

// listenGroup opens one UDP socket bound to group:port and joins the group on all ifaces.
func listenGroup(ifaces []net.Interface, group net.IP, port int) (*net.UDPConn, error) {
	gaddr := &net.UDPAddr{IP: group, Port: port}
	c, err := net.ListenMulticastUDP("udp4", &ifaces[0], gaddr)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(1 << 20)
	if len(ifaces) > 1 {
		pc := ipv4.NewPacketConn(c)
		for i := 1; i < len(ifaces); i++ {
			_ = pc.JoinGroup(&ifaces[i], gaddr)
		}
	}
	return c, nil
}

func pickIfaces(info sysinfo.SysInfo, wanted []string) []net.Interface {
	want := map[string]bool{}
	for _, w := range wanted {
		if w = strings.TrimSpace(w); w != "" {
			want[w] = true
		}
	}
	ifs, _ := net.Interfaces()
	byName := map[string]net.Interface{}
	byIdx := map[int]net.Interface{}
	for _, f := range ifs {
		byName[f.Name] = f
		byIdx[f.Index] = f
	}
	var out []net.Interface
	seen := map[int]bool{}
	for _, a := range info.Adapters {
		if !a.Up || a.Loopback {
			continue
		}
		hasReal := false
		for _, v := range a.IPv4 {
			if v.IP != "" && !strings.HasPrefix(v.IP, "169.254.") {
				hasReal = true
				break
			}
		}
		if !hasReal {
			continue
		}
		if len(want) > 0 && !want[a.Name] {
			continue
		}
		var f net.Interface
		var ok bool
		if f, ok = byName[a.Name]; !ok {
			f, ok = byIdx[a.Index]
		}
		if ok && !seen[f.Index] {
			seen[f.Index] = true
			out = append(out, f)
		}
	}
	return out
}

func isPrivateV4(ip net.IP) bool {
	v := ip.To4()
	if v == nil {
		return false
	}
	switch {
	case v[0] == 10:
		return true
	case v[0] == 172 && v[1] >= 16 && v[1] <= 31:
		return true
	case v[0] == 192 && v[1] == 168:
		return true
	case v[0] == 169 && v[1] == 254:
		return true
	case v[0] == 100 && v[1] >= 64 && v[1] <= 127:
		return true
	}
	return false
}

func localNetsOf(info sysinfo.SysInfo) []*net.IPNet {
	var out []*net.IPNet
	for _, s := range info.LocalSubnets {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// enrichMAC fills MAC/Vendor for devices on the local link via ARP.
func enrichMAC(ctx context.Context, devices []Device, nets []*net.IPNet) {
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range devices {
		if devices[i].MAC != "" {
			continue
		}
		ip := net.ParseIP(devices[i].IP).To4()
		if ip == nil || !inNets(ip, nets) {
			continue
		}
		wg.Add(1)
		go func(i int, ip net.IP) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			ch := make(chan net.HardwareAddr, 1)
			go func() {
				if mac, err := winapi.SendARP(ip); err == nil && len(mac) == 6 {
					ch <- mac
				} else {
					ch <- nil
				}
			}()
			select {
			case mac := <-ch:
				if mac != nil {
					s := strings.ToUpper(mac.String())
					devices[i].MAC = s
					devices[i].Vendor = scan.VendorByMAC(s)
				}
			case <-time.After(400 * time.Millisecond):
			}
		}(i, ip)
	}
	wg.Wait()
}

// Run listens for LAN discovery protocols for DurationSec seconds.
// Streams events: discover:device (per device update), discover:progress, discover:done.
func Run(ctx context.Context, req Request, emit func(string, any)) {
	started := time.Now()
	sum := Summary{
		TaskID:    req.TaskID,
		StartedAt: started.Format("2006-01-02 15:04:05"),
		Counts:    map[string]int{},
		Devices:   []Device{},
	}
	if req.DurationSec <= 0 {
		req.DurationSec = 8
	}
	if req.DurationSec < 3 {
		req.DurationSec = 3
	}
	if req.DurationSec > 30 {
		req.DurationSec = 30
	}
	sum.DurationSec = req.DurationSec
	info := sysinfo.Get()
	ifaces := pickIfaces(info, req.Adapters)
	if len(ifaces) == 0 {
		sum.Error = "未找到已启用且有 IPv4 地址的网卡，无法进行被动发现"
		sum.DurationMs = float64(time.Since(started).Milliseconds())
		emit("discover:done", sum)
		return
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	a := newAgg(func(d Device) { emit("discover:device", d) })

	var mu sync.Mutex
	var conns []*net.UDPConn
	var notes []string
	addNote := func(s string) {
		mu.Lock()
		for _, x := range notes {
			if x == s {
				mu.Unlock()
				return
			}
		}
		notes = append(notes, s)
		mu.Unlock()
	}
	addConn := func(c *net.UDPConn) {
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
	}
	closeAll := func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}

	var wg sync.WaitGroup
	startReader := func(c *net.UDPConn, handler func(data []byte, src *net.UDPAddr)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64*1024)
			for {
				n, src, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if n <= 0 || src == nil {
					continue
				}
				pkt := make([]byte, n)
				copy(pkt, buf[:n])
				func() {
					defer func() { _ = recover() }()
					handler(pkt, src)
				}()
			}
		}()
	}

	// ---- mDNS ----
	if c, err := listenGroup(ifaces, mdnsGroup, 5353); err != nil {
		addNote("mDNS 监听失败：" + err.Error())
	} else {
		addConn(c)
		startReader(c, func(data []byte, src *net.UDPAddr) {
			rrs, _, ok := parseDNSMessage(data)
			if !ok || len(rrs) == 0 {
				return
			}
			a.onDNS(src.IP.String(), "mDNS", rrs)
		})
		if req.Active {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pc := ipv4.NewPacketConn(c)
				multicastSendLoop(runCtx, pc, ifaces, mdnsQuery(mdnsQueryNames...), &net.UDPAddr{IP: mdnsGroup, Port: 5353}, 255, 2*time.Second)
			}()
		}
	}

	// ---- SSDP ----
	ssdpClient := &http.Client{
		Timeout: 1500 * time.Millisecond,
		Transport: &http.Transport{
			Proxy:             nil, // LAN only: never go through a system proxy
			DisableKeepAlives: true,
		},
	}
	var fetchedMu sync.Mutex
	fetched := map[string]bool{}
	handleSSDP := func(data []byte, src *net.UDPAddr) {
		info, ok := parseSSDP(data)
		if !ok {
			return
		}
		srcIP := src.IP.String()
		a.onSSDP(srcIP, info)
		loc := strings.TrimSpace(info.Location)
		if loc == "" || !strings.HasPrefix(strings.ToLower(loc), "http://") {
			return
		}
		u, err := url.Parse(loc)
		if err != nil || u.Hostname() == "" {
			return
		}
		hostIP := net.ParseIP(u.Hostname())
		if hostIP == nil || hostIP.To4() == nil || !isPrivateV4(hostIP) {
			return
		}
		fetchedMu.Lock()
		if fetched[loc] {
			fetchedMu.Unlock()
			return
		}
		fetched[loc] = true
		fetchedMu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			httpReq, rerr := http.NewRequestWithContext(runCtx, "GET", loc, nil)
			if rerr != nil {
				return
			}
			resp, derr := ssdpClient.Do(httpReq)
			if derr != nil {
				return
			}
			defer resp.Body.Close()
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			if rerr != nil || len(body) == 0 {
				return
			}
			if ui := parseUPnPXML(body); ui != nil {
				a.onUPnP(hostIP.To4().String(), loc, ui)
			}
		}()
	}
	if c, err := listenGroup(ifaces, ssdpGroup, 1900); err != nil {
		addNote("SSDP 监听(1900)失败：" + err.Error())
	} else {
		addConn(c)
		startReader(c, handleSSDP)
	}
	if req.Active {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err == nil {
			addConn(c)
			startReader(c, handleSSDP)
			wg.Add(1)
			go func() {
				defer wg.Done()
				pc := ipv4.NewPacketConn(c)
				multicastSendLoop(runCtx, pc, ifaces, ssdpMSearch(), &net.UDPAddr{IP: ssdpGroup, Port: 1900}, 4, 2*time.Second)
			}()
		} else {
			addNote("SSDP 主动询问失败：" + err.Error())
		}
	}

	// ---- WS-Discovery ----
	handleWSD := func(data []byte, src *net.UDPAddr) {
		srcIP := src.IP.String()
		for _, m := range parseWSD(data, srcIP) {
			a.onWSD(m.IP, m)
		}
	}
	if c, err := listenGroup(ifaces, ssdpGroup, 3702); err != nil {
		addNote("WS-Discovery 监听(3702)失败：" + err.Error())
	} else {
		addConn(c)
		startReader(c, handleWSD)
	}
	if req.Active {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err == nil {
			addConn(c)
			startReader(c, handleWSD)
			wg.Add(1)
			go func() {
				defer wg.Done()
				pc := ipv4.NewPacketConn(c)
				multicastSendLoop(runCtx, pc, ifaces, wsdProbe(), &net.UDPAddr{IP: ssdpGroup, Port: 3702}, 2, 2*time.Second)
			}()
		} else {
			addNote("WS-Discovery 主动询问失败：" + err.Error())
		}
	}

	// ---- LLMNR ----
	if c, err := listenGroup(ifaces, llmnrGrp, 5355); err != nil {
		addNote("LLMNR 监听(5355)失败：" + err.Error())
	} else {
		addConn(c)
		startReader(c, func(data []byte, src *net.UDPAddr) {
			rrs, _, ok := parseDNSMessage(data)
			if !ok || len(rrs) == 0 {
				return
			}
			a.onDNS(src.IP.String(), "LLMNR", rrs)
		})
	}

	// ---- NBNS (NetBIOS 名称服务, 主动 NBSTAT 广播查询 Windows 主机名) ----
	if req.Active {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err == nil {
			if rc, cerr := c.SyscallConn(); cerr == nil {
				_ = rc.Control(func(fd uintptr) {
					_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
				})
			}
			addConn(c)
			startReader(c, func(data []byte, src *net.UDPAddr) {
				if name, suffixes, ok := parseNBNS(data); ok {
					a.onNBNS(src.IP.String(), name, suffixes)
				}
			})
			targets := nbnsTargets(info, ifaces)
			if len(targets) > 0 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					q := nbnsQuery()
					send := func() {
						for _, t := range targets {
							_, _ = c.WriteToUDP(q, t)
						}
					}
					send()
					tk := time.NewTicker(2500 * time.Millisecond)
					defer tk.Stop()
					for {
						select {
						case <-runCtx.Done():
							return
						case <-tk.C:
							send()
						}
					}
				}()
			}
		} else {
			addNote("NBNS 主动询问失败：" + err.Error())
		}
	}

	// ---- listen window ----
	dur := time.Duration(req.DurationSec) * time.Second
	deadline := time.NewTimer(dur)
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	stopped := false
loop:
	for {
		select {
		case <-ctx.Done():
			stopped = true
			break loop
		case <-deadline.C:
			break loop
		case <-tick.C:
			emit("discover:progress", Progress{
				TaskID: req.TaskID, ElapsedMs: int(time.Since(started).Milliseconds()),
				DurationMs: req.DurationSec * 1000, Devices: a.count(),
			})
		}
	}
	cancel()
	closeAll()
	wg.Wait()

	// ---- finalize ----
	devices := a.snapshot()
	enrichMAC(ctx, devices, localNetsOf(info))
	sort.Slice(devices, func(i, j int) bool { return ipLess(devices[i].IP, devices[j].IP) })
	sum.Devices = devices
	for _, d := range devices {
		for _, s := range d.Sources {
			sum.Counts[s]++
		}
	}
	mu.Lock()
	sum.Notes = append([]string(nil), notes...)
	mu.Unlock()
	sum.Stopped = stopped
	sum.DurationMs = float64(time.Since(started).Milliseconds())
	emit("discover:done", sum)
}
