package scan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netprobe/internal/winapi"
)

// SweepRequest describes a subnet ping-sweep task.
type SweepRequest struct {
	TaskID          string   `json:"taskId"`
	Subnet          string   `json:"subnet"`            // CIDR "192.168.1.0/24" / range "192.168.1.1-254" / 或多个网段（逗号、分号、空白、换行分隔）
	Subnets         []string `json:"subnets,omitempty"` // 可选：多网段列表（与 Subnet 合并去重）
	Concurrency     int      `json:"concurrency"`
	TimeoutMs       int      `json:"timeoutMs"`
	UseARP          bool     `json:"useArp"`
	ResolveHostname bool     `json:"resolveHostname"`
	LocalSubnets    []string `json:"localSubnets"` // adapter network CIDRs, used to decide same-link ARP
}

// HostResult is the sweep outcome for one IP.
type HostResult struct {
	IP       string   `json:"ip"`
	Subnet   string   `json:"subnet,omitempty"` // 所属扫描网段（多网段扫描时标识来源）
	Online   bool     `json:"online"`
	ICMP     bool     `json:"icmp"`
	ARP      bool     `json:"arp"`
	RTTms    float64  `json:"rttMs"` // -1 when no ICMP reply
	MAC      string   `json:"mac"`
	Vendor   string   `json:"vendor"`
	Hostname string   `json:"hostname"`
	Source   string   `json:"source"` // ICMP / ARP / ICMP+ARP
	Macs     []string `json:"macs,omitempty"`
	Conflict string   `json:"conflict,omitempty"` // ARP/IP 冲突或异常说明
}

// ConflictResult describes a suspected IP conflict / ARP anomaly found during a sweep.
type ConflictResult struct {
	IP     string   `json:"ip"`
	Kind   string   `json:"kind"` // mac_change | arp_table_dup | arp_table_diff
	Macs   []string `json:"macs"`
	Detail string   `json:"detail"`
}

// SweepGroup is the per-subnet statistics of a (multi-subnet) sweep.
type SweepGroup struct {
	Subnet string `json:"subnet"`
	Total  int    `json:"total"`
	Online int    `json:"online"`
}

// SweepProgress reports scan progress.
type SweepProgress struct {
	TaskID string `json:"taskId"`
	Done   int    `json:"done"`
	Total  int    `json:"total"`
	Online int    `json:"online"`
}

// SweepSummary is emitted when a sweep finishes.
type SweepSummary struct {
	TaskID     string       `json:"taskId"`
	Subnet     string       `json:"subnet"`
	Subnets    []string     `json:"subnets,omitempty"`
	Groups     []SweepGroup `json:"groups,omitempty"`
	Total      int          `json:"total"`
	Online     int          `json:"online"`
	Hosts         []HostResult     `json:"hosts"`
	Conflicts     []ConflictResult `json:"conflicts,omitempty"`
	ConflictCount int              `json:"conflictCount"`
	DurationMs    float64          `json:"durationMs"`
	StartedAt  string       `json:"startedAt"`
	Stopped    bool         `json:"stopped"`
	Error      string       `json:"error,omitempty"`
}

func u32ToIP(v uint32) net.IP {
	b := make(net.IP, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

// EnumerateIPs expands a CIDR or an IP range into the list of target IPv4 addresses.
func EnumerateIPs(subnet string) ([]net.IP, error) {
	subnet = strings.TrimSpace(subnet)
	if subnet == "" {
		return nil, errors.New("请输入网段，如 192.168.1.0/24")
	}
	const maxHosts = 65536
	if strings.Contains(subnet, "/") {
		ip, ipnet, err := net.ParseCIDR(subnet)
		if err != nil {
			return nil, fmt.Errorf("网段格式不正确：%v", err)
		}
		_ = ip
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			return nil, errors.New("仅支持 IPv4 网段")
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 {
			return nil, errors.New("仅支持 IPv4 网段")
		}
		start := binary.BigEndian.Uint32(ip4)
		count := uint64(1) << uint(32-ones)
		s := uint64(start)
		e := uint64(start) + count - 1
		if ones < 31 {
			s++
			e--
		}
		if e < s {
			return nil, errors.New("该网段没有可用主机地址")
		}
		total := e - s + 1
		if total > maxHosts {
			return nil, fmt.Errorf("网段过大（%d 个地址），请使用 /16 及以内的范围", total)
		}
		out := make([]net.IP, 0, total)
		for v := s; v <= e; v++ {
			out = append(out, u32ToIP(uint32(v)))
		}
		return out, nil
	}
	// range: "192.168.1.1-192.168.1.254" or "192.168.1.1-254"
	parts := strings.SplitN(subnet, "-", 2)
	if len(parts) != 2 {
		return nil, errors.New("格式不正确：请输入 CIDR（如 192.168.1.0/24）或范围（如 192.168.1.1-254）")
	}
	left := strings.TrimSpace(parts[0])
	right := strings.TrimSpace(parts[1])
	lip := net.ParseIP(left).To4()
	if lip == nil {
		return nil, errors.New("起始 IP 格式不正确")
	}
	var rip net.IP
	if v, err := strconv.Atoi(right); err == nil {
		if v < 0 || v > 255 {
			return nil, errors.New("结束地址超出范围")
		}
		r := make(net.IP, 4)
		copy(r, lip)
		r[3] = byte(v)
		rip = r
	} else {
		rip = net.ParseIP(right).To4()
		if rip == nil {
			return nil, errors.New("结束 IP 格式不正确")
		}
	}
	s := binary.BigEndian.Uint32(lip)
	e := binary.BigEndian.Uint32(rip)
	if e < s {
		return nil, errors.New("结束 IP 不能小于起始 IP")
	}
	if uint64(e)-uint64(s)+1 > maxHosts {
		return nil, fmt.Errorf("范围过大（%d 个地址），最多支持 %d 个", uint64(e)-uint64(s)+1, maxHosts)
	}
	out := make([]net.IP, 0, e-s+1)
	for v := s; v <= e; v++ {
		out = append(out, u32ToIP(v))
	}
	return out, nil
}

// RunSweep concurrently pings every IP in a subnet, adding ARP probes on the local link.
// Streams events: sweep:ip (every probed IP), sweep:host (online hosts only), sweep:progress, sweep:done.
func RunSweep(ctx context.Context, req SweepRequest, emit func(string, any)) {
	started := time.Now()
	summary := SweepSummary{
		TaskID: req.TaskID, Subnet: req.Subnet,
		StartedAt: started.Format("2006-01-02 15:04:05"),
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 128
	}
	if req.Concurrency > 512 {
		req.Concurrency = 512
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 600
	}
	if req.TimeoutMs < 100 {
		req.TimeoutMs = 100
	}
	if req.TimeoutMs > 5000 {
		req.TimeoutMs = 5000
	}
	segments := splitSegments(req.Subnet, req.Subnets)
	if len(segments) == 0 {
		summary.Error = "请输入网段，如 192.168.1.0/24"
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("sweep:done", summary)
		return
	}
	summary.Subnets = segments

	type targetIP struct {
		ip     net.IP
		subnet string
	}
	var targets []targetIP
	seenIP := map[uint32]bool{}
	groups := make([]SweepGroup, 0, len(segments))
	groupIndex := make(map[string]int, len(segments))
	for _, seg := range segments {
		ips, err := EnumerateIPs(seg)
		if err != nil {
			summary.Error = fmt.Sprintf("网段 %s：%v", seg, err)
			summary.DurationMs = float64(time.Since(started).Milliseconds())
			emit("sweep:done", summary)
			return
		}
		groupIndex[seg] = len(groups)
		groups = append(groups, SweepGroup{Subnet: seg})
		for _, ip := range ips {
			v := binary.BigEndian.Uint32(ip.To4())
			if seenIP[v] {
				continue
			}
			seenIP[v] = true
			groups[len(groups)-1].Total++
			targets = append(targets, targetIP{ip: ip, subnet: seg})
		}
	}
	if len(targets) == 0 {
		summary.Error = "所选网段没有可用主机地址"
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("sweep:done", summary)
		return
	}
	if len(targets) > 65536 {
		summary.Error = fmt.Sprintf("多网段合计 %d 个地址，超过单次上限 65536，请拆分后分批扫描", len(targets))
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("sweep:done", summary)
		return
	}
	summary.Total = len(targets)

	var localNets []*net.IPNet
	for _, s := range req.LocalSubnets {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(s)); err == nil {
			localNets = append(localNets, n)
		}
	}
	isLocal := func(ip net.IP) bool {
		for _, n := range localNets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}

	payload := []byte("netprobe-sweep!")
	workers := req.Concurrency
	if workers > len(targets) {
		workers = len(targets)
	}

	var mu sync.Mutex
	var hosts []HostResult
	var doneN, onlineN int64
	groupOnline := make([]int64, len(groups))
	step := summary.Total / 200
	if step < 1 {
		step = 1
	}

	jobCh := make(chan targetIP)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				if ctx.Err() != nil {
					return
				}
				ip := job.ip
				hr := HostResult{IP: ip.String(), Subnet: job.subnet, RTTms: -1}
				// start ARP probe in parallel (bounded wait; SendARP may block seconds on some adapters)
				var arpCh chan net.HardwareAddr
				if req.UseARP && isLocal(ip) {
					arpCh = make(chan net.HardwareAddr, 1)
					go func(ip net.IP) {
						if mac, aerr := winapi.SendARP(ip); aerr == nil && len(mac) == 6 {
							arpCh <- mac
						} else {
							arpCh <- nil
						}
					}(ip)
				}
				// ICMP
				r := winapi.IcmpEcho(ip, payload, 0, req.TimeoutMs)
				if r.OK {
					hr.ICMP = true
					hr.RTTms = r.RTTms
				}
				// collect ARP result with a short extra wait
				if arpCh != nil {
					select {
					case mac := <-arpCh:
						if mac != nil {
							hr.ARP = true
							hr.MAC = strings.ToUpper(mac.String())
							hr.Vendor = VendorByMAC(hr.MAC)
						}
					case <-time.After(250 * time.Millisecond):
					}
				}
				hr.Online = hr.ICMP || hr.ARP
				switch {
				case hr.ICMP && hr.ARP:
					hr.Source = "ICMP+ARP"
				case hr.ICMP:
					hr.Source = "ICMP"
				case hr.ARP:
					hr.Source = "ARP"
				}
				if hr.Online && req.ResolveHostname {
					hr.Hostname = reverseLookup(ip, 600*time.Millisecond)
				}

				done := atomic.AddInt64(&doneN, 1)
				// 每个 IP 的探测结果都推送（供前端网格视图逐格刷新：在线/离线）
				emit("sweep:ip", HostResultWithTask{TaskID: req.TaskID, HostResult: hr})
				if hr.Online {
					atomic.AddInt64(&onlineN, 1)
					if gi, ok := groupIndex[job.subnet]; ok {
						atomic.AddInt64(&groupOnline[gi], 1)
					}
					mu.Lock()
					hosts = append(hosts, hr)
					mu.Unlock()
					emit("sweep:host", HostResultWithTask{TaskID: req.TaskID, HostResult: hr})
				}
				if done%int64(step) == 0 || int(done) == summary.Total {
					emit("sweep:progress", SweepProgress{
						TaskID: req.TaskID, Done: int(done), Total: summary.Total, Online: int(atomic.LoadInt64(&onlineN)),
					})
				}
			}
		}()
	}

push:
	for _, t := range targets {
		select {
		case jobCh <- t:
		case <-ctx.Done():
			break push
		}
	}
	close(jobCh)
	wg.Wait()

	// ARP / IP 冲突检测（只对在线且拿到 MAC 的同链路主机做二次 ARP 解析，并与系统 ARP 表比对）
	if ctx.Err() == nil && len(hosts) > 0 {
		summary.Conflicts = detectConflicts(ctx, hosts)
		summary.ConflictCount = len(summary.Conflicts)
	}

	sort.Slice(hosts, func(i, j int) bool {
		a, b := net.ParseIP(hosts[i].IP).To4(), net.ParseIP(hosts[j].IP).To4()
		if a == nil || b == nil {
			return hosts[i].IP < hosts[j].IP
		}
		return binary.BigEndian.Uint32(a) < binary.BigEndian.Uint32(b)
	})
	for i := range groups {
		groups[i].Online = int(atomic.LoadInt64(&groupOnline[i]))
	}
	summary.Groups = groups
	summary.Hosts = hosts
	summary.Online = len(hosts)
	summary.DurationMs = float64(time.Since(started).Milliseconds())
	summary.Stopped = ctx.Err() != nil
	emit("sweep:done", summary)
}

// HostResultWithTask wraps a host result with task id for event payloads.
type HostResultWithTask struct {
	TaskID string `json:"taskId"`
	HostResult
}

// splitSegments merges the single Subnet string and the Subnets slice into a
// de-duplicated list of subnet tokens. Separators: comma (半角/全角), semicolon,
// 顿号, whitespace, newline.
func splitSegments(single string, multi []string) []string {
	raw := make([]string, 0, len(multi)+1)
	raw = append(raw, multi...)
	if strings.TrimSpace(single) != "" {
		raw = append(raw, single)
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		parts := strings.FieldsFunc(r, func(c rune) bool {
			switch c {
			case ',', '，', ';', '；', '、', ' ', '\t', '\n', '\r':
				return true
			}
			return false
		})
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func reverseLookup(ip net.IP, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	return binary.BigEndian.Uint32(x) < binary.BigEndian.Uint32(y)
}

// detectConflicts looks for IP-address conflicts / ARP anomalies:
//  1. mac_change: an online host resolves to a different MAC on a second ARP probe;
//  2. arp_table_dup: the system ARP table holds more than one MAC for the same IP;
//  3. arp_table_diff: the MAC observed during the sweep differs from the system ARP table.
//
// It annotates hosts in place and returns the conflict list sorted by IP.
func detectConflicts(ctx context.Context, hosts []HostResult) []ConflictResult {
	// 1) second ARP probe for online hosts that already have a MAC (bounded concurrency)
	second := make([]string, len(hosts))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range hosts {
		if hosts[i].MAC == "" {
			continue
		}
		wg.Add(1)
		go func(i int, ipStr string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			ip := net.ParseIP(ipStr)
			if ip == nil {
				return
			}
			ch := make(chan string, 1)
			go func() {
				if mac, err := winapi.SendARP(ip); err == nil && len(mac) == 6 {
					ch <- strings.ToUpper(mac.String())
				} else {
					ch <- ""
				}
			}()
			select {
			case m := <-ch:
				second[i] = m
			case <-time.After(400 * time.Millisecond):
			case <-ctx.Done():
			}
		}(i, hosts[i].IP)
	}
	wg.Wait()

	conflicts := map[string]*ConflictResult{}
	add := func(c ConflictResult) {
		if _, ok := conflicts[c.IP]; !ok {
			cc := c
			conflicts[c.IP] = &cc
		}
	}
	for i := range hosts {
		m1, m2 := hosts[i].MAC, second[i]
		if m1 != "" && m2 != "" && m1 != m2 {
			add(ConflictResult{
				IP: hosts[i].IP, Kind: "mac_change", Macs: []string{m1, m2},
				Detail: fmt.Sprintf("同一 IP 两次 ARP 解析到不同 MAC：%s → %s（疑似 IP 地址冲突或 ARP 欺骗）", m1, m2),
			})
		}
	}

	// 2) + 3) compare with the system ARP table
	if entries, err := winapi.GetARPTable(); err == nil {
		seen := map[string]map[string]bool{}
		for _, e := range entries {
			mac := strings.ToUpper(e.MAC)
			if mac == "" || mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" {
				continue
			}
			if seen[e.IP] == nil {
				seen[e.IP] = map[string]bool{}
			}
			seen[e.IP][mac] = true
		}
		for ip, set := range seen {
			if len(set) < 2 {
				continue
			}
			macs := make([]string, 0, len(set))
			for m := range set {
				macs = append(macs, m)
			}
			sort.Strings(macs)
			if _, ok := conflicts[ip]; !ok {
				add(ConflictResult{
					IP: ip, Kind: "arp_table_dup", Macs: macs,
					Detail: fmt.Sprintf("系统 ARP 表中同一 IP 存在 %d 个不同 MAC：%s（疑似 IP 冲突或 ARP 欺骗）", len(macs), strings.Join(macs, " / ")),
				})
			}
		}
		for i := range hosts {
			ip, mac := hosts[i].IP, hosts[i].MAC
			if mac == "" || conflicts[ip] != nil {
				continue
			}
			set := seen[ip]
			if len(set) == 0 || set[mac] {
				continue
			}
			macs := make([]string, 0, len(set)+1)
			macs = append(macs, mac)
			others := make([]string, 0, len(set))
			for m := range set {
				others = append(others, m)
			}
			sort.Strings(others)
			macs = append(macs, others...)
			add(ConflictResult{
				IP: ip, Kind: "arp_table_diff", Macs: macs,
				Detail: fmt.Sprintf("探测到的 MAC %s 与系统 ARP 表中的 %s 不一致（MAC 可能刚变化，或存在代理 ARP）", mac, strings.Join(others, " / ")),
			})
		}
	}

	out := make([]ConflictResult, 0, len(conflicts))
	for _, c := range conflicts {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	for i := range hosts {
		if c := conflicts[hosts[i].IP]; c != nil {
			hosts[i].Conflict = c.Detail
			hosts[i].Macs = c.Macs
		}
	}
	return out
}
