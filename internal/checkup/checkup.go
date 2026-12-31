package checkup

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"netprobe/internal/dnsx"
	"netprobe/internal/probe"
	"netprobe/internal/sysinfo"
	"netprobe/internal/winapi"
)

// CheckupStep is one link-layer check result.
type CheckupStep struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Level     string  `json:"level"` // pass | warn | fail
	Title     string  `json:"title"`
	Detail    string  `json:"detail"`
	ElapsedMs float64 `json:"elapsedMs"`
}

// SysBrief summarizes local host config for the report.
type SysBrief struct {
	Hostname string   `json:"hostname"`
	Iface    string   `json:"iface"`
	IP       string   `json:"ip"`
	Gateway  string   `json:"gateway"`
	DNS      []string `json:"dns"`
}

// CheckupResult is the full one-click checkup result.
type CheckupResult struct {
	Target      string        `json:"target"`
	StartedAt   string        `json:"startedAt"`
	DurationMs  float64       `json:"durationMs"`
	Overall     string        `json:"overall"` // pass | warn | fail
	Conclusion  string        `json:"conclusion"`
	Suggestions []string      `json:"suggestions"`
	Steps       []CheckupStep `json:"steps"`
	Sys         SysBrief      `json:"sys"`
}

var advice = map[string]string{
	"adapter":    "检查网线 / Wi-Fi 是否连接，确认 DHCP 服务正常，或手动配置正确的 IP 与网关。",
	"gateway":    "检查网线、交换机端口与 VLAN 配置，确认网关地址填写正确。",
	"dns_config": "在网卡属性或 DHCP 服务器中配置 DNS 地址。",
	"dns_resolve": "DNS 服务器无响应或解析失败：尝试更换 DNS（如 223.5.5.5），检查出口防火墙是否放行 UDP 53。",
	"internet":   "网关正常但外网不通：检查出口路由 / NAT / 运营商线路；若为内网隔离环境可忽略此项。",
	"target":     "主机可达但端口不通：确认服务是否已启动、监听地址是否为 0.0.0.0、防火墙策略及端口映射是否正确。",
}

// Run executes the one-click checkup and streams each step via emit("checkup:step", step).
func Run(ctx context.Context, target string, emit func(string, any)) CheckupResult {
	started := time.Now()
	res := CheckupResult{
		Target:    strings.TrimSpace(target),
		StartedAt: started.Format("2006-01-02 15:04:05"),
		Steps:     []CheckupStep{},
	}

	add := func(s CheckupStep) {
		res.Steps = append(res.Steps, s)
		emit("checkup:step", s)
	}

	info := sysinfo.Get()
	res.Sys = SysBrief{Hostname: info.Hostname, Iface: info.PrimaryIface, IP: info.PrimaryAddr, Gateway: info.Gateway, DNS: info.DNS}

	// 1. adapter
	{
		t0 := time.Now()
		step := CheckupStep{ID: "adapter", Name: "网卡与地址"}
		var active *sysinfo.AdapterInfo
		for i := range info.Adapters {
			a := &info.Adapters[i]
			if a.Up && !a.Loopback && len(a.IPv4) > 0 && a.IsDefault {
				active = a
				break
			}
		}
		if active == nil {
			for i := range info.Adapters {
				a := &info.Adapters[i]
				if a.Up && !a.Loopback && len(a.IPv4) > 0 {
					active = a
					break
				}
			}
		}
		if active == nil {
			step.Level = "fail"
			step.Title = "未检测到已连接网卡"
			step.Detail = "没有已启用且配置了 IPv4 地址的网卡（不含回环适配器）。"
		} else {
			v := active.IPv4[0]
			addr := fmt.Sprintf("%s/%d", v.IP, v.Prefix)
			step.Title = fmt.Sprintf("%s %s", active.Name, addr)
			step.Detail = fmt.Sprintf("网卡：%s；IPv4：%s；掩码：%s；MAC：%s", active.Name, addr, v.Mask, orDash(active.MAC))
			if isAPIPA(v.IP) {
				step.Level = "fail"
				step.Title = "DHCP 未分配到有效地址"
				step.Detail = fmt.Sprintf("获取到自动私有地址 %s（169.254.x.x），DHCP 服务不可达或未启用。", v.IP)
			} else if info.Gateway == "" {
				step.Level = "warn"
				step.Title = "已获取地址，但未配置默认网关"
				step.Detail += "；未找到默认网关（仅能访问同网段）。"
			} else {
				step.Level = "pass"
			}
		}
		step.ElapsedMs = float64(time.Since(t0).Milliseconds())
		add(step)
	}

	// 2. gateway
	{
		t0 := time.Now()
		step := CheckupStep{ID: "gateway", Name: "网关连通"}
		if info.Gateway == "" {
			step.Level = "warn"
			step.Title = "无默认网关"
			step.Detail = "系统路由表中没有默认网关，跳过网关连通性检测。"
		} else {
			sent := 4
			recv, avg := pingStat(ctx, info.Gateway, sent, 700, 150)
			loss := float64(sent-recv) / float64(sent) * 100
			step.Title = info.Gateway
			if recv == 0 {
				step.Level = "fail"
				step.Title = fmt.Sprintf("网关 %s 不可达", info.Gateway)
				step.Detail = fmt.Sprintf("发送 %d，接收 0，丢包 100%%。", sent)
			} else if recv < sent {
				step.Level = "warn"
				step.Title = fmt.Sprintf("网关 %s 存在丢包（%.0f%%）", info.Gateway, loss)
				step.Detail = fmt.Sprintf("发送 %d，接收 %d，丢包 %.0f%%，平均延迟 %.1f ms。", sent, recv, loss, avg)
			} else {
				step.Level = "pass"
				step.Title = fmt.Sprintf("网关 %s 可达", info.Gateway)
				step.Detail = fmt.Sprintf("发送 %d，接收 %d，丢包 0%%，平均延迟 %.1f ms。", sent, recv, avg)
			}
		}
		step.ElapsedMs = float64(time.Since(t0).Milliseconds())
		add(step)
	}

	// 3. dns config
	{
		t0 := time.Now()
		step := CheckupStep{ID: "dns_config", Name: "DNS 配置"}
		if len(info.DNS) == 0 {
			step.Level = "fail"
			step.Title = "未配置 DNS 服务器"
			step.Detail = "系统未返回任何 DNS 服务器地址，域名将无法解析。"
		} else {
			step.Level = "pass"
			step.Title = strings.Join(info.DNS, " / ")
			step.Detail = "系统 DNS 服务器：" + strings.Join(info.DNS, "，")
		}
		step.ElapsedMs = float64(time.Since(t0).Milliseconds())
		add(step)
	}

	// 4. dns resolve
	{
		t0 := time.Now()
		step := CheckupStep{ID: "dns_resolve", Name: "域名解析"}
		const testName = "www.baidu.com"
		if len(info.DNS) == 0 {
			step.Level = "fail"
			step.Title = "无法测试解析（无 DNS 配置）"
		} else {
			var hit dnsx.DNSResult
			var each []string
			okAny := false
			for _, srv := range info.DNS {
				r := dnsx.QueryOne(ctx, testName, "A", srv, 2500*time.Millisecond)
				if r.OK && len(r.Records) > 0 {
					hit = r
					okAny = true
					each = append(each, fmt.Sprintf("%s：成功 %d 条 %.0fms", srv, len(r.Records), r.ElapsedMs))
					break
				}
				if r.OK {
					hit = r
					okAny = true
					each = append(each, fmt.Sprintf("%s：无记录 %.0fms", srv, r.ElapsedMs))
				} else {
					each = append(each, fmt.Sprintf("%s：%s", srv, orDash(r.Error)))
				}
			}
			if !okAny {
				step.Level = "fail"
				step.Title = "域名解析失败"
				step.Detail = fmt.Sprintf("使用系统 DNS 解析 %s 失败（%s）。", testName, strings.Join(each, "；"))
			} else if len(hit.Records) == 0 {
				step.Level = "warn"
				step.Title = "解析响应正常但无 A 记录"
				step.Detail = strings.Join(each, "；")
			} else {
				step.Title = fmt.Sprintf("%s → %s", testName, hit.Records[0].Value)
				step.Detail = fmt.Sprintf("耗时 %.1f ms（DNS %s）", hit.ElapsedMs, hit.Server)
				if hit.ElapsedMs > 800 {
					step.Level = "warn"
					step.Title = fmt.Sprintf("解析成功但较慢（%.0f ms）", hit.ElapsedMs)
				} else {
					step.Level = "pass"
				}
			}
		}
		step.ElapsedMs = float64(time.Since(t0).Milliseconds())
		add(step)
	}

	// 5. internet
	{
		t0 := time.Now()
		step := CheckupStep{ID: "internet", Name: "外网连通"}
		targets := []string{"223.5.5.5", "114.114.114.114", "119.29.29.29"}
		reached := ""
		recv := 0
		avg := 0.0
		var tried []string
		for _, ip := range targets {
			r, a := pingStat(ctx, ip, 3, 700, 120)
			if r > 0 {
				reached = ip
				recv = r
				avg = a
				break
			}
			tried = append(tried, ip)
		}
		if reached == "" {
			step.Level = "fail"
			step.Title = "外网不可达"
			step.Detail = fmt.Sprintf("%s 全部无响应（ICMP 可能被出口防火墙拦截；可结合端口/HTTP 检测判断）。", strings.Join(targets, "、"))
		} else {
			step.Title = fmt.Sprintf("外网可达（%s）", reached)
			step.Detail = fmt.Sprintf("%s：接收 %d/3，平均延迟 %.1f ms", reached, recv, avg)
			if recv < 3 {
				step.Level = "warn"
				step.Title = fmt.Sprintf("外网存在丢包（%s 接收 %d/3）", reached, recv)
			} else if avg > 150 {
				step.Level = "warn"
				step.Title = fmt.Sprintf("外网延迟偏高（%.0f ms）", avg)
			} else {
				step.Level = "pass"
			}
		}
		step.ElapsedMs = float64(time.Since(t0).Milliseconds())
		add(step)
	}

	// 6. optional target port
	if res.Target != "" {
		t0 := time.Now()
		step := CheckupStep{ID: "target", Name: "目标端口"}
		host, port := probe.SplitHostPort(res.Target, 0)
		ips, rerr := probe.ResolveIPv4(ctx, host)
		if rerr != nil {
			step.Level = "fail"
			step.Title = "目标解析失败"
			step.Detail = rerr.Error()
		} else {
			ip := ips[0]
			ports := []int{port}
			if port == 0 {
				ports = []int{80, 443}
			}
			openPort := -1
			var parts []string
			var lastStatus, lastMsg string
			var lastRTT float64
			for _, p := range ports {
				ok, st, rtt, msg := probe.TCPProbe(ip, p, 2000*time.Millisecond)
				lastStatus, lastMsg, lastRTT = st, msg, rtt
				label := portLabel(st)
				parts = append(parts, fmt.Sprintf("%d/%s（%.0f ms）", p, label, rtt))
				if ok && openPort < 0 {
					openPort = p
				}
			}
			if openPort > 0 {
				step.Level = "pass"
				step.Title = fmt.Sprintf("目标 %s 端口 %d 可达", ip, openPort)
				step.Detail = fmt.Sprintf("%s：%s", ip, strings.Join(parts, "；"))
			} else if port > 0 {
				step.Level = "fail"
				step.Title = fmt.Sprintf("目标 %s:%d 不可达（%s）", ip, port, statusWord(lastStatus))
				step.Detail = fmt.Sprintf("%s:%d %s（%.0f ms）", ip, port, orDash(lastMsg), lastRTT)
				if lastStatus == "closed" {
					step.Level = "warn"
					step.Title = fmt.Sprintf("目标主机在线，但端口 %d 未开放", port)
				}
			} else {
				step.Level = "fail"
				step.Title = fmt.Sprintf("目标 %s 的 80/443 端口均不可达", ip)
				step.Detail = fmt.Sprintf("%s：%s", ip, strings.Join(parts, "；"))
			}
		}
		step.ElapsedMs = float64(time.Since(t0).Milliseconds())
		add(step)
	}

	// conclusion
	sawFail, sawWarn := false, false
	var fails, warns []string
	seenAdvice := map[string]bool{}
	for _, s := range res.Steps {
		switch s.Level {
		case "fail":
			sawFail = true
			fails = append(fails, s.Name+"「"+s.Title+"」")
			if a, ok := advice[s.ID]; ok && !seenAdvice[s.ID] {
				seenAdvice[s.ID] = true
				res.Suggestions = append(res.Suggestions, a)
			}
		case "warn":
			sawWarn = true
			warns = append(warns, s.Name+"「"+s.Title+"」")
			if a, ok := advice[s.ID]; ok && !seenAdvice[s.ID] {
				seenAdvice[s.ID] = true
				res.Suggestions = append(res.Suggestions, a)
			}
		}
	}
	res.DurationMs = float64(time.Since(started).Milliseconds())
	switch {
	case sawFail:
		res.Overall = "fail"
		msg := "检测到异常环节：" + strings.Join(fails, "；")
		if len(warns) > 0 {
			msg += "。另有告警：" + strings.Join(warns, "；")
		}
		res.Conclusion = msg + "。"
	case sawWarn:
		res.Overall = "warn"
		res.Conclusion = "网络基本可用，存在告警：" + strings.Join(warns, "；") + "。"
	default:
		res.Overall = "pass"
		res.Conclusion = "网络链路正常：网卡、网关、DNS、外网"
		if res.Target != "" {
			res.Conclusion += "、目标端口"
		}
		res.Conclusion += " 均检测通过。"
	}
	return res
}

func pingStat(ctx context.Context, ip string, count, timeoutMs, intervalMs int) (recv int, avg float64) {
	ipObj := net.ParseIP(ip)
	if ipObj == nil {
		return 0, 0
	}
	payload := []byte("netprobe-checkup")
	sum := 0.0
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		r := winapi.IcmpEcho(ipObj, payload, 0, timeoutMs)
		if r.OK {
			recv++
			sum += r.RTTms
		}
		if i < count-1 && intervalMs > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(intervalMs) * time.Millisecond):
			}
		}
	}
	if recv > 0 {
		avg = float64(int64(sum/float64(recv)*10+0.5)) / 10
	}
	return
}

func isAPIPA(ip string) bool { return strings.HasPrefix(ip, "169.254.") }

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func portLabel(st string) string {
	switch st {
	case "open":
		return "开放"
	case "closed":
		return "关闭/拒绝"
	case "filtered":
		return "超时/被过滤"
	case "unreachable":
		return "不可达"
	}
	return "错误"
}

func statusWord(st string) string {
	switch st {
	case "closed":
		return "连接被拒绝"
	case "filtered":
		return "连接超时"
	case "unreachable":
		return "不可达"
	}
	return "连接失败"
}
