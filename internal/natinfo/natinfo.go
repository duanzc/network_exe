// Package natinfo implements "公网出口与 NAT 检测": public egress IP lookup
// (multi-source), STUN-based NAT behaviour classification, UPnP IGD port
// mapping inspection, and local proxy/TUN hijack detection, with a diagnostic
// verdict explaining why an internal service may be unreachable from outside.
package natinfo

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Finding is one diagnostic item.
type Finding struct {
	Level  string `json:"level"` // ok | info | warn | bad
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Result is the complete NAT check report.
type Result struct {
	Time        string      `json:"time"`
	ElapsedMs   int64       `json:"elapsedMs"`
	Public      PublicInfo  `json:"public"`
	Local       LocalNet    `json:"local"`
	Stun        StunSummary `json:"stun"`
	UPnP        UPnPResult  `json:"upnp"`
	Level       string      `json:"level"` // ok | info | warn | bad
	Conclusion  string      `json:"conclusion"`
	Findings    []Finding   `json:"findings"`
	Suggestions []string    `json:"suggestions"`
}

func levelRank(l string) int {
	switch l {
	case "bad":
		return 3
	case "warn":
		return 2
	case "info":
		return 1
	}
	return 0
}

// Progress is one stage update emitted during a NAT check.
type Progress struct {
	Stage string `json:"stage"` // local | public | stun | upnp | diag
	State string `json:"state"` // start | done
	Text  string `json:"text,omitempty"`
}

// Run executes the check: local info first, then public IP / STUN / UPnP in
// parallel (they are independent, so the total time is the slowest of the
// three instead of the sum), and finally the diagnostic verdict.
// emit (optional) receives stage progress updates; it is always called from a
// single goroutine at a time.
func Run(ctx context.Context, emit func(Progress)) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	res := Result{Time: start.Format("2006-01-02 15:04:05"), UPnP: UPnPResult{Mappings: []PortMapping{}}}
	var emitMu sync.Mutex
	step := func(stage, state, text string) {
		if emit == nil {
			return
		}
		emitMu.Lock()
		defer emitMu.Unlock()
		emit(Progress{Stage: stage, State: state, Text: text})
	}

	step("local", "start", "读取本机出口网卡、网关与系统代理设置…")
	res.Local = collectLocalNet()
	step("local", "done", "")

	// 公网 IP、STUN、UPnP 互不依赖：三路并行
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		step("public", "start", "查询公网出口 IP（多来源回退：ipip.net → ip.sb → ipinfo.io → ipify → 3322）…")
		res.Public = lookupPublicIP(ctx)
		step("public", "done", "")
	}()
	go func() {
		defer wg.Done()
		step("stun", "start", "STUN 探测 NAT 类型（4 台服务器并行 + 地址切换测试）…")
		res.Stun = runStun()
		step("stun", "done", "")
	}()
	go func() {
		defer wg.Done()
		step("upnp", "start", "SSDP / UPnP 探测网关 WAN 地址与端口映射…")
		res.UPnP = runUPnP(ctx)
		step("upnp", "done", "")
	}()
	wg.Wait()

	step("diag", "start", "生成诊断结论…")
	diagnose(&res)
	step("diag", "done", "")
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res
}

func diagnose(r *Result) {
	findings := []Finding{}
	sugg := []string{}
	add := func(level, title, detail string) {
		findings = append(findings, Finding{Level: level, Title: title, Detail: detail})
	}
	suggest := func(s string) {
		for _, x := range sugg {
			if x == s {
				return
			}
		}
		sugg = append(sugg, s)
	}

	pubIP := r.Public.IP
	stunIP := r.Stun.MappedIP
	wanIP := r.UPnP.WANIP

	// 0. 本地出口与代理 / TUN
	localDesc := strings.TrimSpace(strings.Join(nonEmpty(r.Local.PrimaryIface, r.Local.PrimaryDesc), " / "))
	if localDesc != "" || r.Local.PrimaryIP != "" {
		add("info", "本机默认出口", fmt.Sprintf("网卡：%s（%s）；本机地址：%s；网关：%s",
			localDesc, r.Local.PrimaryType, r.Local.PrimaryIP, strings.Join(r.Local.Gateways, "、")))
	}
	proxyParts := []string{}
	if r.Local.ProxyEnabled {
		proxyParts = append(proxyParts, "系统代理已开启（"+nonEmptyJoin(r.Local.ProxyServer, "未填写代理地址")+"）")
	}
	if r.Local.AutoConfigURL != "" {
		proxyParts = append(proxyParts, "PAC 自动配置："+r.Local.AutoConfigURL)
	}
	if r.Local.EnvProxy != "" {
		proxyParts = append(proxyParts, "环境变量代理："+r.Local.EnvProxy)
	}
	if len(proxyParts) > 0 || r.Local.TunDetected {
		detail := strings.Join(proxyParts, "；")
		if r.Local.TunDetected {
			if detail != "" {
				detail += "；"
			}
			detail += "检测到 TUN / VPN 虚拟网卡：" + strings.Join(r.Local.TunNames, "、")
		}
		add("warn", "存在代理 / TUN 接管流量的迹象", detail+"。公网出口与 NAT 结果可能来自代理出口而非物理宽带出口；排查“内网服务外网访问不到”时，建议先关闭代理 / TUN 后复测。")
		suggest("排查外网不可达前，先临时关闭代理 / TUN / VPN 虚拟网卡后重新检测，确认看到的是真实宽带出口。")
	}

	// 1. 公网出口 IP
	if pubIP != "" {
		loc := strings.TrimSpace(strings.Join(nonEmpty(r.Public.Location, r.Public.ISP), " "))
		detail := "公网出口 IP：" + pubIP
		if loc != "" {
			detail += "（" + loc + "）"
		}
		detail += "，来源：" + r.Public.Source
		add("ok", "公网出口 IP", detail)
	} else {
		var errs []string
		for _, a := range r.Public.Attempts {
			if !a.OK && a.Error != "" {
				errs = append(errs, a.Name+"："+a.Error)
			}
		}
		detail := "所有公网 IP 查询来源均失败"
		if len(errs) > 0 {
			detail += "（" + strings.Join(errs, "；") + "）"
		}
		if stunIP != "" {
			detail += "；已使用 STUN 映射地址 " + stunIP + " 作为公网出口参考"
		}
		add("warn", "公网 IP 查询失败", detail)
		suggest("公网 IP 查询来源（ipip.net / ip.sb / ipinfo.io / ipify / 3322）均不可达时，检查 DNS 与出站 443 是否被拦截。")
	}

	// 2. NAT 类型
	natLevel := "info"
	switch r.Stun.NatType {
	case "none":
		natLevel = "ok"
	case "full_cone":
		natLevel = "ok"
	case "symmetric", "unknown":
		natLevel = "warn"
	}
	if r.Stun.MappedIP != "" {
		add(natLevel, "NAT 类型："+r.Stun.NatLabel,
			fmt.Sprintf("本机出口 %s:%d → STUN 映射 %s:%d。%s", r.Stun.LocalIP, r.Stun.LocalPort, r.Stun.MappedIP, r.Stun.MappedPort, r.Stun.Note))
	} else {
		add("warn", "NAT 类型：未知", r.Stun.Note)
		suggest("STUN 无响应：检查防火墙是否放行出站 UDP（3478/19302），或代理 / TUN 是否劫持了 UDP 流量。")
	}
	if r.Stun.NatType == "symmetric" {
		suggest("对称 NAT 下 P2P / 端口打洞困难：内网服务对外发布请使用端口转发、VPN / 组网（如 WireGuard、Tailscale）或公网中转。")
	}
	if r.Stun.NatType == "restricted" || r.Stun.NatType == "port_restricted" || r.Stun.NatType == "cone" {
		suggest("受限锥形 NAT：外网入站需要路由器端口转发或 UPnP 映射，且映射目标为内网主机的固定 IP（建议在路由器给服务器绑定静态 DHCP）。")
	}

	// 3. 多层 NAT / CGNAT / 出口不一致
	if wanIP != "" && isPrivateIPv4(wanIP) {
		lvl := "warn"
		if strings.HasPrefix(wanIP, "100.") {
			lvl = "bad"
		}
		add(lvl, "路由器 WAN 口不是公网地址（多层 NAT / 运营商级 NAT）",
			fmt.Sprintf("UPnP 网关报告的 WAN 地址为 %s（私网或 100.64.0.0/10 运营商级 NAT 地址）。光猫/上级设备还可能做了一次 NAT，仅在本路由器做端口转发外网仍然访问不到。", wanIP))
		suggest("多层 NAT：将光猫改为桥接由路由器拨号，或在光猫与路由器上做“两级端口转发”（或把内网服务器放入光猫 DMZ），使入站流量真正到达服务器。")
	}
	if wanIP != "" && stunIP != "" && wanIP != stunIP && !isPrivateIPv4(wanIP) {
		add("warn", "UPnP 报告的 WAN 地址与 STUN 公网映射不一致",
			fmt.Sprintf("路由器 WAN 地址 %s，STUN 看到的实际公网映射 %s：通常意味着上游还有一层 NAT，或代理 / TUN 改变了出口。", wanIP, stunIP))
		suggest("核对光猫 / 上级路由是否也在拨号或做 NAT；把路由器 WAN 地址与公网 IP 对齐后再配置端口转发。")
	}
	if pubIP != "" && isPrivateIPv4(pubIP) {
		add("bad", "公网出口 IP 是私网 / CGNAT 地址", fmt.Sprintf("查询到的出口地址 %s 属于私网或运营商级 NAT（100.64.0.0/10）网段，外网无法主动入站访问。", pubIP))
	}
	if pubIP != "" && stunIP != "" && pubIP != stunIP {
		add("warn", "HTTP 出口 IP 与 STUN 映射 IP 不一致",
			fmt.Sprintf("HTTP 来源返回 %s，STUN 映射为 %s：可能走了不同出口（代理 / 分流 / 多线宽带 / TUN），排查外网访问时以实际入站链路为准。", pubIP, stunIP))
	}

	// 4. UPnP 与端口映射
	if r.UPnP.Found {
		igd := strings.TrimSpace(strings.Join(nonEmpty(r.UPnP.Manufacturer, r.UPnP.Model), " "))
		detail := fmt.Sprintf("网关：%s %s；WAN 地址：%s；UPnP 端口映射 %d 条", r.UPnP.IGD, igd, nonEmptyJoin(r.UPnP.WANIP, "未知"), r.UPnP.MappingCount)
		if len(r.UPnP.Mappings) > 0 {
			var items []string
			for _, m := range r.UPnP.Mappings {
				state := "启用"
				if !m.Enabled {
					state = "停用"
				}
				items = append(items, fmt.Sprintf("外部 %s:%d → %s:%d（%s，%s）", m.Protocol, m.ExternalPort, m.InternalClient, m.InternalPort, nonEmptyJoin(m.Description, "无描述"), state))
			}
			detail += "：" + strings.Join(items, "；")
		} else if r.UPnP.MappingCount == 0 {
			detail += "（当前没有任何 UPnP 映射）"
			add("info", "路由器未配置 UPnP 端口映射", "UPnP IGD 可用，但当前端口映射列表为空：若要让外网访问内网服务，需要开启 UPnP 映射或手工端口转发。")
			suggest("在路由器上为内网服务添加端口转发（外部端口 → 服务器内网 IP:服务端口），或在服务器上运行支持 UPnP 的客户端自动建立映射。")
		}
		add("info", "UPnP 网关与端口映射", detail)
	} else {
		detail := r.UPnP.Error
		if detail == "" {
			detail = "未发现支持 UPnP IGD 的路由器"
		}
		add("info", "未发现 UPnP 网关",
			detail+"。这不影响正常上网，但说明无法自动读取路由器 WAN 地址与端口映射；如需外网访问内网服务，请登录路由器手工配置端口转发（手工添加的映射不会出现在 UPnP 列表中）。")
		suggest("登录路由器管理页配置“端口转发 / 虚拟服务器”：外部端口 → 服务器固定内网 IP:服务端口，并确认服务器防火墙放行对应端口。")
	}

	// 5. 运营商入站端口封锁提示
	add("info", "入站端口提示",
		"家庭宽带与部分运营商网络会封锁入站 80 / 443 / 8080 等常见端口；对外提供 Web 服务建议改用 8443、5000 以上的非标端口，并同步检查 Windows 防火墙与安全软件。")

	r.Findings = findings
	r.Suggestions = sugg
	worst := "ok"
	for _, f := range findings {
		if levelRank(f.Level) > levelRank(worst) {
			worst = f.Level
		}
	}
	r.Level = worst

	// 结论句
	var parts []string
	if pubIP != "" {
		loc := strings.TrimSpace(strings.Join(nonEmpty(r.Public.Location, r.Public.ISP), " "))
		if loc != "" {
			parts = append(parts, fmt.Sprintf("公网出口 %s（%s）", pubIP, loc))
		} else {
			parts = append(parts, "公网出口 "+pubIP)
		}
	} else {
		parts = append(parts, "公网出口 IP 未能获取")
	}
	parts = append(parts, "NAT 类型："+r.Stun.NatLabel)
	if r.UPnP.Found {
		if r.UPnP.WANIP != "" {
			parts = append(parts, fmt.Sprintf("UPnP 网关 WAN 地址 %s、端口映射 %d 条", r.UPnP.WANIP, r.UPnP.MappingCount))
		} else {
			parts = append(parts, fmt.Sprintf("UPnP 网关 %s、端口映射 %d 条", r.UPnP.IGD, r.UPnP.MappingCount))
		}
	} else {
		parts = append(parts, "未发现 UPnP 网关")
	}
	if r.Local.TunDetected || r.Local.ProxyEnabled || r.Local.EnvProxy != "" || r.Local.AutoConfigURL != "" {
		parts = append(parts, "检测到代理 / TUN 接管流量（出口结果可能非物理宽带）")
	}
	conc := strings.Join(parts, "；") + "。"
	switch worst {
	case "bad":
		conc += " 存在导致外网无法入站访问的明显问题，见下方诊断与建议。"
	case "warn":
		conc += " 存在需要注意的风险点，见下方诊断与建议。"
	}
	r.Conclusion = conc
}

func nonEmptyJoin(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
