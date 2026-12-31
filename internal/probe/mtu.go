package probe

import (
	"context"
	"fmt"
	"net"
	"time"

	"netprobe/internal/sysinfo"
	"netprobe/internal/winapi"
)

// MtuRequest describes a path-MTU probe task.
type MtuRequest struct {
	TaskID       string `json:"taskId"`
	Target       string `json:"target"`       // 目标 IP 或域名；留空 = 使用默认网关
	MaxMtu       int    `json:"maxMtu"`       // 最大测试 MTU，默认 1500，范围 576~9000
	TimeoutMs    int    `json:"timeoutMs"`    // 单次探测超时，默认 1200ms
	ProbeGateway bool   `json:"probeGateway"` // 是否同时探测到默认网关的路径 MTU
}

// MtuStep is one DF-echo probe result (each tested MTU size is a step).
type MtuStep struct {
	TaskID  string  `json:"taskId"`
	Phase   string  `json:"phase"` // target | gateway
	Seq     int     `json:"seq"`
	Mtu     int     `json:"mtu"`     // 测试的 IP 包长 = ICMP 负载 + 28
	Payload int     `json:"payload"` // ICMP 负载字节数
	Ok      bool    `json:"ok"`
	RttMs   float64 `json:"rttMs"`
	Note    string  `json:"note,omitempty"`
}

// MtuSummary is emitted when an MTU probe finishes.
type MtuSummary struct {
	TaskID      string    `json:"taskId"`
	Target      string    `json:"target"`
	ResolvedIP  string    `json:"resolvedIp"`
	MaxMtu      int       `json:"maxMtu"`
	LocalMtu    int       `json:"localMtu"`
	IfaceName   string    `json:"ifaceName"`
	Gateway     string    `json:"gateway,omitempty"`
	GatewayMtu  int       `json:"gatewayMtu"`
	PathMtu     int       `json:"pathMtu"`
	PathPayload int       `json:"pathPayload"`
	Verdict     string    `json:"verdict"` // ok | warn | bad
	Conclusion  string    `json:"conclusion"`
	Advice      []string  `json:"advice,omitempty"`
	Steps       []MtuStep `json:"steps"`
	StartedAt   string    `json:"startedAt"`
	DurationMs  float64   `json:"durationMs"`
	Stopped     bool      `json:"stopped"`
	Error       string    `json:"error,omitempty"`
}

const (
	mtuHeaderOverhead = 28 // IPv4 header 20 + ICMP echo header 8
	mtuEthernet       = 1500
	mtuIPv6Min        = 1280
)

// mtuProbe sends one ICMP echo of (mtu - 28) bytes with the Don't-Fragment flag.
func mtuProbe(ip net.IP, mtu, timeoutMs int) (ok bool, rttMs float64, note string) {
	payloadLen := mtu - mtuHeaderOverhead
	if payloadLen < 0 {
		payloadLen = 0
	}
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	r := winapi.IcmpEchoEx(ip, payload, 0, timeoutMs, winapi.IPFlagDF)
	if r.OK {
		return true, round2(r.RTTms), ""
	}
	switch {
	case r.Errno == winapi.IPPacketTooBig || r.Errno == 10040 || r.Status == winapi.IPPacketTooBig:
		return false, 0, "包过大被丢弃（DF 置位，路径 MTU 小于此值）"
	case r.Status == winapi.IPReqTimedOut || r.Errno == winapi.IPReqTimedOut:
		return false, 0, "请求超时（可能被丢弃或不回应）"
	case r.From != nil && r.Status != 0:
		return false, 0, fmt.Sprintf("来自 %s 的 ICMP 差错（状态码 %d）", r.From.String(), r.Status)
	case r.Errno != 0:
		return false, 0, fmt.Sprintf("发送/接收失败（错误码 %d）", r.Errno)
	default:
		return false, 0, "未收到回显应答"
	}
}

// localMTUFor returns the MTU of the local adapter used to reach ip.
func localMTUFor(info sysinfo.SysInfo, ip net.IP) (int, string) {
	for _, a := range info.Adapters {
		if !a.Up || a.Loopback {
			continue
		}
		for _, v := range a.IPv4 {
			if _, n, err := net.ParseCIDR(v.CIDR); err == nil && n.Contains(ip) {
				if a.MTU > 0 {
					return a.MTU, a.Name
				}
			}
		}
	}
	for _, a := range info.Adapters {
		if a.IsDefault && a.MTU > 0 {
			return a.MTU, a.Name
		}
	}
	return mtuEthernet, ""
}

// binarySearchMtu finds the largest MTU in [576, cap] that passes with DF set.
// Returns best (0 when the host does not answer ICMP at all), the emitted steps and an optional error note.
func binarySearchMtu(ctx context.Context, taskID, phase string, ip net.IP, capMtu, timeoutMs int, emit func(string, any)) (best int, steps []MtuStep, errNote string) {
	seq := 0
	probe := func(mtu int) bool {
		ok, rtt, note := mtuProbe(ip, mtu, timeoutMs)
		seq++
		st := MtuStep{TaskID: taskID, Phase: phase, Seq: seq, Mtu: mtu, Payload: maxInt(mtu-mtuHeaderOverhead, 0), Ok: ok, RttMs: rtt, Note: note}
		steps = append(steps, st)
		emit("mtu:step", st)
		return ok
	}
	base := 576
	if capMtu < base {
		base = capMtu
	}
	if base < 68 {
		base = 68
	}
	if !probe(base) {
		// Double-check with a tiny packet: maybe the host does not answer ICMP at all.
		if base > 68 {
			if probe(68) {
				// Extremely small path MTU (68..576): search upward linearly-ish
				best = 68
				lo, hi := 69, base-1
				for lo <= hi && ctx.Err() == nil {
					mid := (lo + hi) / 2
					if probe(mid) {
						best = mid
						lo = mid + 1
					} else {
						hi = mid - 1
					}
				}
				return best, steps, ""
			}
		}
		return 0, steps, "目标不回显 ICMP（可能被防火墙过滤或不可达），无法用 ICMP 判定路径 MTU"
	}
	best = base
	lo, hi := base+1, capMtu
	for lo <= hi {
		if ctx.Err() != nil {
			break
		}
		mid := (lo + hi) / 2
		if probe(mid) {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best, steps, ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// RunMtu probes the path MTU towards a target (and optionally the default gateway).
// Streams events: mtu:step (per probe), mtu:done (summary).
func RunMtu(ctx context.Context, req MtuRequest, emit func(string, any)) {
	started := time.Now()
	info := sysinfo.Get()
	sum := MtuSummary{
		TaskID:    req.TaskID,
		Target:    req.Target,
		StartedAt: started.Format("2006-01-02 15:04:05"),
		Steps:     []MtuStep{},
	}
	finish := func() {
		sum.DurationMs = float64(time.Since(started).Milliseconds())
		sum.Stopped = ctx.Err() != nil
		emit("mtu:done", sum)
	}
	// Normalize parameters
	if req.MaxMtu <= 0 {
		req.MaxMtu = mtuEthernet
	}
	if req.MaxMtu < 576 {
		req.MaxMtu = 576
	}
	if req.MaxMtu > 9000 {
		req.MaxMtu = 9000
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 1200
	}
	if req.TimeoutMs < 200 {
		req.TimeoutMs = 200
	}
	if req.TimeoutMs > 5000 {
		req.TimeoutMs = 5000
	}
	sum.MaxMtu = req.MaxMtu
	sum.Gateway = info.Gateway

	target := NormalizeTarget(req.Target)
	if target == "" {
		target = info.Gateway
		sum.Target = target
	}
	if target == "" {
		sum.Error = "请输入目标 IP 或域名（未检测到默认网关，无法留空）"
		sum.Verdict = "bad"
		sum.Conclusion = sum.Error
		finish()
		return
	}
	ips, err := ResolveIPv4(ctx, target)
	if err != nil {
		sum.Error = err.Error()
		sum.Verdict = "bad"
		sum.Conclusion = err.Error()
		finish()
		return
	}
	sum.Target = target
	sum.ResolvedIP = ips[0]
	targetIP := net.ParseIP(ips[0]).To4()
	localMtu, ifName := localMTUFor(info, targetIP)
	sum.LocalMtu = localMtu
	sum.IfaceName = ifName

	capMtu := req.MaxMtu
	if localMtu > 0 && localMtu < capMtu {
		capMtu = localMtu
	}
	if capMtu < 68 {
		capMtu = 68
	}

	var allSteps []MtuStep
	pathMtu, st, note := binarySearchMtu(ctx, req.TaskID, "target", targetIP, capMtu, req.TimeoutMs, emit)
	allSteps = append(allSteps, st...)
	sum.PathMtu = pathMtu
	if pathMtu > mtuHeaderOverhead {
		sum.PathPayload = pathMtu - mtuHeaderOverhead
	}
	targetNote := note

	// Gateway path MTU (skipped if the target itself is the gateway or context cancelled)
	doGW := req.ProbeGateway && info.Gateway != "" && info.Gateway != ips[0] && ctx.Err() == nil
	if doGW {
		gwIP := net.ParseIP(info.Gateway).To4()
		if gwIP != nil {
			gwCap := req.MaxMtu
			gwMtuLocal, _ := localMTUFor(info, gwIP)
			if gwMtuLocal > 0 && gwMtuLocal < gwCap {
				gwCap = gwMtuLocal
			}
			if gwCap < 68 {
				gwCap = 68
			}
			gwBest, gst, _ := binarySearchMtu(ctx, req.TaskID, "gateway", gwIP, gwCap, req.TimeoutMs, emit)
			allSteps = append(allSteps, gst...)
			sum.GatewayMtu = gwBest
		}
	}
	sum.Steps = allSteps

	// Verdict & conclusion
	var advice []string
	switch {
	case pathMtu == 0 && sum.GatewayMtu == 0:
		sum.Verdict = "bad"
		if targetNote != "" {
			sum.Conclusion = "到目标 " + ips[0] + " 的路径 MTU 探测失败：" + targetNote + "。"
		} else {
			sum.Conclusion = "探测失败：未能得到有效的 MTU 结果。"
		}
		advice = append(advice, "若目标禁 Ping，可改用网关地址或允许 ICMP 回显的设备测试；路径 MTU 在 TCP 建联时由系统自动协商（PMTUD），也可在应用侧排查分片问题。")
	case pathMtu == 0:
		sum.Verdict = "warn"
		sum.Conclusion = fmt.Sprintf("目标 %s 未回显带 DF 标志的 ICMP（%s），无法判定到目标的路径 MTU；本机网卡（%s）MTU 为 %d，到网关 %s 的路径 MTU 为 %d。", ips[0], targetNote, ifNameOr(ifName, "默认网卡"), localMtu, info.Gateway, sum.GatewayMtu)
		advice = append(advice, "目标可能配置了防火墙禁止 ICMP 回显；可对同一路径上允许 Ping 的设备（如网关、下一跳）复测以推断路径 MTU。")
	case pathMtu >= mtuEthernet:
		sum.Verdict = "ok"
		msg := fmt.Sprintf("到目标 %s 的路径 MTU 为 %d 字节（最大可通 ICMP 负载 %d 字节）", ips[0], pathMtu, sum.PathPayload)
		if localMtu > pathMtu {
			msg += fmt.Sprintf("；本机网卡 %s 的 MTU 为 %d 字节，路径 MTU 受限于上游链路", ifNameOr(ifName, ""), localMtu)
		} else {
			msg += fmt.Sprintf("，与本机网卡 %s（MTU %d）一致，路径无额外封装开销", ifNameOr(ifName, ""), localMtu)
		}
		if sum.GatewayMtu > 0 {
			msg += fmt.Sprintf("；到网关 %s 的路径 MTU 为 %d 字节", info.Gateway, sum.GatewayMtu)
		}
		msg += "。"
		sum.Conclusion = msg
	case pathMtu >= mtuIPv6Min:
		sum.Verdict = "warn"
		sum.Conclusion = fmt.Sprintf("到目标 %s 的路径 MTU 为 %d 字节（最大可通 ICMP 负载 %d 字节），小于标准以太网 1500 字节：路径上存在封装开销（如 VPN/IPSec、PPPoE、VXLAN 或隧道）。", ips[0], pathMtu, sum.PathPayload)
		if sum.GatewayMtu > 0 && sum.GatewayMtu == pathMtu && sum.GatewayMtu < localMtu {
			sum.Conclusion += fmt.Sprintf("到网关 %s 已是 %d 字节，瓶颈在本地链路/接入侧。", info.Gateway, sum.GatewayMtu)
		} else if sum.GatewayMtu >= mtuEthernet {
			sum.Conclusion += fmt.Sprintf("到网关 %s 仍为 %d 字节，瓶颈在网关之后。", info.Gateway, sum.GatewayMtu)
		}
		advice = append(advice,
			fmt.Sprintf("全路径可用最大 IP 包长为 %d 字节：把该路径上的隧道/虚拟网卡 MTU 调整为 %d，或将 TCP MSS 钳制为 %d（MSS = MTU - 40）可避免大包被丢弃。", pathMtu, pathMtu, pathMtu-40),
			"若只有个别网站/应用出现“能打开但卡死/传大文件失败”，通常就是此类路径 MTU 瓶颈或 ICMP 分片需要报文被过滤导致 PMTUD 失效。")
	case pathMtu > 0:
		sum.Verdict = "bad"
		sum.Conclusion = fmt.Sprintf("到目标 %s 的路径 MTU 仅 %d 字节（低于 IPv6 最小要求 1280 字节），路径存在异常封装、链路配置错误或被中间设备改写，大包将普遍无法通过。", ips[0], pathMtu)
		advice = append(advice, "检查沿途隧道/VPN 的 MTU 配置与链路上是否存在额外的封装层（MPLS/GRE/VXLAN 等）；确认中间设备没有强制分片或错误改写 MTU。")
	}
	sum.Advice = advice
	finish()
}

func ifNameOr(name, fallback string) string {
	if name == "" {
		return fallback
	}
	return name
}
