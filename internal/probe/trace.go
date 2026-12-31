package probe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// TraceRequest describes a traceroute task.
type TraceRequest struct {
	TaskID    string `json:"taskId"`
	Target    string `json:"target"`
	MaxHops   int    `json:"maxHops"`
	TimeoutMs int    `json:"timeoutMs"`
	Probes    int    `json:"probes"`
}

// TraceHop is one hop line from traceroute.
type TraceHop struct {
	TaskID  string    `json:"taskId"`
	Hop     int       `json:"hop"`
	IP      string    `json:"ip"`
	Labels  []string  `json:"labels"` // per-probe display: "<1" | "12" | "*"
	RTTs    []float64 `json:"rtts"`   // -1 = timeout, 0.5 = "<1ms"
	AvgMs   float64   `json:"avgMs"`  // -1 when all lost
	LossPct float64   `json:"lossPct"`
	Reached bool      `json:"reached"`
	InLoop  bool      `json:"inLoop,omitempty"` // 属于检测到的路由环路区间
	Time    string    `json:"time"`
}

// TraceSummary aggregates a trace task.
type TraceSummary struct {
	TaskID     string     `json:"taskId"`
	Target     string     `json:"target"`
	ResolvedIP string     `json:"resolvedIp"`
	Hops       []TraceHop `json:"hops"`
	Reached    bool       `json:"reached"`
	DurationMs float64    `json:"durationMs"`
	Stopped    bool       `json:"stopped"`
	Error      string     `json:"error,omitempty"`

	// 三层路由环路检测：路径中同一路由器 IP 再次出现即判定存在环路。
	Loop      bool     `json:"loop"`
	LoopIPs   []string `json:"loopIps,omitempty"`
	LoopHops  []int    `json:"loopHops,omitempty"` // [首次出现的跳数, 再次出现的跳数]
	LoopPath  []string `json:"loopPath,omitempty"` // 环路区间内的 IP 序列，如 A → B → A
	LoopNote  string   `json:"loopNote,omitempty"`
	Truncated bool     `json:"truncated,omitempty"` // 检测到环路后提前终止追踪
}

// findTraceLoop scans hops in order for the first router IP that appears on more
// than one hop. It returns the hop numbers of the first and the repeated
// occurrence (both 1-based, as printed by tracert) and the IP.
func findTraceLoop(hops []TraceHop) (found bool, firstHop, repeatHop int, ip string) {
	seen := map[string]int{}
	for _, h := range hops {
		if h.IP == "" {
			continue
		}
		if first, ok := seen[h.IP]; ok {
			return true, first, h.Hop, h.IP
		}
		seen[h.IP] = h.Hop
	}
	return false, 0, 0, ""
}

// analyzeTraceLoop fills the loop fields of the summary when a repeated hop IP
// is found. It returns true when a loop was detected.
func analyzeTraceLoop(summary *TraceSummary) bool {
	found, first, repeat, ip := findTraceLoop(summary.Hops)
	if !found {
		return false
	}
	summary.Loop = true
	summary.LoopIPs = []string{ip}
	summary.LoopHops = []int{first, repeat}
	path := make([]string, 0, 8)
	for i := range summary.Hops {
		h := &summary.Hops[i]
		if h.Hop >= first && h.Hop <= repeat {
			h.InLoop = true
			if h.IP != "" {
				path = append(path, h.IP)
			} else {
				path = append(path, "*")
			}
		}
	}
	if len(path) < 2 {
		path = []string{ip, ip}
	}
	summary.LoopPath = path
	summary.LoopNote = fmt.Sprintf("第 %d 跳与第 %d 跳返回同一设备 %s，路径成环（%s），判定为三层路由环路，已提前终止追踪", first, repeat, ip, strings.Join(path, " → "))
	return true
}

// RunTrace runs the system tracert.exe and streams parsed hops: trace:hop, trace:done.
func RunTrace(ctx context.Context, req TraceRequest, emit func(string, any)) {
	started := time.Now()
	if req.MaxHops <= 0 {
		req.MaxHops = 30
	}
	if req.MaxHops > 64 {
		req.MaxHops = 64
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 1500
	}
	if req.TimeoutMs < 100 {
		req.TimeoutMs = 100
	}
	_ = req.Probes
	summary := TraceSummary{TaskID: req.TaskID, Target: req.Target}
	host := NormalizeTarget(req.Target)
	if host == "" {
		summary.Error = "请输入目标 IP 或域名"
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("trace:done", summary)
		return
	}
	var targetIP string
	if ips, err := ResolveIPv4(ctx, host); err == nil && len(ips) > 0 {
		targetIP = ips[0]
	} else if net.ParseIP(host) != nil {
		targetIP = host
	} else if err != nil {
		summary.Error = err.Error()
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("trace:done", summary)
		return
	}
	summary.ResolvedIP = targetIP

	args := []string{"-d", "-h", strconv.Itoa(req.MaxHops), "-w", strconv.Itoa(req.TimeoutMs), host}
	// Windows tracert 固定每跳 3 次探测，不支持 -q 参数
	cmd := exec.CommandContext(ctx, "tracert.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		summary.Error = err.Error()
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("trace:done", summary)
		return
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		summary.Error = "无法启动 tracert：" + err.Error()
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("trace:done", summary)
		return
	}

	var mu sync.Mutex
	loopDetected := false
	reader := bufio.NewReaderSize(stdout, 64*1024)
	for {
		line, rerr := reader.ReadString('\n')
		if len(line) > 0 {
			if hop, ok := parseTracertLine(line); ok {
				hop.TaskID = req.TaskID
				hop.Time = time.Now().Format("15:04:05")
				if targetIP != "" && hop.IP == targetIP {
					hop.Reached = true
				}
				mu.Lock()
				summary.Hops = append(summary.Hops, hop)
				if hop.Reached {
					summary.Reached = true
				}
				mu.Unlock()
				emit("trace:hop", hop)
				// 三层路由环路识别：同一跳 IP 再次出现 → 立即停止 tracert（避免继续空跑）
				if !loopDetected && !hop.Reached && hop.IP != "" {
					if found, _, _, _ := findTraceLoop(summary.Hops); found {
						loopDetected = true
						if cmd.Process != nil {
							_ = cmd.Process.Kill()
						}
						break
					}
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	waitErr := cmd.Wait()
	summary.DurationMs = float64(time.Since(started).Milliseconds())
	summary.Stopped = ctx.Err() != nil
	if loopDetected {
		analyzeTraceLoop(&summary)
		summary.Truncated = true
	} else if waitErr != nil && ctx.Err() == nil {
		summary.Error = "tracert 执行异常：" + waitErr.Error()
	}
	if len(summary.Hops) == 0 && summary.Error == "" {
		summary.Error = "未获取到任何路由信息"
	}
	emit("trace:done", summary)
}

// parseTracertLine parses one hop line of Windows tracert output (locale independent for numbers).
func parseTracertLine(line string) (TraceHop, bool) {
	var h TraceHop
	line = strings.TrimSpace(line)
	if line == "" {
		return h, false
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return h, false
	}
	hop, err := strconv.Atoi(fields[0])
	if err != nil || hop <= 0 || hop > 128 {
		return h, false
	}
	h.Hop = hop
	for _, f := range fields[1:] {
		if f == "*" {
			h.Labels = append(h.Labels, "*")
			h.RTTs = append(h.RTTs, -1)
			continue
		}
		if f == "<1" {
			h.Labels = append(h.Labels, "<1")
			h.RTTs = append(h.RTTs, 0.5)
			continue
		}
		if strings.HasPrefix(f, "<") {
			if v, verr := strconv.ParseFloat(f[1:], 64); verr == nil && v >= 0 && v < 100000 {
				h.Labels = append(h.Labels, "<"+strconv.FormatFloat(v, 'f', -1, 64))
				h.RTTs = append(h.RTTs, 0.5)
				continue
			}
		}
		if v, verr := strconv.ParseFloat(f, 64); verr == nil && v >= 0 && v < 100000 {
			h.Labels = append(h.Labels, strconv.FormatFloat(v, 'f', -1, 64))
			h.RTTs = append(h.RTTs, v)
			continue
		}
		if ip := net.ParseIP(f); ip != nil {
			if ip4 := ip.To4(); ip4 != nil && h.IP == "" {
				h.IP = ip4.String()
			}
			continue
		}
		// unit words ("ms", "毫秒") and other locale text are ignored
	}
	if len(h.RTTs) == 0 {
		return h, false
	}
	sum, n, lost := 0.0, 0, 0
	for _, v := range h.RTTs {
		if v < 0 {
			lost++
			continue
		}
		sum += v
		n++
	}
	if n > 0 {
		h.AvgMs = round2(sum / float64(n))
	} else {
		h.AvgMs = -1
	}
	h.LossPct = round2(float64(lost) / float64(len(h.RTTs)) * 100)
	return h, true
}
