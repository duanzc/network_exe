package storm

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"netprobe/internal/sysinfo"
	"netprobe/internal/winapi"
)

// minPpsForPct 是“非单播占比”阈值生效所需的最小非单播包速率：
// 安静网段里偶尔 1 个广播包就会让占比接近 100%，必须同时有足够包速率才判告警。
const minPpsForPct = 20.0

// LoopRequest describes a storm / loop-tendency monitoring task.
type LoopRequest struct {
	TaskID      string   `json:"taskId"`
	Adapters    []string `json:"adapters,omitempty"`    // 网卡友好名（如 WLAN）；空 = 自动选择全部已启用、有 IPv4 的网卡
	DurationSec int      `json:"durationSec,omitempty"` // 采样时长（秒），默认 15，范围 5~120
	IntervalMs  int      `json:"intervalMs,omitempty"`  // 采样间隔（毫秒），默认 1000，范围 250~5000
	WarnPps     float64  `json:"warnPps,omitempty"`     // 非单播告警阈值（包/秒），默认 200
	BadPps      float64  `json:"badPps,omitempty"`      // 非单播严重阈值（包/秒），默认 1000
	PctWarn     float64  `json:"pctWarn,omitempty"`     // 非单播占比告警阈值（%），默认 30
}

// AdapterRate is one adapter's counters for a single sample interval.
type AdapterRate struct {
	Name      string  `json:"name"`
	RxPps     float64 `json:"rxPps"`       // 收包总速率（单播 + 非单播）
	UniPps    float64 `json:"uniPps"`      // 单播收包速率
	NonUniPps float64 `json:"nonUniPps"`   // 广播 + 组播（非单播）收包速率
	NonUniPct float64 `json:"nonUniPct"`   // 非单播占收包比例（%）
	RxMbps    float64 `json:"rxMbps"`      // 接收速率（Mbps）
	DiscPps   float64 `json:"discardPps"`  // 接收丢弃速率
	ErrPps    float64 `json:"errorPps"`    // 接收错误速率
	LinkMbps  float64 `json:"linkMbps"`    // 链路速率（Mbps）
	Verdict   string  `json:"verdict"`     // ok | warn | bad
}

// Sample is one sampling tick covering all monitored adapters.
type Sample struct {
	TaskID    string        `json:"taskId"`
	Index     int           `json:"index"`
	Total     int           `json:"total"`
	ElapsedMs int           `json:"elapsedMs"`
	Adapters  []AdapterRate `json:"adapters"`
}

// AdapterSummary aggregates one adapter over the whole monitoring window.
type AdapterSummary struct {
	Name         string  `json:"name"`
	Description  string  `json:"description,omitempty"`
	LinkMbps     float64 `json:"linkMbps"`
	AvgNonUniPps float64 `json:"avgNonUniPps"`
	MaxNonUniPps float64 `json:"maxNonUniPps"`
	AvgUniPps    float64 `json:"avgUniPps"`
	AvgPct       float64 `json:"avgNonUniPct"`
	MaxPct       float64 `json:"maxNonUniPct"`
	AvgRxMbps    float64 `json:"avgRxMbps"`
	AvgDiscPps   float64 `json:"avgDiscardPps"`
	AvgErrPps    float64 `json:"avgErrorPps"`
	HighSamples  int     `json:"highSamples"` // 达到告警条件的采样点数
	BadSamples   int     `json:"badSamples"`  // 达到严重条件的采样点数
	Samples      int     `json:"samples"`
	Verdict      string  `json:"verdict"`
	Note         string  `json:"note,omitempty"`
}

// Summary is the final result of a loop / storm monitoring task.
type Summary struct {
	TaskID      string           `json:"taskId"`
	StartedAt   string           `json:"startedAt"`
	DurationMs  float64          `json:"durationMs"`
	IntervalMs  int              `json:"intervalMs"`
	DurationSec int              `json:"durationSec"`
	Samples     int              `json:"samples"`
	WarnPps     float64          `json:"warnPps"`
	BadPps      float64          `json:"badPps"`
	PctWarn     float64          `json:"pctWarn"`
	Adapters    []AdapterSummary `json:"adapters"`
	Verdict     string           `json:"verdict"` // ok | warn | bad
	Conclusion  string           `json:"conclusion"`
	Advice      []string         `json:"advice,omitempty"`
	Stopped     bool             `json:"stopped"`
	Error       string           `json:"error,omitempty"`
}

type targetInfo struct {
	name  string
	desc  string
	index int
	link  float64
}

func round1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10) / 10
}

func delta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return 0 // 计数器重置（网卡重启/驱动重载）时按 0 处理
}

// normalize applies defaults and bounds to the request.
func normalize(req *LoopRequest) {
	if req.DurationSec <= 0 {
		req.DurationSec = 15
	}
	if req.DurationSec < 5 {
		req.DurationSec = 5
	}
	if req.DurationSec > 120 {
		req.DurationSec = 120
	}
	if req.IntervalMs <= 0 {
		req.IntervalMs = 1000
	}
	if req.IntervalMs < 250 {
		req.IntervalMs = 250
	}
	if req.IntervalMs > 5000 {
		req.IntervalMs = 5000
	}
	if req.WarnPps <= 0 {
		req.WarnPps = 200
	}
	if req.BadPps <= 0 {
		req.BadPps = 1000
	}
	if req.BadPps < req.WarnPps {
		req.BadPps = req.WarnPps * 5
	}
	if req.PctWarn <= 0 {
		req.PctWarn = 30
	}
	if req.PctWarn > 100 {
		req.PctWarn = 100
	}
}

// rateVerdict judges one sample against the thresholds.
func rateVerdict(r AdapterRate, req LoopRequest) string {
	if r.NonUniPps >= req.BadPps {
		return "bad"
	}
	if r.NonUniPps >= req.WarnPps {
		return "warn"
	}
	if r.NonUniPps >= minPpsForPct && r.NonUniPct >= req.PctWarn {
		return "warn"
	}
	return "ok"
}

// pickTargets resolves which interfaces to monitor. It uses GetIfEntry2 rows
// (which expose 64-bit unicast / non-unicast / discard / error counters) and
// sysinfo friendly names; loopback and NDIS filter miniport instances are skipped.
func pickTargets(wanted []string) ([]targetInfo, error) {
	rows, err := winapi.GetIfEntries()
	if err != nil {
		return nil, fmt.Errorf("读取网卡计数器失败：%v", err)
	}
	byAlias := map[string]winapi.IfEntry{}
	byIndex := map[int]winapi.IfEntry{}
	for _, r := range rows {
		if r.OperStatus != winapi.IfOperStatusUp {
			continue
		}
		if r.Alias == "" || strings.HasPrefix(strings.ToLower(r.Alias), "loopback") {
			continue
		}
		if strings.HasSuffix(r.Alias, "-0000") { // NDIS 轻量筛选器/中间驱动实例，不是真实网卡
			continue
		}
		byAlias[strings.ToLower(r.Alias)] = r
		byIndex[r.Index] = r
	}
	info := sysinfo.Get()
	indexByName := map[string]int{}
	for _, a := range info.Adapters {
		indexByName[strings.ToLower(a.Name)] = a.Index
	}
	out := make([]targetInfo, 0, 4)
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		key := strings.ToLower(name)
		if key == "" || seen[key] {
			return
		}
		row, ok := byAlias[key]
		if !ok {
			if idx, found := indexByName[key]; found {
				row, ok = byIndex[idx]
			}
		}
		if !ok {
			return
		}
		seen[key] = true
		out = append(out, targetInfo{name: row.Alias, desc: row.Description, index: row.Index, link: row.RecvLinkMbps})
	}
	for _, n := range wanted {
		add(n)
	}
	if len(out) == 0 {
		// 未指定（或指定的都匹配不到）时，自动选全部已启用、有非 APIPA IPv4 的网卡
		for _, a := range info.Adapters {
			if !a.Up || a.Loopback || len(a.IPv4) == 0 {
				continue
			}
			if strings.HasPrefix(a.IPv4[0].IP, "169.254.") {
				continue
			}
			add(a.Name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("未找到已启用的网卡，无法进行环路风暴监测")
	}
	return out, nil
}

// Run monitors adapter traffic counters and streams loop:sample / loop:done.
// It detects storm / loop tendencies on L2 by watching the broadcast+multicast
// (non-unicast) packet rate and share on each selected adapter.
func Run(ctx context.Context, req LoopRequest, emit func(string, any)) {
	started := time.Now()
	normalize(&req)
	base := Summary{
		TaskID: req.TaskID, StartedAt: started.Format("2006-01-02 15:04:05"), IntervalMs: req.IntervalMs,
		DurationSec: req.DurationSec, WarnPps: req.WarnPps, BadPps: req.BadPps, PctWarn: req.PctWarn,
	}
	targets, err := pickTargets(req.Adapters)
	if err != nil {
		base.Error = err.Error()
		base.DurationMs = float64(time.Since(started).Milliseconds())
		emit("loop:done", base)
		return
	}
	snapshot := func() map[int]winapi.IfEntry {
		m := map[int]winapi.IfEntry{}
		rows, rerr := winapi.GetIfEntries()
		if rerr != nil {
			return m
		}
		for _, r := range rows {
			m[r.Index] = r
		}
		return m
	}
	prev := snapshot()
	interval := time.Duration(req.IntervalMs) * time.Millisecond
	nTotal := req.DurationSec * 1000 / req.IntervalMs
	if nTotal < 1 {
		nTotal = 1
	}
	samples := make([]Sample, 0, nTotal)
	stopped := false
	lastT := time.Now()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

loop:
	for i := 1; i <= nTotal; i++ {
		select {
		case <-ctx.Done():
			stopped = true
			break loop
		case <-ticker.C:
		}
		cur := snapshot()
		now := time.Now()
		elapsedSec := now.Sub(lastT).Seconds()
		if elapsedSec <= 0 {
			elapsedSec = interval.Seconds()
		}
		lastT = now
		smp := Sample{TaskID: req.TaskID, Index: i, Total: nTotal, ElapsedMs: int(now.Sub(started).Milliseconds())}
		for _, t := range targets {
			r := AdapterRate{Name: t.name, LinkMbps: round1(t.link)}
			if c, ok := cur[t.index]; ok {
				p, hasPrev := prev[t.index]
				if !hasPrev {
					p = c
				}
				dU := delta(c.InUcastPkts, p.InUcastPkts)
				dN := delta(c.InNUcastPkts, p.InNUcastPkts)
				dOct := delta(c.InOctets, p.InOctets)
				dDisc := delta(c.InDiscards, p.InDiscards)
				dErr := delta(c.InErrors, p.InErrors)
				r.UniPps = round1(float64(dU) / elapsedSec)
				r.NonUniPps = round1(float64(dN) / elapsedSec)
				rx := dU + dN
				r.RxPps = round1(float64(rx) / elapsedSec)
				if rx > 0 {
					r.NonUniPct = round1(float64(dN) / float64(rx) * 100)
				}
				r.RxMbps = round1(float64(dOct) * 8 / elapsedSec / 1e6)
				r.DiscPps = round1(float64(dDisc) / elapsedSec)
				r.ErrPps = round1(float64(dErr) / elapsedSec)
			}
			r.Verdict = rateVerdict(r, req)
			smp.Adapters = append(smp.Adapters, r)
		}
		prev = cur
		samples = append(samples, smp)
		emit("loop:sample", smp)
	}
	sum := summarize(samples, req, targets, stopped)
	sum.StartedAt = base.StartedAt
	sum.DurationMs = float64(time.Since(started).Milliseconds())
	emit("loop:done", sum)
}

// summarize aggregates samples into the final verdict. Pure function (unit-testable).
func summarize(samples []Sample, req LoopRequest, targets []targetInfo, stopped bool) Summary {
	s := Summary{
		TaskID: req.TaskID, IntervalMs: req.IntervalMs, DurationSec: req.DurationSec, Samples: len(samples),
		WarnPps: req.WarnPps, BadPps: req.BadPps, PctWarn: req.PctWarn, Stopped: stopped,
		Adapters: []AdapterSummary{},
	}
	for _, t := range targets {
		as := AdapterSummary{Name: t.name, Description: t.desc, LinkMbps: round1(t.link)}
		var sumNonUni, sumUni, sumPct, sumMbps, sumDisc, sumErr float64
		for _, smp := range samples {
			for _, r := range smp.Adapters {
				if r.Name != t.name {
					continue
				}
				as.Samples++
				if r.NonUniPps > as.MaxNonUniPps {
					as.MaxNonUniPps = r.NonUniPps
				}
				if r.NonUniPct > as.MaxPct {
					as.MaxPct = r.NonUniPct
				}
				sumNonUni += r.NonUniPps
				sumUni += r.UniPps
				sumPct += r.NonUniPct
				sumMbps += r.RxMbps
				sumDisc += r.DiscPps
				sumErr += r.ErrPps
				switch r.Verdict {
				case "bad":
					as.BadSamples++
					as.HighSamples++
				case "warn":
					as.HighSamples++
				}
			}
		}
		if as.Samples > 0 {
			n := float64(as.Samples)
			as.AvgNonUniPps = round1(sumNonUni / n)
			as.AvgUniPps = round1(sumUni / n)
			as.AvgPct = round1(sumPct / n)
			as.AvgRxMbps = round1(sumMbps / n)
			as.AvgDiscPps = round1(sumDisc / n)
			as.AvgErrPps = round1(sumErr / n)
		}
		need := 2
		if as.Samples < 2 {
			need = 1
		}
		switch {
		case as.BadSamples >= need:
			as.Verdict = "bad"
			as.Note = fmt.Sprintf("非单播峰值 %.0f 包/秒（≥ 严重阈值 %.0f），%d/%d 个采样点达到严重级别", as.MaxNonUniPps, req.BadPps, as.BadSamples, as.Samples)
		case as.HighSamples >= need:
			as.Verdict = "warn"
			as.Note = fmt.Sprintf("非单播峰值 %.0f 包/秒、平均占比 %.1f%%（告警阈值 %.0f 包/秒 / %.0f%%），%d/%d 个采样点偏高", as.MaxNonUniPps, as.AvgPct, req.WarnPps, req.PctWarn, as.HighSamples, as.Samples)
		default:
			as.Verdict = "ok"
		}
		if as.Samples == 0 {
			as.Note = "未采集到样本"
		}
		s.Adapters = append(s.Adapters, as)
	}

	// overall verdict = worst adapter verdict
	s.Verdict = "ok"
	var badParts, warnParts []string
	maxNonUni := 0.0
	for _, a := range s.Adapters {
		if a.MaxNonUniPps > maxNonUni {
			maxNonUni = a.MaxNonUniPps
		}
		switch a.Verdict {
		case "bad":
			s.Verdict = "bad"
			badParts = append(badParts, fmt.Sprintf("网卡「%s」非单播（广播+组播）峰值 %.0f 包/秒，平均占比 %.1f%%，%d/%d 个采样点达到严重阈值（%.0f 包/秒）", a.Name, a.MaxNonUniPps, a.AvgPct, a.BadSamples, a.Samples, req.BadPps))
		case "warn":
			if s.Verdict == "ok" {
				s.Verdict = "warn"
			}
			warnParts = append(warnParts, fmt.Sprintf("网卡「%s」非单播峰值 %.0f 包/秒，平均占比 %.1f%%", a.Name, a.MaxNonUniPps, a.AvgPct))
		}
	}
	switch s.Verdict {
	case "bad":
		s.Conclusion = "检测到疑似二层环路 / 广播风暴：" + strings.Join(badParts, "；") + "。"
		if len(warnParts) > 0 {
			s.Conclusion += " 另有：" + strings.Join(warnParts, "；") + "。"
		}
	case "warn":
		s.Conclusion = "非单播流量偏高，存在广播风暴 / 环路风险：" + strings.Join(warnParts, "；") + "（告警阈值 " + fmt.Sprintf("%.0f", req.WarnPps) + " 包/秒或占比 " + fmt.Sprintf("%.0f", req.PctWarn) + "%）。"
	default:
		s.Conclusion = fmt.Sprintf("采样 %d 个点（%d 秒）内各网卡广播/组播（非单播）流量正常，未发现环路风暴迹象：最高非单播 %.0f 包/秒，阈值 %.0f 包/秒 / 占比 %.0f%%。", len(samples), req.DurationSec, maxNonUni, req.WarnPps, req.PctWarn)
		if stopped {
			s.Conclusion = "（手动提前停止）" + s.Conclusion
		}
	}
	if s.Verdict != "ok" {
		s.Advice = []string{
			"检查本机所在交换机端口是否存在网线插成环（同一台交换机的两个口被同一根网线连接，或下联设备回接），拔掉可疑线路后复测。",
			"在交换机上开启生成树（STP/RSTP/MSTP）或环路检测（如 loopback-detect / loopback-detection），并查看交换机 CPU 占用、端口流量与 MAC 地址漂移日志，定位环路端口。",
			"排查异常广播/组播源：大量 ARP 请求、DHCP 广播、组播视频流（IPTV/工业组播）也会推高非单播流量，需结合业务判断。",
			"若下联多级交换机或无线 AP，逐级断开下联设备缩小范围后再复测。",
		}
	}
	return s
}
