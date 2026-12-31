package probe

import (
	"context"
	"fmt"
	"math"
	"net"
	"time"

	"netprobe/internal/winapi"
)

// PingRequest describes a ping / TCP ping task.
type PingRequest struct {
	TaskID     string `json:"taskId"`
	Target     string `json:"target"`
	Mode       string `json:"mode"` // icmp | tcp
	Port       int    `json:"port"`
	Count      int    `json:"count"`      // 0 = continuous until stopped
	IntervalMs int    `json:"intervalMs"` // default 1000
	TimeoutMs  int    `json:"timeoutMs"`  // default 1000
	Size       int    `json:"size"`       // payload bytes, default 32
	TTL        int    `json:"ttl"`        // 0 = system default
}

// PingSample is one probe result.
type PingSample struct {
	TaskID  string  `json:"taskId"`
	Seq     int     `json:"seq"`
	OK      bool    `json:"ok"`
	IP      string  `json:"ip"`
	RTTms   float64 `json:"rttMs"`
	TTL     int     `json:"ttl"`
	Status  string  `json:"status"` // ok | timeout | ttl_expired | unreachable | refused | filtered | error
	Message string  `json:"message,omitempty"`
	Time    string  `json:"time"`
}

// PingSummary aggregates a finished ping task.
type PingSummary struct {
	TaskID     string   `json:"taskId"`
	Target     string   `json:"target"`
	ResolvedIP string   `json:"resolvedIp"`
	AllIPs     []string `json:"allIps"`
	Mode       string   `json:"mode"`
	Port       int      `json:"port"`
	Sent       int      `json:"sent"`
	Recv       int      `json:"recv"`
	LossPct    float64  `json:"lossPct"`
	MinMs      float64  `json:"minMs"`
	AvgMs      float64  `json:"avgMs"`
	MaxMs      float64  `json:"maxMs"`
	JitterMs   float64  `json:"jitterMs"`
	StartedAt  string   `json:"startedAt"`
	DurationMs float64  `json:"durationMs"`
	Stopped    bool     `json:"stopped"`
	Error      string   `json:"error,omitempty"`
}

func emitPingError(emit func(string, any), taskID, target, mode string, port int, msg string) {
	summary := PingSummary{
		TaskID: taskID, Target: target, Mode: mode, Port: port,
		StartedAt: time.Now().Format("2006-01-02 15:04:05"), Error: msg,
	}
	emit("ping:done", summary)
}

// RunPing executes a ping task and streams events: ping:sample, ping:done.
func RunPing(ctx context.Context, req PingRequest, emit func(string, any)) {
	if req.Mode == "" {
		req.Mode = "icmp"
	}
	if req.IntervalMs <= 0 {
		req.IntervalMs = 1000
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 1000
	}
	if req.Size <= 0 {
		req.Size = 32
	}
	if req.Size > 65000 {
		req.Size = 65000
	}
	started := time.Now()
	host := NormalizeTarget(req.Target)
	if host == "" {
		emitPingError(emit, req.TaskID, req.Target, req.Mode, req.Port, "请输入目标 IP 或域名")
		return
	}
	ips, err := ResolveIPv4(ctx, host)
	if err != nil {
		emitPingError(emit, req.TaskID, req.Target, req.Mode, req.Port, err.Error())
		return
	}
	ipStr := ips[0]
	ipObj := net.ParseIP(ipStr)

	summary := PingSummary{
		TaskID:     req.TaskID,
		Target:     req.Target,
		ResolvedIP: ipStr,
		AllIPs:     ips,
		Mode:       req.Mode,
		Port:       req.Port,
		StartedAt:  started.Format("2006-01-02 15:04:05"),
	}

	payload := make([]byte, req.Size)
	for i := range payload {
		payload[i] = byte(i)
	}
	port := req.Port
	if req.Mode == "tcp" && port <= 0 {
		port = 80
	}

	var rtts []float64
	seq := 0

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		default:
		}
		seq++
		s := PingSample{
			TaskID: req.TaskID,
			Seq:    seq,
			IP:     ipStr,
			Time:   time.Now().Format("15:04:05.000"),
		}
		if req.Mode == "tcp" {
			ok, st, rtt, msg := TCPProbe(ipStr, port, time.Duration(req.TimeoutMs)*time.Millisecond)
			s.OK = ok
			s.RTTms = rtt
			s.Status = st
			s.Message = msg
		} else {
			r := winapi.IcmpEcho(ipObj, payload, req.TTL, req.TimeoutMs)
			if r.OK {
				s.OK = true
				s.RTTms = r.RTTms
				s.TTL = r.TTL
				s.Status = "ok"
			} else {
				st, msg := classifyIcmp(r)
				s.Status = st
				s.Message = msg
				if r.From != nil && !r.From.Equal(ipObj) {
					s.Message = fmt.Sprintf("来自 %s：%s", r.From.String(), msg)
				}
			}
		}

		summary.Sent++
		if s.OK {
			summary.Recv++
			rtts = append(rtts, s.RTTms)
			recompute(&summary, rtts)
		}
		summary.LossPct = round2(float64(summary.Sent-summary.Recv) / float64(summary.Sent) * 100)
		summary.DurationMs = float64(time.Since(started).Milliseconds())
		emit("ping:sample", s)

		if req.Count > 0 && seq >= req.Count {
			break loop
		}
		t := time.NewTimer(time.Duration(req.IntervalMs) * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			break loop
		case <-t.C:
		}
	}

	summary.DurationMs = float64(time.Since(started).Milliseconds())
	summary.Stopped = ctx.Err() != nil || (req.Count == 0)
	emit("ping:done", summary)
}

func recompute(s *PingSummary, rtts []float64) {
	min, max, sum := rtts[0], rtts[0], 0.0
	for _, v := range rtts {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
		sum += v
	}
	avg := sum / float64(len(rtts))
	dev := 0.0
	for _, v := range rtts {
		dev += math.Abs(v - avg)
	}
	dev = dev / float64(len(rtts))
	s.MinMs = min
	s.MaxMs = max
	s.AvgMs = round2(avg)
	s.JitterMs = round2(dev)
}

func classifyIcmp(r winapi.EchoResult) (string, string) {
	if r.From != nil {
		switch r.Status {
		case winapi.IPTTLExpiredTransit, winapi.IPTTLExpiredReassembly:
			return "ttl_expired", "TTL 过期"
		case winapi.IPDestNetUnreachable:
			return "unreachable", "目标网络不可达"
		case winapi.IPDestHostUnreachable:
			return "unreachable", "目标主机不可达"
		case winapi.IPDestProtUnreachable:
			return "unreachable", "协议不可达"
		case winapi.IPDestPortUnreachable:
			return "unreachable", "端口不可达"
		}
	}
	switch r.Errno {
	case winapi.IPReqTimedOut:
		return "timeout", "请求超时"
	case winapi.IPGeneralFailure:
		return "error", "一般性故障（可能无法路由到目标）"
	}
	if r.Status != 0 {
		return "error", fmt.Sprintf("ICMP 状态码 %d", r.Status)
	}
	if r.Errno != 0 {
		return "error", fmt.Sprintf("系统错误码 %d", r.Errno)
	}
	return "timeout", "请求超时"
}
