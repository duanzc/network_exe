package speed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netprobe/internal/winapi"
)

// Request describes a speed test task.
type Request struct {
	TaskID      string `json:"taskId"`
	URL         string `json:"url"`
	Direction   string `json:"direction"` // down | up
	Streams     int    `json:"streams"`
	DurationSec int    `json:"durationSec"`
	PingTarget  string `json:"pingTarget"`
}

// Tick is a periodic progress sample.
type Tick struct {
	TaskID    string  `json:"taskId"`
	ElapsedMs float64 `json:"elapsedMs"`
	Mbps      float64 `json:"mbps"`
	AvgMbps   float64 `json:"avgMbps"`
	Bytes     int64   `json:"bytes"`
}

// Result is the final speed test outcome.
type Result struct {
	TaskID            string  `json:"taskId"`
	URL               string  `json:"url"`
	Direction         string  `json:"direction"`
	Streams           int     `json:"streams"`
	DurationMs        float64 `json:"durationMs"`
	Bytes             int64   `json:"bytes"`
	AvgMbps           float64 `json:"avgMbps"`
	PeakMbps          float64 `json:"peakMbps"`
	IdleLatencyMs     float64 `json:"idleLatencyMs"`
	LoadedLatencyMs   float64 `json:"loadedLatencyMs"`
	LatencyIncreaseMs float64 `json:"latencyIncreaseMs"`
	Grade             string  `json:"grade"`
	Error             string  `json:"error,omitempty"`
	Stopped           bool    `json:"stopped"`
}

type zeroReader struct{ n *atomic.Int64 }

func (z zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	if z.n != nil {
		z.n.Add(int64(len(p)))
	}
	return len(p), nil
}

// Run executes a download or upload throughput test and streams speed:tick / speed:done.
func Run(ctx context.Context, req Request, emit func(string, any)) {
	started := time.Now()
	res := Result{TaskID: req.TaskID, URL: req.URL, Direction: req.Direction, Streams: req.Streams}
	finish := func() {
		res.DurationMs = float64(time.Since(started).Milliseconds())
		res.Stopped = ctx.Err() != nil
		emit("speed:done", res)
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		res.Error = "请输入测速地址（HTTP/HTTPS URL）"
		finish()
		return
	}
	if !strings.Contains(req.URL, "://") {
		req.URL = "http://" + req.URL
	}
	u, uerr := url.Parse(req.URL)
	if uerr != nil || u.Host == "" {
		res.Error = "测速地址格式不正确"
		finish()
		return
	}
	if req.Direction == "" {
		req.Direction = "down"
	}
	if req.Streams <= 0 {
		req.Streams = 4
	}
	if req.Streams > 16 {
		req.Streams = 16
	}
	if req.DurationSec <= 0 {
		req.DurationSec = 10
	}
	if req.DurationSec > 120 {
		req.DurationSec = 120
	}
	res.Streams = req.Streams

	// latency probe target
	pingIP := req.PingTarget
	if pingIP == "" {
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			pingIP = ip.String()
		} else if ips, err := net.LookupIP(u.Hostname()); err == nil && len(ips) > 0 {
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					pingIP = v4.String()
					break
				}
			}
		}
	}
	if pingIP != "" && net.ParseIP(pingIP) != nil {
		res.IdleLatencyMs = idleLatency(pingIP)
	}

	tctx, cancel := context.WithTimeout(ctx, time.Duration(req.DurationSec)*time.Second)
	defer cancel()

	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second,
		MaxIdleConnsPerHost: req.Streams + 2,
		DisableCompression:  true,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   false,
	}
	client := &http.Client{Transport: tr}

	var total atomic.Int64
	var errMu sync.Mutex
	var firstErr error
	setErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	bufPool := sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

	var wg sync.WaitGroup
	for i := 0; i < req.Streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if req.Direction == "up" {
				body := io.LimitReader(zeroReader{n: &total}, 1<<42)
				hreq, err := http.NewRequestWithContext(tctx, http.MethodPost, req.URL, body)
				if err != nil {
					setErr(err)
					return
				}
				hreq.Header.Set("User-Agent", "NetProbe/1.0")
				hreq.Header.Set("Content-Type", "application/octet-stream")
				resp, err := client.Do(hreq)
				if err != nil {
					setErr(err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode >= 400 {
					setErr(fmt.Errorf("服务器返回 HTTP %d", resp.StatusCode))
				}
				return
			}
			hreq, err := http.NewRequestWithContext(tctx, http.MethodGet, req.URL, nil)
			if err != nil {
				setErr(err)
				return
			}
			hreq.Header.Set("User-Agent", "NetProbe/1.0")
			hreq.Header.Set("Cache-Control", "no-cache")
			resp, err := client.Do(hreq)
			if err != nil {
				setErr(err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode >= 400 {
				setErr(fmt.Errorf("服务器返回 HTTP %d", resp.StatusCode))
				return
			}
			pb := bufPool.Get().(*[]byte)
			defer bufPool.Put(pb)
			buf := *pb
			for {
				n, rerr := resp.Body.Read(buf)
				if n > 0 {
					total.Add(int64(n))
				}
				if rerr != nil {
					if rerr != io.EOF && tctx.Err() == nil {
						setErr(rerr)
					}
					return
				}
				if tctx.Err() != nil {
					return
				}
			}
		}()
	}

	// ticking
	doneCh := make(chan struct{})
	stopTick := make(chan struct{})
	go func() {
		last := int64(0)
		lastT := time.Now()
		peak := 0.0
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopTick:
				close(doneCh)
				return
			case now := <-ticker.C:
				cur := total.Load()
				dt := now.Sub(lastT).Seconds()
				delta := cur - last
				last = cur
				lastT = now
				mbps := 0.0
				if dt > 0 {
					mbps = float64(delta) * 8 / dt / 1e6
				}
				if mbps > peak {
					peak = mbps
				}
				elapsed := time.Since(started).Seconds()
				avg := 0.0
				if elapsed > 0 {
					avg = float64(cur) * 8 / elapsed / 1e6
				}
				res.PeakMbps = round2(peak)
				emit("speed:tick", Tick{TaskID: req.TaskID, ElapsedMs: float64(time.Since(started).Milliseconds()), Mbps: round2(mbps), AvgMbps: round2(avg), Bytes: cur})
			}
		}
	}()

	// loaded latency sampler
	var latMu sync.Mutex
	var latSum float64
	var latN int
	latStop := make(chan struct{})
	if pingIP != "" && net.ParseIP(pingIP) != nil && res.IdleLatencyMs > 0 {
		go func() {
			payload := []byte("netprobe-speed")
			ip := net.ParseIP(pingIP)
			for {
				select {
				case <-latStop:
					return
				case <-tctx.Done():
					return
				case <-time.After(150 * time.Millisecond):
				}
				r := winapi.IcmpEcho(ip, payload, 0, 1000)
				if r.OK {
					latMu.Lock()
					latSum += r.RTTms
					latN++
					latMu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
	close(stopTick)
	close(latStop)
	<-doneCh

	res.Bytes = total.Load()
	elapsed := time.Since(started).Seconds()
	if elapsed > 0 {
		res.AvgMbps = round2(float64(res.Bytes) * 8 / elapsed / 1e6)
	}
	if errMu.Lock(); firstErr != nil && res.Bytes == 0 {
		res.Error = describeSpeedErr(firstErr)
	}
	errMu.Unlock()
	if res.Error == "" && res.Bytes == 0 && req.Direction == "up" {
		// upload counting is done below for real uploads
	}

	latMu.Lock()
	if latN > 0 {
		res.LoadedLatencyMs = round2(latSum / float64(latN))
		if res.IdleLatencyMs > 0 {
			res.LatencyIncreaseMs = round2(res.LoadedLatencyMs - res.IdleLatencyMs)
			res.Grade = gradeLatency(res.LatencyIncreaseMs)
		}
	}
	latMu.Unlock()
	res.DurationMs = float64(time.Since(started).Milliseconds())
	res.Stopped = ctx.Err() != nil
	emit("speed:done", res)
}

func idleLatency(ip string) float64 {
	ipObj := net.ParseIP(ip)
	if ipObj == nil {
		return 0
	}
	payload := []byte("netprobe-idle")
	sum, n := 0.0, 0
	for i := 0; i < 4; i++ {
		r := winapi.IcmpEcho(ipObj, payload, 0, 1000)
		if r.OK {
			sum += r.RTTms
			n++
		}
		time.Sleep(80 * time.Millisecond)
	}
	if n == 0 {
		return 0
	}
	return round2(sum / float64(n))
}

func gradeLatency(increase float64) string {
	switch {
	case increase < 0:
		return "A"
	case increase < 10:
		return "A"
	case increase < 30:
		return "B"
	case increase < 60:
		return "C"
	case increase < 100:
		return "D"
	case increase < 200:
		return "E"
	}
	return "F"
}

func describeSpeedErr(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline"):
		return "测速超时：服务器无响应或地址不可达"
	case strings.Contains(lower, "connection refused"):
		return "连接被拒绝：目标端口未开放"
	case strings.Contains(lower, "no such host"):
		return "域名解析失败"
	}
	return msg
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
