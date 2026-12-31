// Package iperf implements NetProbe's embedded throughput engine ("iperf 风格"):
// a built-in TCP server and client so LAN throughput can be measured without
// installing any external iperf3 binary. Supported directions: up / down / bidi,
// multi-stream, per-second ticks and summary. It uses NetProbe's own wire
// format ("NPD1" magic + small JSON control line) and is not wire-compatible
// with the official iperf3 program.
package iperf

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Magic identifies NetProbe throughput data connections.
	Magic = "NPD1"
	// Proto identifies the control handshake.
	Proto = "netprobe-iperf/1"
)

// ClientRequest describes a throughput test from the client side.
type ClientRequest struct {
	TaskID      string `json:"taskId"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Dir         string `json:"dir"` // up | down | bidi
	Streams     int    `json:"streams"`
	DurationSec int    `json:"durationSec"`
	TimeoutMs   int    `json:"timeoutMs"`
}

// Tick is emitted every second while a client test runs.
type Tick struct {
	TaskID     string  `json:"taskId"`
	Second     int     `json:"second"`
	UpMbps     float64 `json:"upMbps"`
	DownMbps   float64 `json:"downMbps"`
	BytesUp    int64   `json:"bytesUp"`
	BytesDown  int64   `json:"bytesDown"`
	ElapsedMs  float64 `json:"elapsedMs"`
	TickUpMbps float64 `json:"tickUpMbps"` // 本秒速率
	TickDown   float64 `json:"tickDownMbps"`
}

// Result is emitted when a client test finishes.
type Result struct {
	TaskID     string  `json:"taskId"`
	Host       string  `json:"host"`
	Port       int     `json:"port"`
	Dir        string  `json:"dir"`
	Streams    int     `json:"streams"`
	DurationMs float64 `json:"durationMs"`
	UpMbps     float64 `json:"upMbps"`   // 客户端 → 服务端（上行）
	DownMbps   float64 `json:"downMbps"` // 服务端 → 客户端（下行）
	AvgMbps    float64 `json:"avgMbps"`
	BytesUp    int64   `json:"bytesUp"`
	BytesDown  int64   `json:"bytesDown"`
	ServerRx   int64   `json:"serverRx,omitempty"` // 服务端统计的接收字节（上行）
	ServerTx   int64   `json:"serverTx,omitempty"` // 服务端统计的发送字节（下行）
	Error      string  `json:"error,omitempty"`
	Stopped    bool    `json:"stopped,omitempty"`
}

// ServerSnapshot is emitted as "iperf:srv" while the embedded server runs.
type ServerSnapshot struct {
	Running      bool    `json:"running"`
	Port         int     `json:"port"`
	ActiveConns  int     `json:"activeConns"`
	ActiveDir    string  `json:"activeDir"`
	ActiveClient string  `json:"activeClient"`
	UpMbps       float64 `json:"upMbps"`   // 当前会话：服务器接收速度（客户端上传）
	DownMbps     float64 `json:"downMbps"` // 当前会话：服务器发送速度（客户端下载）
	TotalRx      int64   `json:"totalRx"`  // 累计接收字节（本次服务端运行期间）
	TotalTx      int64   `json:"totalTx"`
	LastSession  string  `json:"lastSession"`
	Since        string  `json:"since"`
	Error        string  `json:"error,omitempty"`
}

type ctrlReq struct {
	Proto   string `json:"proto"`
	Dir     string `json:"dir"`
	Streams int    `json:"streams"`
	Secs    int    `json:"secs"`
}

type ctrlReply struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	RxBytes  int64  `json:"rxBytes,omitempty"`
	TxBytes  int64  `json:"txBytes,omitempty"`
	Duration int64  `json:"durationMs,omitempty"`
}

type dataConn struct {
	c    net.Conn
	br   *bufio.Reader
	role byte
}

// ============================ Server ============================

// Server is the embedded throughput server.
type Server struct {
	port int
	ln   net.Listener
	emit func(string, any)

	mu       sync.Mutex
	closed   bool
	dataCh   chan dataConn
	active   bool
	activeAt time.Time

	// 当前会话信息（受 mu 保护），用于服务端面板实时显示
	activeClient string
	activeDir    string

	sessRx      atomic.Int64 // 当前会话服务器接收
	sessTx      atomic.Int64 // 当前会话服务器发送
	sessRxBytes atomic.Int64
	sessTxBytes atomic.Int64

	totalRx  atomic.Int64
	totalTx  atomic.Int64
	activeN  atomic.Int32
	lastSess atomic.Value
	since    string

	deltaRx atomic.Int64 // 最近 1 秒增量（tickLoop 用 Swap 取出）
	deltaTx atomic.Int64
	rateRx  atomic.Int64 // 最近 1 秒速率（字节/秒），供快照读取
	rateTx  atomic.Int64
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// StartServer starts the embedded TCP throughput server on the given port (all interfaces).
func StartServer(port int, emit func(string, any)) (*Server, error) {
	if port <= 0 || port > 65535 {
		port = 5201
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, fmt.Errorf("监听端口 %d 失败：%v（可能端口被占用或被防火墙拦截）", port, err)
	}
	s := &Server{port: port, ln: ln, emit: emit, dataCh: make(chan dataConn, 64), since: time.Now().Format("15:04:05"), stopCh: make(chan struct{})}
	s.lastSess.Store("")
	go s.acceptLoop()
	go s.tickLoop()
	return s, nil
}

// Port returns the listening port.
func (s *Server) Port() int { return s.port }

// Stop closes the listener and any active session.
func (s *Server) Stop() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.rateRx.Store(0)
	s.rateTx.Store(0)
	s.activeClient = ""
	s.activeDir = ""
	close(s.stopCh)
	s.mu.Unlock()
	_ = s.ln.Close()
	s.emitSnapshot(true)
}

// Snapshot returns the current server state.
func (s *Server) Snapshot() ServerSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

// snapshotLocked fills a snapshot from the server fields; caller must hold s.mu.
func (s *Server) snapshotLocked() ServerSnapshot {
	last, _ := s.lastSess.Load().(string)
	rx := s.rateRx.Load()
	tx := s.rateTx.Load()
	return ServerSnapshot{
		Running: !s.closed, Port: s.port, ActiveConns: int(s.activeN.Load()),
		ActiveDir: s.activeDir, ActiveClient: s.activeClient,
		UpMbps: float64(rx) * 8 / 1e6, DownMbps: float64(tx) * 8 / 1e6,
		TotalRx: s.totalRx.Load(), TotalTx: s.totalTx.Load(),
		LastSession: last, Since: s.since,
	}
}

func (s *Server) emitSnapshot(stopped bool) {
	s.mu.Lock()
	snap := s.snapshotLocked()
	s.mu.Unlock()
	if stopped {
		snap.Running = false
	}
	if s.emit != nil {
		s.emit("iperf:srv", snap)
	}
}

func (s *Server) tickLoop() {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-t.C:
			s.rateRx.Store(s.deltaRx.Swap(0))
			s.rateTx.Store(s.deltaTx.Swap(0))
			s.mu.Lock()
			snap := s.snapshotLocked()
			s.mu.Unlock()
			if s.emit != nil {
				s.emit("iperf:srv", snap)
			}
		}
	}
}

func (s *Server) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *Server) handleConn(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		_ = c.Close()
		return
	}
	if first[0] == 'N' {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(br, hdr); err != nil || string(hdr[:4]) != Magic {
			_ = c.Close()
			return
		}
		role := hdr[4]
		s.mu.Lock()
		ch := s.dataCh
		active := s.active
		s.mu.Unlock()
		if !active || ch == nil {
			_ = c.Close()
			return
		}
		select {
		case ch <- dataConn{c: c, br: br, role: role}:
		case <-time.After(2 * time.Second):
			_ = c.Close()
		}
		return
	}
	// control connection
	line, err := br.ReadBytes('\n')
	if err != nil {
		_ = c.Close()
		return
	}
	var req ctrlReq
	if err := json.Unmarshal(line, &req); err != nil || req.Proto != Proto {
		_, _ = c.Write([]byte("{\"ok\":false,\"error\":\"bad protocol\"}\n"))
		_ = c.Close()
		return
	}
	if req.Streams < 1 || req.Streams > 32 {
		req.Streams = 4
	}
	if req.Secs < 1 || req.Secs > 120 {
		req.Secs = 10
	}
	switch req.Dir {
	case "up", "down", "bidi":
	default:
		req.Dir = "up"
	}
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		_, _ = c.Write([]byte("{\"ok\":false,\"error\":\"busy: 服务端正被另一个测速会话占用\"}\n"))
		_ = c.Close()
		return
	}
	s.active = true
	s.dataCh = make(chan dataConn, 64)
	s.sessRx.Store(0)
	s.sessTx.Store(0)
	s.activeN.Store(0)
	s.activeClient = c.RemoteAddr().String()
	s.activeDir = req.Dir
	s.rateRx.Store(0)
	s.rateTx.Store(0)
	ch := s.dataCh
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = false
		s.activeN.Store(0)
		s.activeClient = ""
		s.activeDir = ""
		s.rateRx.Store(0)
		s.rateTx.Store(0)
		s.mu.Unlock()
		_ = c.Close()
	}()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = c.Write([]byte("{\"ok\":true}\n"))

	// 收集数据连接
	var conns []dataConn
	collectTimeout := time.NewTimer(8 * time.Second)
	defer collectTimeout.Stop()
collect:
	for len(conns) < req.Streams {
		select {
		case dc := <-ch:
			conns = append(conns, dc)
		case <-collectTimeout.C:
			break collect
		case <-s.stopCh:
			return
		}
	}
	received := int64(0)
	sent := int64(0)
	for _, dc := range conns {
		switch dc.role {
		case 'U', 'B':
			received++
		}
		switch dc.role {
		case 'D', 'B':
			sent++
		}
	}
	_ = received
	_ = sent
	start := time.Now()
	dur := time.Duration(req.Secs) * time.Second
	deadline := start.Add(dur)
	var wg sync.WaitGroup
	for _, dc := range conns {
		wg.Add(1)
		s.activeN.Add(1)
		go func(dc dataConn) {
			defer wg.Done()
			defer s.activeN.Add(-1)
			defer dc.c.Close()
			s.serveData(dc, deadline)
		}(dc)
	}
	wg.Wait()
	rx := s.sessRx.Load()
	tx := s.sessTx.Load()
	elapsed := time.Since(start)
	rxMbps := float64(rx) * 8 / elapsed.Seconds() / 1e6
	txMbps := float64(tx) * 8 / elapsed.Seconds() / 1e6
	diag := map[string]string{"up": "客户端→服务端", "down": "服务端→客户端", "bidi": "双向"}[req.Dir]
	last := fmt.Sprintf("%s  %s · %d 流 · 上行 %.1f Mbps / 下行 %.1f Mbps", time.Now().Format("15:04:05"), diag, len(conns), rxMbps, txMbps)
	s.lastSess.Store(last + " · 来自 " + c.RemoteAddr().String())
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	rep, _ := json.Marshal(ctrlReply{OK: true, RxBytes: rx, TxBytes: tx, Duration: time.Since(start).Milliseconds()})
	_, _ = c.Write(append(rep, '\n'))
	s.emitSnapshot(false)
}

func (s *Server) serveData(dc dataConn, deadline time.Time) {
	_ = dc.c.SetDeadline(deadline)
	switch dc.role {
	case 'U':
		s.drain(dc.br)
	case 'D':
		s.flood(dc.c, deadline)
	case 'B':
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); s.drain(dc.br) }()
		go func() { defer wg.Done(); s.flood(dc.c, deadline) }()
		wg.Wait()
	}
}

func (s *Server) drain(r io.Reader) {
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			v := int64(n)
			s.sessRx.Add(v)
			s.totalRx.Add(v)
			s.deltaRx.Add(v)
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) flood(c net.Conn, deadline time.Time) {
	buf := make([]byte, 128*1024)
	for i := range buf {
		buf[i] = byte(i * 31)
	}
	for time.Now().Before(deadline) {
		n, err := c.Write(buf)
		if n > 0 {
			v := int64(n)
			s.sessTx.Add(v)
			s.totalTx.Add(v)
			s.deltaTx.Add(v)
		}
		if err != nil {
			return
		}
	}
}

// ============================ Client ============================

// RunClient runs one throughput test against a peer (or 127.0.0.1 for self test).
func RunClient(ctx context.Context, req ClientRequest, emit func(string, any)) {
	start := time.Now()
	res := Result{TaskID: req.TaskID, Host: req.Host, Port: req.Port, Dir: req.Dir, Streams: req.Streams}
	finish := func() {
		res.DurationMs = float64(time.Since(start).Milliseconds())
		emit("iperf:done", res)
	}
	if strings.TrimSpace(req.Host) == "" {
		req.Host = "127.0.0.1"
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 5201
	}
	res.Port = req.Port
	if req.Streams < 1 {
		req.Streams = 4
	}
	if req.Streams > 16 {
		req.Streams = 16
	}
	res.Streams = req.Streams
	if req.DurationSec < 1 {
		req.DurationSec = 10
	}
	if req.DurationSec > 120 {
		req.DurationSec = 120
	}
	if req.Dir != "down" && req.Dir != "bidi" {
		req.Dir = "up"
	}
	res.Dir = req.Dir
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout < 500*time.Millisecond {
		timeout = 3 * time.Second
	}
	if timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	addr := net.JoinHostPort(req.Host, fmt.Sprint(req.Port))

	// 1) control connection
	ctrl, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		res.Error = fmt.Sprintf("无法连接服务端 %s：请确认对端 NetProbe 已点击“启动服务端”、端口一致、Windows 防火墙已放行", addr)
		finish()
		return
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(6 * time.Second))
	line, _ := json.Marshal(ctrlReq{Proto: Proto, Dir: req.Dir, Streams: req.Streams, Secs: req.DurationSec})
	_, _ = ctrl.Write(append(line, '\n'))
	cr := bufio.NewReader(ctrl)
	repLine, err := cr.ReadBytes('\n')
	if err != nil {
		res.Error = "控制握手失败：服务端未按预期应答（对端可能不是 NetProbe 吞吐服务端）"
		finish()
		return
	}
	var ack ctrlReply
	if json.Unmarshal(repLine, &ack) != nil || !ack.OK {
		msg := ack.Error
		if msg == "" {
			msg = "对端拒绝会话"
		}
		res.Error = "服务端拒绝：" + msg
		finish()
		return
	}

	role := byte('U')
	switch req.Dir {
	case "down":
		role = 'D'
	case "bidi":
		role = 'B'
	}
	// 2) data connections
	conns := make([]net.Conn, 0, req.Streams)
	closeAll := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	for i := 0; i < req.Streams; i++ {
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			closeAll()
			res.Error = fmt.Sprintf("第 %d 条数据连接建立失败：%v", i+1, err)
			finish()
			return
		}
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := c.Write(append([]byte(Magic), role)); err != nil {
			_ = c.Close()
			closeAll()
			res.Error = "数据连接握手失败：" + err.Error()
			finish()
			return
		}
		conns = append(conns, c)
	}

	// 3) run data phase
	phaseStart := time.Now()
	deadline := phaseStart.Add(time.Duration(req.DurationSec) * time.Second)
	var bytesUp, bytesDown atomic.Int64
	var stopped atomic.Bool
	var wg sync.WaitGroup
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			stopped.Store(true)
			for _, c := range conns {
				_ = c.SetDeadline(time.Now())
			}
			_ = ctrl.Close()
		case <-stopWatch:
		}
	}()
	buf := make([]byte, 128*1024)
	for i := range buf {
		buf[i] = byte(i * 17)
	}
	for _, c := range conns {
		_ = c.SetDeadline(deadline.Add(800 * time.Millisecond))
		if role == 'U' || role == 'B' {
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				for time.Now().Before(deadline) && ctx.Err() == nil {
					n, err := c.Write(buf)
					if n > 0 {
						bytesUp.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
		if role == 'D' || role == 'B' {
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				rb := make([]byte, 128*1024)
				for {
					n, err := c.Read(rb)
					if n > 0 {
						bytesDown.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}

	// 4) per-second ticks
	doneCh := make(chan struct{})
	go func() {
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		lastUp, lastDown := int64(0), int64(0)
		sec := 0
		for {
			select {
			case <-doneCh:
				return
			case <-t.C:
				sec++
				el := time.Since(phaseStart).Seconds()
				if el <= 0 {
					continue
				}
				up, down := bytesUp.Load(), bytesDown.Load()
				tick := Tick{
					TaskID: req.TaskID, Second: sec, BytesUp: up, BytesDown: down, ElapsedMs: el * 1000,
					UpMbps: float64(up) * 8 / el / 1e6, DownMbps: float64(down) * 8 / el / 1e6,
					TickUpMbps: float64(up-lastUp) * 8 / 1e6, TickDown: float64(down-lastDown) * 8 / 1e6,
				}
				lastUp, lastDown = up, down
				emit("iperf:tick", tick)
				if sec >= req.DurationSec {
					return
				}
			}
		}
	}()
	wg.Wait()
	close(doneCh)
	close(stopWatch)
	elapsed := time.Since(phaseStart)
	closeAll()
	res.Stopped = stopped.Load()

	up := bytesUp.Load()
	down := bytesDown.Load()
	res.BytesUp, res.BytesDown = up, down
	secs := elapsed.Seconds()
	if secs < 0.001 {
		secs = 0.001
	}
	res.UpMbps = round1(float64(up) * 8 / secs / 1e6)
	res.DownMbps = round1(float64(down) * 8 / secs / 1e6)
	switch req.Dir {
	case "up":
		res.AvgMbps = res.UpMbps
	case "down":
		res.AvgMbps = res.DownMbps
	default:
		res.AvgMbps = round1((res.UpMbps + res.DownMbps) / 2)
	}
	// 5) read server-side summary (optional)
	if !res.Stopped {
		_ = ctrl.SetReadDeadline(time.Now().Add(4 * time.Second))
		if l, err := cr.ReadBytes('\n'); err == nil {
			var sr ctrlReply
			if json.Unmarshal(l, &sr) == nil && sr.OK {
				res.ServerRx = sr.RxBytes
				res.ServerTx = sr.TxBytes
			}
		}
	}
	if up == 0 && down == 0 && res.Error == "" {
		res.Error = "未产生有效流量：对端未按协议收发数据（请确认对端为 NetProbe 吞吐服务端）"
	}
	finish()
}

func round1(v float64) float64 {
	return float64(int64(v*10+0.5)) / 10
}

// ParseDirLabel returns a human label of the direction.
func ParseDirLabel(dir string) string {
	switch dir {
	case "up":
		return "上传（客户端 → 服务端）"
	case "down":
		return "下载（服务端 → 客户端）"
	case "bidi":
		return "双向"
	}
	return dir
}

// ErrServerStopped is returned when the server is stopped via API.
var ErrServerStopped = errors.New("服务端已停止")
