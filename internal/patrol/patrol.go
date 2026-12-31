// Package patrol implements key-device scheduled patrol ("关键设备定时巡检"):
// a persistent watchlist of gateways / servers / cameras / PLCs, checked
// periodically (ICMP ping + optional TCP ports) while NetProbe is running,
// with every check recorded so failures leave a trace.
package patrol

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netprobe/internal/store"
	"netprobe/internal/winapi"
)

// Item is one device on the patrol watchlist.
type Item struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Host        string  `json:"host"`
	Ports       []int   `json:"ports"`
	IntervalMin int     `json:"intervalMin"` // patrol interval in minutes (1440 = daily)
	Enabled     bool    `json:"enabled"`
	CreatedAt   string  `json:"createdAt"`
	LastRun     string  `json:"lastRun,omitempty"` // local time "2006-01-02 15:04:05"
	LastOK      *bool   `json:"lastOk,omitempty"`  // nil = never checked
	LastRTTms   float64 `json:"lastRttMs,omitempty"`
	LastError   string  `json:"lastError,omitempty"`
	NextDue     string  `json:"nextDue,omitempty"` // computed (local time) while enabled
}

// PortResult is the TCP check outcome of one configured port.
type PortResult struct {
	Port int  `json:"port"`
	Open bool `json:"open"`
}

// Record is one patrol execution for one device.
type Record struct {
	Time   string       `json:"time"`
	ItemID string       `json:"itemId"`
	Name   string       `json:"name"`
	Host   string       `json:"host"`
	OK     bool         `json:"ok"`
	PingOK bool         `json:"pingOk"`
	RTTms  float64      `json:"rttMs"`
	Ports  []PortResult `json:"ports"`
	Error  string       `json:"error,omitempty"`
}

// State is the full snapshot returned to the frontend.
type State struct {
	Items      []Item   `json:"items"`
	Records    []Record `json:"records"`
	Running    bool     `json:"running"`
	DataFile   string   `json:"dataFile"`
	MaxRecords int      `json:"maxRecords"`
}

// Stats summarizes the watchlist.
type Stats struct {
	Total   int `json:"total"`
	Enabled int `json:"enabled"`
	Failed  int `json:"failed"` // 上次巡检异常的设备数
	Never   int `json:"never"`  // 尚未巡检过的设备数
}

const maxRecords = 500

type persistFile struct {
	Items   []Item   `json:"items"`
	Records []Record `json:"records"`
}

// Manager owns the watchlist, scheduler and records.
type Manager struct {
	mu      sync.Mutex
	items   []Item
	records []Record
	path    string
	emit    func(string, any)

	triggerCh chan []string // item ids to check; empty slice = nothing
	stopCh    chan struct{}
	started   bool

	runStateMu sync.Mutex
	running    bool
}

// NewManager loads (or initializes) the watchlist from the NetProbe data dir.
func NewManager(emit func(string, any)) *Manager {
	m := &Manager{path: filepath.Join(store.DataDir(), "patrol.json"), emit: emit, triggerCh: make(chan []string, 4), stopCh: make(chan struct{})}
	m.load()
	return m
}

func (m *Manager) load() {
	m.items = []Item{}
	m.records = []Record{}
	data, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var pf persistFile
	if json.Unmarshal(data, &pf) != nil {
		return
	}
	if pf.Items != nil {
		m.items = pf.Items
	}
	if pf.Records != nil {
		m.records = pf.Records
	}
	if len(m.records) > maxRecords {
		m.records = m.records[len(m.records)-maxRecords:]
	}
}

func (m *Manager) saveLocked() {
	_ = os.MkdirAll(filepath.Dir(m.path), 0o755)
	data, err := json.MarshalIndent(persistFile{Items: m.items, Records: m.records}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(m.path, data, 0o644)
}

func (m *Manager) emitState() {
	if m.emit == nil {
		return
	}
	m.emit("patrol:update", m.State())
}

// State returns a copy of the current watchlist and records with computed fields.
func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stateLocked()
}

func (m *Manager) stateLocked() State {
	now := time.Now()
	items := make([]Item, len(m.items))
	copy(items, m.items)
	for i := range items {
		it := &items[i]
		if it.Ports == nil {
			it.Ports = []int{}
		}
		it.NextDue = ""
		if it.Enabled && it.IntervalMin > 0 {
			if it.LastRun == "" {
				it.NextDue = "待首次巡检"
			} else if t, err := time.ParseInLocation("2006-01-02 15:04:05", it.LastRun, time.Local); err == nil {
				due := t.Add(time.Duration(it.IntervalMin) * time.Minute)
				if due.Before(now) {
					it.NextDue = "排队中（本轮巡检）"
				} else {
					it.NextDue = due.Format("2006-01-02 15:04:05")
				}
			}
		}
	}
	recs := make([]Record, len(m.records))
	copy(recs, m.records)
	for i := range recs {
		if recs[i].Ports == nil {
			recs[i].Ports = []PortResult{}
		}
	}
	m.runStateMu.Lock()
	running := m.running
	m.runStateMu.Unlock()
	return State{Items: items, Records: recs, Running: running, DataFile: m.path, MaxRecords: maxRecords}
}

// Stats returns watchlist counters.
func (m *Manager) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Stats{Total: len(m.items)}
	for _, it := range m.items {
		if it.Enabled {
			st.Enabled++
		}
		if it.LastOK == nil {
			st.Never++
		} else if !*it.LastOK {
			st.Failed++
		}
	}
	return st
}

// AddItem validates and appends a new device.
func (m *Manager) AddItem(item Item) (Item, error) {
	item.Name = strings.TrimSpace(item.Name)
	item.Host = strings.TrimSpace(item.Host)
	if item.Host == "" {
		return item, fmt.Errorf("请填写设备主机（IP 或域名）")
	}
	if strings.ContainsAny(item.Host, " \t\r\n/") {
		return item, fmt.Errorf("主机格式不正确：只填 IP 或域名，端口请写在端口栏")
	}
	if item.Name == "" {
		item.Name = item.Host
	}
	if item.IntervalMin <= 0 {
		item.IntervalMin = 1440
	}
	if item.IntervalMin < 1 {
		item.IntervalMin = 1
	}
	if item.IntervalMin > 7*24*60 {
		item.IntervalMin = 7 * 24 * 60
	}
	ports := make([]int, 0, len(item.Ports))
	seen := map[int]bool{}
	for _, p := range item.Ports {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	item.Ports = ports
	item.ID = fmt.Sprintf("pt-%d", time.Now().UnixNano())
	item.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	item.Enabled = true
	item.LastRun = ""
	item.LastOK = nil
	item.LastError = ""
	m.mu.Lock()
	m.items = append(m.items, item)
	m.saveLocked()
	m.mu.Unlock()
	m.emitState()
	return item, nil
}

// UpdateItem edits name / host / ports / interval of an existing device.
func (m *Manager) UpdateItem(item Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID != item.ID {
			continue
		}
		if strings.TrimSpace(item.Host) == "" {
			return fmt.Errorf("请填写设备主机（IP 或域名）")
		}
		m.items[i].Name = strings.TrimSpace(item.Name)
		if m.items[i].Name == "" {
			m.items[i].Name = strings.TrimSpace(item.Host)
		}
		m.items[i].Host = strings.TrimSpace(item.Host)
		m.items[i].Ports = item.Ports
		if item.IntervalMin > 0 {
			m.items[i].IntervalMin = item.IntervalMin
		}
		m.saveLocked()
		go m.emitState()
		return nil
	}
	return fmt.Errorf("未找到该巡检设备")
}

// ToggleItem flips the enabled flag of a device.
func (m *Manager) ToggleItem(id string) bool {
	m.mu.Lock()
	enabled := false
	found := false
	for i := range m.items {
		if m.items[i].ID == id {
			m.items[i].Enabled = !m.items[i].Enabled
			enabled = m.items[i].Enabled
			found = true
			break
		}
	}
	if found {
		m.saveLocked()
	}
	m.mu.Unlock()
	if found {
		m.emitState()
	}
	return enabled
}

// DeleteItem removes a device from the watchlist (its records are kept).
func (m *Manager) DeleteItem(id string) error {
	m.mu.Lock()
	n := len(m.items)
	out := m.items[:0]
	for _, it := range m.items {
		if it.ID != id {
			out = append(out, it)
		}
	}
	m.items = out
	changed := len(out) != n
	if changed {
		m.saveLocked()
	}
	m.mu.Unlock()
	if !changed {
		return fmt.Errorf("未找到该巡检设备")
	}
	m.emitState()
	return nil
}

// ClearRecords removes all patrol records.
func (m *Manager) ClearRecords() {
	m.mu.Lock()
	m.records = []Record{}
	m.saveLocked()
	m.mu.Unlock()
	m.emitState()
}

// RunNow triggers an immediate patrol round for all enabled devices (async).
func (m *Manager) RunNow() {
	m.mu.Lock()
	var ids []string
	for _, it := range m.items {
		if it.Enabled {
			ids = append(ids, it.ID)
		}
	}
	m.mu.Unlock()
	m.trigger(ids)
}

// RunItem triggers an immediate check of one device (async, works even if disabled).
func (m *Manager) RunItem(id string) { m.trigger([]string{id}) }

func (m *Manager) trigger(ids []string) {
	if len(ids) == 0 {
		return
	}
	cp := make([]string, len(ids))
	copy(cp, ids)
	select {
	case m.triggerCh <- cp:
	default:
	}
}

// Start launches the background scheduler (call once at app startup).
func (m *Manager) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	go m.loop()
}

func (m *Manager) loop() {
	// 启动后先给 app 一点时间完成前端订阅，再检查一次到期任务
	initial := time.NewTimer(4 * time.Second)
	defer initial.Stop()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case ids := <-m.triggerCh:
			m.runRound(ids)
		case <-initial.C:
			m.runDue()
		case <-ticker.C:
			m.runDue()
		}
	}
}

func (m *Manager) runDue() {
	now := time.Now()
	m.mu.Lock()
	var due []string
	for _, it := range m.items {
		if !it.Enabled {
			continue
		}
		interval := time.Duration(it.IntervalMin) * time.Minute
		if interval <= 0 {
			interval = 24 * time.Hour
		}
		if it.LastRun == "" {
			due = append(due, it.ID)
			continue
		}
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", it.LastRun, time.Local); err != nil || now.Sub(t) >= interval {
			due = append(due, it.ID)
		}
	}
	m.mu.Unlock()
	m.trigger(due)
}

func (m *Manager) runRound(ids []string) {
	m.runStateMu.Lock()
	if m.running {
		m.runStateMu.Unlock()
		return
	}
	m.running = true
	m.runStateMu.Unlock()
	defer func() {
		m.runStateMu.Lock()
		m.running = false
		m.runStateMu.Unlock()
		m.emitState()
	}()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	m.mu.Lock()
	var tasks []Item
	for _, it := range m.items {
		if want[it.ID] {
			tasks = append(tasks, it)
		}
	}
	m.mu.Unlock()
	if len(tasks) == 0 {
		return
	}
	m.emitState()
	recs := make([]Record, len(tasks))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, it := range tasks {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, it Item) {
			defer wg.Done()
			defer func() { <-sem }()
			recs[i] = checkItem(it)
		}(i, it)
	}
	wg.Wait()
	// 先按时间排序，保证记录顺序与完成顺序无关
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Time < recs[j].Time })
	m.mu.Lock()
	for _, r := range recs {
		for i := range m.items {
			if m.items[i].ID != r.ItemID {
				continue
			}
			ok := r.OK
			m.items[i].LastRun = r.Time
			m.items[i].LastOK = &ok
			m.items[i].LastRTTms = r.RTTms
			m.items[i].LastError = r.Error
		}
		m.records = append(m.records, r)
	}
	if len(m.records) > maxRecords {
		m.records = m.records[len(m.records)-maxRecords:]
	}
	m.saveLocked()
	m.mu.Unlock()
}

// checkItem pings the host (2 ICMP echoes) and dials each configured TCP port.
// Verdict: if ports are configured, every port must be open; otherwise ICMP must reply.
func checkItem(it Item) Record {
	rec := Record{Time: time.Now().Format("2006-01-02 15:04:05"), ItemID: it.ID, Name: it.Name, Host: it.Host, Ports: []PortResult{}}
	ip, err := resolveV4(it.Host)
	if err != nil {
		rec.Error = "域名解析失败: " + err.Error()
		return rec
	}
	recv := 0
	var sum float64
	for i := 0; i < 2; i++ {
		r := winapi.IcmpEcho(ip, []byte("NetProbe-patrol"), 0, 1000)
		if r.OK {
			recv++
			sum += r.RTTms
		}
		if i == 0 {
			time.Sleep(60 * time.Millisecond)
		}
	}
	if recv > 0 {
		rec.PingOK = true
		rec.RTTms = float64(int(sum/float64(recv)*10+0.5)) / 10
	}
	// 多个端口并行探测：多端口设备的总耗时从端口数 × 超时降为 1 × 超时
	rec.Ports = make([]PortResult, len(it.Ports))
	var pwg sync.WaitGroup
	for i, p := range it.Ports {
		pwg.Add(1)
		go func(i, p int) {
			defer pwg.Done()
			pr := PortResult{Port: p}
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(p)), 1200*time.Millisecond)
			if err == nil {
				pr.Open = true
				_ = c.Close()
			}
			rec.Ports[i] = pr
		}(i, p)
	}
	pwg.Wait()
	var failPorts []string
	allOpen := true
	for _, pr := range rec.Ports {
		if !pr.Open {
			allOpen = false
			failPorts = append(failPorts, strconv.Itoa(pr.Port))
		}
	}
	if len(it.Ports) > 0 {
		rec.OK = allOpen
		if !rec.OK {
			var parts []string
			parts = append(parts, "端口未开放: "+strings.Join(failPorts, ", "))
			if !rec.PingOK {
				parts = append(parts, "ICMP 无应答")
			}
			rec.Error = strings.Join(parts, "；")
		}
	} else {
		rec.OK = rec.PingOK
		if !rec.PingOK {
			rec.Error = "ICMP 无应答（超时 / 不可达，或设备禁 Ping；可配置 TCP 端口做服务级判断）"
		}
	}
	return rec
}

func resolveV4(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return ip, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
	}
	if len(ips) > 0 {
		return ips[0], nil
	}
	return nil, fmt.Errorf("no address")
}
