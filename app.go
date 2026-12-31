package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"netprobe/internal/checkup"
	"netprobe/internal/discover"
	"netprobe/internal/dnsx"
	"netprobe/internal/httpcheck"
	"netprobe/internal/probe"
	"netprobe/internal/report"
	"netprobe/internal/scan"
	"netprobe/internal/speed"
	"netprobe/internal/store"
	"netprobe/internal/storm"
	"netprobe/internal/sysinfo"
)

// AppVersion is the application version.
const AppVersion = "1.5.0"

// App is the Wails binding struct exposed to the frontend as window.go.main.App.
type App struct {
	ctx   context.Context
	mu    sync.Mutex
	tasks map[string]context.CancelFunc
}

// NewApp creates the application binding object.
func NewApp() *App {
	return &App{tasks: map[string]context.CancelFunc{}}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

func (a *App) emit(event string, data any) {
	if a.ctx != nil {
		wailsruntime.EventsEmit(a.ctx, event, data)
	}
}

func (a *App) newTask(id string) (context.Context, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("缺少任务 ID")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.tasks[id]; exists {
		return nil, errors.New("任务已存在，请先停止")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.tasks[id] = cancel
	return ctx, nil
}

func (a *App) endTask(id string) {
	a.mu.Lock()
	delete(a.tasks, id)
	a.mu.Unlock()
}

// StopTask cancels a running task by id.
func (a *App) StopTask(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cancel, ok := a.tasks[id]; ok {
		cancel()
		return true
	}
	return false
}

// VersionInfo is returned by GetVersion.
type VersionInfo struct {
	Version string `json:"version"`
	DataDir string `json:"dataDir"`
	IsAdmin bool   `json:"isAdmin"`
	OS      string `json:"os"`
}

// GetVersion returns version and runtime environment info.
func (a *App) GetVersion() VersionInfo {
	return VersionInfo{
		Version: AppVersion,
		DataDir: store.DataDir(),
		IsAdmin: sysinfo.Get().IsAdmin,
		OS:      runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// GetSysInfo returns the local network snapshot.
func (a *App) GetSysInfo() sysinfo.SysInfo {
	return sysinfo.Get()
}

// GetLocalPorts lists local TCP/UDP endpoints with owning processes.
func (a *App) GetLocalPorts() []sysinfo.LocalPort {
	ports, err := sysinfo.GetLocalPorts()
	if err != nil {
		return []sysinfo.LocalPort{}
	}
	return ports
}

// CheckAdapterGateways pings the default gateway of every active adapter
// (one independent probe per NIC) and returns per-adapter results.
func (a *App) CheckAdapterGateways() []sysinfo.GatewayProbe {
	return sysinfo.ProbeGateways(sysinfo.Get())
}

// RunCheckup runs the one-click network checkup (streams checkup:step events).
func (a *App) RunCheckup(target string) checkup.CheckupResult {
	return checkup.Run(context.Background(), target, a.emit)
}

// StartPing starts a ping / TCP ping task (streams ping:sample, ping:done).
func (a *App) StartPing(req probe.PingRequest) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		probe.RunPing(ctx, req, a.emit)
	}()
	return nil
}

// StartPortScan starts a TCP port connectivity scan (streams port:result, port:done).
func (a *App) StartPortScan(req probe.PortScanRequest) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		probe.RunPortScan(ctx, req, a.emit)
	}()
	return nil
}

// StartTrace starts a traceroute task (streams trace:hop, trace:done).
func (a *App) StartTrace(req probe.TraceRequest) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		probe.RunTrace(ctx, req, a.emit)
	}()
	return nil
}

// StartSweep starts a subnet ping sweep (streams sweep:host, sweep:progress, sweep:done).
func (a *App) StartSweep(req scan.SweepRequest) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		scan.RunSweep(ctx, req, a.emit)
	}()
	return nil
}

// StartLoopCheck starts a loop / broadcast-storm monitoring task (streams loop:sample, loop:done).
func (a *App) StartLoopCheck(req storm.LoopRequest) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		storm.Run(ctx, req, a.emit)
	}()
	return nil
}

// StartDiscover starts a LAN device discovery task (streams discover:device, discover:progress, discover:done).
func (a *App) StartDiscover(req discover.Request) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		discover.Run(ctx, req, a.emit)
	}()
	return nil
}

// StartMtuProbe starts a path MTU probe (streams mtu:step, mtu:done).
func (a *App) StartMtuProbe(req probe.MtuRequest) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		probe.RunMtu(ctx, req, a.emit)
	}()
	return nil
}

// ParsePorts parses a port spec like "80,443,8000-8010".
func (a *App) ParsePorts(spec string) []int {
	return probe.ParsePorts(spec)
}

// RunDNS runs DNS diagnosis queries.
func (a *App) RunDNS(req dnsx.DNSRequest) dnsx.DNSResponse {
	return dnsx.Run(context.Background(), req)
}

// CheckHTTP performs an HTTP/HTTPS request with TLS inspection.
func (a *App) CheckHTTP(req httpcheck.HTTPRequest) httpcheck.HTTPResult {
	return httpcheck.Check(context.Background(), req)
}

// StartSpeedTest starts a download/upload speed test (streams speed:tick, speed:done).
func (a *App) StartSpeedTest(req speed.Request) error {
	ctx, err := a.newTask(req.TaskID)
	if err != nil {
		return err
	}
	go func() {
		defer a.endTask(req.TaskID)
		speed.Run(ctx, req, a.emit)
	}()
	return nil
}

// ExportReport renders a report and asks the user where to save it. Returns the saved path ("" if cancelled).
func (a *App) ExportReport(p report.Payload, format string) (string, error) {
	if a.ctx == nil {
		return "", errors.New("应用尚未就绪")
	}
	if format == "" {
		format = "html"
	}
	format = strings.ToLower(format)
	ext := format
	if ext == "markdown" {
		ext = "md"
	}
	data, err := report.Generate(p, format)
	if err != nil {
		return "", err
	}
	dir := defaultOutDir()
	_ = os.MkdirAll(dir, 0o755)
	filters := []wailsruntime.FileFilter{{DisplayName: strings.ToUpper(ext) + " 文件", Pattern: "*." + ext}}
	path, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:            "导出测试报告",
		DefaultFilename:  report.DefaultFilename(p, ext),
		DefaultDirectory: dir,
		Filters:          filters,
	})
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil
	}
	if filepath.Ext(path) == "" {
		path += "." + ext
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func defaultOutDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		desktop := filepath.Join(home, "Desktop")
		if st, err := os.Stat(desktop); err == nil && st.IsDir() {
			return filepath.Join(desktop, "NetProbe报告")
		}
		return filepath.Join(home, "NetProbe报告")
	}
	return filepath.Join(store.DataDir(), "reports")
}

// SaveHistory stores a test record locally.
func (a *App) SaveHistory(entry store.HistoryEntry) (store.HistoryEntry, error) {
	return store.Add(entry)
}

// ListHistory returns saved test records.
func (a *App) ListHistory() []store.HistoryEntry {
	return store.List()
}

// DeleteHistory removes one record.
func (a *App) DeleteHistory(id string) error {
	return store.Delete(id)
}

// ClearHistory removes all records.
func (a *App) ClearHistory() error {
	return store.Clear()
}
