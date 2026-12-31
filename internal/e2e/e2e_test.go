package e2e

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"netprobe/internal/checkup"
	"netprobe/internal/discover"
	"netprobe/internal/dnsx"
	"netprobe/internal/httpcheck"
	"netprobe/internal/probe"
	"netprobe/internal/report"
	"netprobe/internal/scan"
	"netprobe/internal/storm"
	"netprobe/internal/sysinfo"
)

func TestSysinfo(t *testing.T) {
	info := sysinfo.Get()
	t.Logf("host=%s admin=%v iface=%q ip=%q cidr=%q addr=%q gw=%q dns=%v gateways=%v local=%v",
		info.Hostname, info.IsAdmin, info.PrimaryIface, info.PrimaryIP, info.PrimaryCIDR, info.PrimaryAddr, info.Gateway, info.DNS, info.Gateways, info.LocalSubnets)
	for _, a := range info.Adapters {
		if a.Up && !a.Loopback {
			t.Logf("  adapter #%d %q mac=%s mtu=%d default=%v v4=%v gw=%v", a.Index, a.Name, a.MAC, a.MTU, a.IsDefault, a.IPv4, a.Gateways)
		}
	}
	ports, err := sysinfo.GetLocalPorts()
	if err != nil {
		t.Fatalf("GetLocalPorts: %v", err)
	}
	t.Logf("local ports: %d", len(ports))
	listen := 0
	for _, p := range ports {
		if p.State == "LISTEN" {
			listen++
		}
	}
	t.Logf("listening entries: %d", listen)
	if len(ports) > 0 {
		t.Logf("  sample: %+v", ports[0])
	}
}

func TestPing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	samples := 0
	var summary probe.PingSummary
	probe.RunPing(ctx, probe.PingRequest{TaskID: "t1", Target: "223.5.5.5", Mode: "icmp", Count: 3, IntervalMs: 200, TimeoutMs: 1000}, func(ev string, data any) {
		switch ev {
		case "ping:sample":
			s := data.(probe.PingSample)
			samples++
			t.Logf("  sample #%d ok=%v rtt=%.0f ttl=%d status=%s %s", s.Seq, s.OK, s.RTTms, s.TTL, s.Status, s.Message)
		case "ping:done":
			summary = data.(probe.PingSummary)
		}
	})
	t.Logf("summary: sent=%d recv=%d loss=%.0f%% min=%.0f avg=%.0f max=%.0f jitter=%.1f resolved=%s", summary.Sent, summary.Recv, summary.LossPct, summary.MinMs, summary.AvgMs, summary.MaxMs, summary.JitterMs, summary.ResolvedIP)
	if samples != 3 || summary.ResolvedIP != "223.5.5.5" {
		t.Fatalf("unexpected ping result")
	}

	// domain target
	probe.RunPing(context.Background(), probe.PingRequest{TaskID: "t2", Target: "https://www.baidu.com/s?wd=x", Mode: "icmp", Count: 1, IntervalMs: 100, TimeoutMs: 1500}, func(ev string, data any) {
		if ev == "ping:done" {
			s := data.(probe.PingSummary)
			t.Logf("domain ping: resolved=%s all=%v recv=%d err=%q", s.ResolvedIP, s.AllIPs, s.Recv, s.Error)
			if s.Error != "" || s.ResolvedIP == "" {
				t.Fatalf("domain ping failed: %s", s.Error)
			}
		}
	})

	// TCP ping
	probe.RunPing(context.Background(), probe.PingRequest{TaskID: "t3", Target: "192.168.1.1", Mode: "tcp", Port: 80, Count: 2, IntervalMs: 100, TimeoutMs: 1200}, func(ev string, data any) {
		if ev == "ping:sample" {
			s := data.(probe.PingSample)
			t.Logf("tcp ping sample: ok=%v status=%s rtt=%.1f msg=%s", s.OK, s.Status, s.RTTms, s.Message)
		}
	})
}

func TestPortScan(t *testing.T) {
	ports := probe.ParsePorts("80,443,135,445,9999,502")
	t.Logf("parsed ports: %v", ports)
	var results []probe.PortResult
	var resMu sync.Mutex // port:result 由多个探测协程并发回调，需加锁再追加
	var summary probe.PortScanSummary
	probe.RunPortScan(context.Background(), probe.PortScanRequest{TaskID: "p1", Hosts: []string{"192.168.1.1"}, Ports: ports, Concurrency: 30, TimeoutMs: 800}, func(ev string, data any) {
		switch ev {
		case "port:result":
			r := data.(probe.PortResult)
			resMu.Lock()
			results = append(results, r)
			resMu.Unlock()
			t.Logf("  %s:%d [%s] %-10s %.1fms %s", r.Host, r.Port, r.Service, r.Status, r.RTTms, r.Message)
		case "port:done":
			summary = data.(probe.PortScanSummary)
		}
	})
	t.Logf("port summary: total=%d open=%d closed=%d filtered=%d unreach=%d err=%d dur=%.0fms", summary.Total, summary.Open, summary.Closed, summary.Filtered, summary.Unreachable, summary.Errors, summary.DurationMs)
	if summary.Total != len(ports) || len(results) != len(ports) {
		t.Fatalf("unexpected port summary")
	}
}

func TestTrace(t *testing.T) {
	hops := 0
	var summary probe.TraceSummary
	probe.RunTrace(context.Background(), probe.TraceRequest{TaskID: "tr1", Target: "223.5.5.5", MaxHops: 8, TimeoutMs: 1000, Probes: 3}, func(ev string, data any) {
		switch ev {
		case "trace:hop":
			h := data.(probe.TraceHop)
			hops++
			t.Logf("  hop %d ip=%s labels=%v avg=%.1f loss=%.0f%% reached=%v", h.Hop, h.IP, h.Labels, h.AvgMs, h.LossPct, h.Reached)
		case "trace:done":
			summary = data.(probe.TraceSummary)
		}
	})
	t.Logf("trace done: hops=%d reached=%v dur=%.0fms err=%q stopped=%v", len(summary.Hops), summary.Reached, summary.DurationMs, summary.Error, summary.Stopped)
	if len(summary.Hops) == 0 {
		t.Fatalf("no hops parsed: %s", summary.Error)
	}
}

func TestSweep(t *testing.T) {
	info := sysinfo.Get()
	subnet := info.PrimaryCIDR
	if subnet == "" {
		subnet = "192.168.1.0/24"
	}
	t.Logf("sweeping %s (local=%v)", subnet, info.LocalSubnets)
	start := time.Now()
	hosts := 0
	var summary scan.SweepSummary
	scan.RunSweep(context.Background(), scan.SweepRequest{TaskID: "sw1", Subnet: subnet, Concurrency: 128, TimeoutMs: 500, UseARP: true, ResolveHostname: true, LocalSubnets: info.LocalSubnets}, func(ev string, data any) {
		switch ev {
		case "sweep:host":
			h := data.(scan.HostResultWithTask)
			hosts++
			t.Logf("  online %-15s icmp=%-5v arp=%-5v rtt=%.0f mac=%s vendor=%q host=%q src=%s", h.IP, h.ICMP, h.ARP, h.RTTms, h.MAC, h.Vendor, h.Hostname, h.Source)
		case "sweep:done":
			summary = data.(scan.SweepSummary)
		}
	})
	t.Logf("sweep done: total=%d online=%d hostsEvt=%d dur=%.0fms err=%q", summary.Total, summary.Online, hosts, summary.DurationMs, summary.Error)
	_ = start
	if summary.Total == 0 {
		t.Fatalf("sweep total=0: %s", summary.Error)
	}
}

func TestSweepMultiSubnet(t *testing.T) {
	info := sysinfo.Get()
	// 多网段：主网段 + 一个本机其它网段（或范围），验证分组统计与 sweep:ip 每 IP 推送
	seg1 := info.PrimaryCIDR
	if seg1 == "" {
		seg1 = "192.168.1.0/30"
	}
	seg2 := "192.168.1.1-3"
	if seg1 == "192.168.1.1-3" {
		seg2 = "192.168.1.5-7"
	}
	ipEvents := 0
	offlineEvents := 0
	var summary scan.SweepSummary
	scan.RunSweep(context.Background(), scan.SweepRequest{
		TaskID: "sw-multi", Subnet: seg1 + "\n" + seg2, Subnets: []string{seg1, seg2},
		Concurrency: 64, TimeoutMs: 300, UseARP: true, LocalSubnets: info.LocalSubnets,
	}, func(ev string, data any) {
		switch ev {
		case "sweep:ip":
			h := data.(scan.HostResultWithTask)
			ipEvents++
			if !h.Online {
				offlineEvents++
			}
			if h.Subnet == "" {
				t.Errorf("sweep:ip missing subnet for %s", h.IP)
			}
		case "sweep:done":
			summary = data.(scan.SweepSummary)
		}
	})
	t.Logf("multi sweep: segs=%v total=%d online=%d ipEvents=%d offlineEvents=%d groups=%+v err=%q", summary.Subnets, summary.Total, summary.Online, ipEvents, offlineEvents, summary.Groups, summary.Error)
	if summary.Error != "" {
		t.Fatalf("multi sweep error: %s", summary.Error)
	}
	if len(summary.Groups) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(summary.Groups))
	}
	if ipEvents != summary.Total {
		t.Fatalf("sweep:ip events=%d != total=%d", ipEvents, summary.Total)
	}
	sumOnline := 0
	for _, g := range summary.Groups {
		sumOnline += g.Online
		if g.Total == 0 {
			t.Errorf("group %s total=0", g.Subnet)
		}
	}
	if sumOnline != summary.Online {
		t.Fatalf("group online sum=%d != summary online=%d", sumOnline, summary.Online)
	}
}

func TestLoopStorm(t *testing.T) {
	samples := 0
	var sum storm.Summary
	storm.Run(context.Background(), storm.LoopRequest{TaskID: "lp1", DurationSec: 5, IntervalMs: 500, WarnPps: 200, BadPps: 1000, PctWarn: 30}, func(ev string, data any) {
		switch ev {
		case "loop:sample":
			s := data.(storm.Sample)
			samples++
			for _, a := range s.Adapters {
				t.Logf("  sample %d/%d %-24s rx=%.0f uni=%.0f nonUni=%.0f (%.1f%%) rx=%.2fMbps disc=%.0f err=%.0f => %s",
					s.Index, s.Total, a.Name, a.RxPps, a.UniPps, a.NonUniPps, a.NonUniPct, a.RxMbps, a.DiscPps, a.ErrPps, a.Verdict)
			}
		case "loop:done":
			sum = data.(storm.Summary)
		}
	})
	t.Logf("loop done: verdict=%s samples=%d dur=%.0fms err=%q conclusion=%s", sum.Verdict, sum.Samples, sum.DurationMs, sum.Error, sum.Conclusion)
	if sum.Error != "" {
		t.Fatalf("loop monitor error: %s", sum.Error)
	}
	if len(sum.Adapters) == 0 || sum.Samples < 5 {
		t.Fatalf("unexpected summary: adapters=%d samples=%d", len(sum.Adapters), sum.Samples)
	}
	for _, a := range sum.Adapters {
		t.Logf("  adapter %-24s %-40s avgNonUni=%.1f maxNonUni=%.1f avgPct=%.1f%% avgUni=%.1f high=%d bad=%d => %s",
			a.Name, a.Description, a.AvgNonUniPps, a.MaxNonUniPps, a.AvgPct, a.AvgUniPps, a.HighSamples, a.BadSamples, a.Verdict)
		if a.Samples != sum.Samples {
			t.Errorf("adapter %s samples=%d != %d", a.Name, a.Samples, sum.Samples)
		}
	}
	if samples != sum.Samples {
		t.Errorf("sample events=%d != summary samples=%d", samples, sum.Samples)
	}
	if sum.Verdict != "ok" && sum.Verdict != "warn" && sum.Verdict != "bad" {
		t.Fatalf("unexpected verdict %q", sum.Verdict)
	}
}

func TestDNS(t *testing.T) {
	resp := dnsx.Run(context.Background(), dnsx.DNSRequest{Name: "www.baidu.com", Type: "A", Servers: []string{"system", "223.5.5.5", "8.8.8.8"}})
	for _, r := range resp.Results {
		t.Logf("server=%s system=%v ok=%v %.0fms rcode=%s err=%q records=%d", r.Server, r.IsSystem, r.OK, r.ElapsedMs, r.Rcode, r.Error, len(r.Records))
		for i, rec := range r.Records {
			if i < 3 {
				t.Logf("    %s %d %s %s", rec.Type, rec.TTL, rec.Name, rec.Value)
			}
		}
	}
	for _, typ := range []string{"MX", "TXT", "CNAME", "NS", "AAAA"} {
		r := dnsx.Run(context.Background(), dnsx.DNSRequest{Name: "baidu.com", Type: typ, Servers: []string{"223.5.5.5"}})
		if len(r.Results) > 0 {
			res := r.Results[0]
			t.Logf("type=%s ok=%v rcode=%s records=%d first=%v err=%q", typ, res.OK, res.Rcode, len(res.Records), firstRec(res.Records), res.Error)
		}
	}
	ptr := dnsx.Run(context.Background(), dnsx.DNSRequest{Name: "223.5.5.5", Type: "PTR", Servers: []string{"223.5.5.5"}})
	if len(ptr.Results) > 0 {
		t.Logf("PTR %s -> %v (rcode=%s)", ptr.Name, firstRec(ptr.Results[0].Records), ptr.Results[0].Rcode)
	}
}

func firstRec(rs []dnsx.DNSRecord) string {
	if len(rs) == 0 {
		return ""
	}
	return rs[0].Value
}

func TestHTTP(t *testing.T) {
	r := httpcheck.Check(context.Background(), httpcheck.HTTPRequest{URL: "https://www.baidu.com", TimeoutMs: 8000, FollowRedirect: true})
	t.Logf("ok=%v status=%d (%s) proto=%s total=%.1f dns=%.1f conn=%.1f tls=%.1f ttfb=%.1f bytes=%d redirects=%d err=%q",
		r.OK, r.StatusCode, r.Status, r.Proto, r.Timings.TotalMs, r.Timings.DNSMs, r.Timings.ConnectMs, r.Timings.TLSMs, r.Timings.TTFBMs, r.BodyBytes, r.Redirects, r.Error)
	t.Logf("tls: %+v", r.TLS)
	if !r.OK {
		t.Fatalf("https check failed: %s", r.Error)
	}
	r2 := httpcheck.Check(context.Background(), httpcheck.HTTPRequest{URL: "http://192.168.1.1", TimeoutMs: 2500})
	t.Logf("lan http: ok=%v status=%d err=%q ttfb=%.1f", r2.OK, r2.StatusCode, r2.Error, r2.Timings.TTFBMs)

	// local self-signed TLS server
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer ts.Close()
	r3 := httpcheck.Check(context.Background(), httpcheck.HTTPRequest{URL: ts.URL, TimeoutMs: 5000})
	t.Logf("self-signed: ok=%v status=%d tls.enabled=%v selfSigned=%v trusted=%v trustErr=%q hostMatch=%v daysLeft=%d", r3.OK, r3.StatusCode, r3.TLS.Enabled, r3.TLS.SelfSigned, r3.TLS.Trusted, r3.TLS.TrustErr, r3.TLS.HostnameMatch, r3.TLS.DaysLeft)
	if !r3.OK || !r3.TLS.Enabled || r3.TLS.Trusted {
		t.Fatalf("self-signed TLS inspection unexpected: %+v", r3.TLS)
	}
}

func TestCheckup(t *testing.T) {
	res := checkup.Run(context.Background(), "", func(ev string, data any) {
		s := data.(checkup.CheckupStep)
		t.Logf("  [%s] %s | %s | %s (%.0fms)", s.Level, s.Name, s.Title, s.Detail, s.ElapsedMs)
	})
	t.Logf("overall=%s conclusion=%s", res.Overall, res.Conclusion)
	for _, s := range res.Suggestions {
		t.Logf("  suggestion: %s", s)
	}
	res2 := checkup.Run(context.Background(), "192.168.1.1:80", func(ev string, data any) {})
	t.Logf("with target: overall=%s steps=%d conclusion=%s", res2.Overall, len(res2.Steps), res2.Conclusion)
}

func TestReport(t *testing.T) {
	p := report.Payload{
		Title: "连通性测试报告", Kind: "连通测试", Target: "223.5.5.5", StartedAt: "2026-12-31 12:00:00", DurationMs: 3200,
		Conclusion: "目标可达，平均延迟 28ms", Overall: "pass",
		Summary: []report.KV{{Key: "发送", Value: "3"}, {Key: "接收", Value: "3"}, {Key: "丢包率", Value: "0%"}},
		Suggestions: []string{"无需处理"},
		Sections: []report.Section{{Title: "明细", Columns: []string{"序号", "IP", "延迟(ms)", "状态"}, Rows: [][]string{{"1", "223.5.5.5", "28", "ok"}, {"2", "223.5.5.5", "<1", "ok"}}}},
		Env: report.EnvInfo{Hostname: "PC", IP: "192.168.1.2/24", Gateway: "192.168.1.1", DNS: "223.5.5.5", OS: "windows", Tool: "NetProbe 1.0.0"},
	}
	for _, f := range []string{"html", "json", "csv", "md"} {
		data, err := report.Generate(p, f)
		if err != nil {
			t.Fatalf("generate %s: %v", f, err)
		}
		t.Logf("format=%s bytes=%d name=%s", f, len(data), report.DefaultFilename(p, f))
		if len(data) < 100 {
			t.Fatalf("format %s too small", f)
		}
		if f == "html" && !strings.Contains(string(data), "<table>") {
			t.Fatalf("html missing table")
		}
	}
	_ = fmt.Sprint()
}

func TestMtu(t *testing.T) {
	run := func(target string) probe.MtuSummary {
		var sum probe.MtuSummary
		steps := 0
		probe.RunMtu(context.Background(), probe.MtuRequest{TaskID: "mtu1", Target: target, MaxMtu: 1500, TimeoutMs: 1000, ProbeGateway: true}, func(ev string, data any) {
			switch ev {
			case "mtu:step":
				s := data.(probe.MtuStep)
				steps++
				t.Logf("  step %-7s #%02d mtu=%4d payload=%4d ok=%-5v rtt=%5.1fms note=%q", s.Phase, s.Seq, s.Mtu, s.Payload, s.Ok, s.RttMs, s.Note)
			case "mtu:done":
				sum = data.(probe.MtuSummary)
			}
		})
		t.Logf("mtu done target=%q ip=%s path=%d payload=%d local=%d(%s) gw=%s gwMtu=%d verdict=%s steps=%d(ev=%d) dur=%.0fms err=%q",
			sum.Target, sum.ResolvedIP, sum.PathMtu, sum.PathPayload, sum.LocalMtu, sum.IfaceName, sum.Gateway, sum.GatewayMtu, sum.Verdict, len(sum.Steps), steps, sum.DurationMs, sum.Error)
		t.Logf("conclusion: %s | advice: %s", sum.Conclusion, sum.Advice)
		return sum
	}
	// 1) default gateway (empty target)
	g := run("")
	if g.Error != "" {
		t.Fatalf("gateway mtu error: %s", g.Error)
	}
	if g.ResolvedIP == "" || g.PathMtu < 576 {
		t.Fatalf("unexpected gateway mtu: %+v", g)
	}
	// 2) public target with gateway comparison
	p := run("223.5.5.5")
	if p.Error != "" {
		t.Fatalf("public mtu error: %s", p.Error)
	}
	if p.PathMtu < 576 || p.PathMtu > 1500 {
		t.Fatalf("unexpected public mtu: %d", p.PathMtu)
	}
	if p.GatewayMtu < 576 {
		t.Fatalf("unexpected gateway mtu in public run: %d", p.GatewayMtu)
	}
}

func TestSweepConflictFields(t *testing.T) {
	info := sysinfo.Get()
	if len(info.LocalSubnets) == 0 {
		t.Skip("no local subnet")
	}
	var sum scan.SweepSummary
	scan.RunSweep(context.Background(), scan.SweepRequest{TaskID: "sw1", Subnet: "192.168.1.1-40", Concurrency: 32, TimeoutMs: 600, UseARP: true, LocalSubnets: info.LocalSubnets}, func(ev string, data any) {
		if ev == "sweep:done" {
			sum = data.(scan.SweepSummary)
		}
	})
	t.Logf("sweep done: total=%d online=%d conflicts=%d dur=%.0fms", sum.Total, sum.Online, sum.ConflictCount, sum.DurationMs)
	for _, c := range sum.Conflicts {
		t.Logf("  conflict: %+v", c)
	}
	for _, h := range sum.Hosts {
		if h.Online {
			t.Logf("  host %-15s mac=%-17s macs=%v conflict=%q host=%q src=%q vendor=%q", h.IP, h.MAC, h.Macs, h.Conflict, h.Hostname, h.Source, h.Vendor)
		}
	}
	if sum.Total != 40 || sum.ConflictCount != len(sum.Conflicts) {
		t.Fatalf("unexpected sweep summary: total=%d conflicts=%d/%d", sum.Total, sum.ConflictCount, len(sum.Conflicts))
	}
}

func TestDiscover(t *testing.T) {
	var sum discover.Summary
	devEvents := 0
	progEvents := 0
	discover.Run(context.Background(), discover.Request{TaskID: "dv1", DurationSec: 6, Active: true}, func(ev string, data any) {
		switch ev {
		case "discover:device":
			d := data.(discover.Device)
			devEvents++
			t.Logf("  ev device %-15s name=%q model=%q svc=%v src=%v", d.IP, d.Name, d.Model, d.Services, d.Sources)
		case "discover:progress":
			progEvents++
		case "discover:done":
			sum = data.(discover.Summary)
		}
	})
	t.Logf("discover done: devices=%d counts=%v notes=%v dur=%.0fms stopped=%v err=%q prog=%d ev=%d",
		len(sum.Devices), sum.Counts, sum.Notes, sum.DurationMs, sum.Stopped, sum.Error, progEvents, devEvents)
	for _, d := range sum.Devices {
		t.Logf("  device %-15s mac=%-17s vendor=%-22q name=%-26q model=%-34q svc=%v src=%v detail=%q", d.IP, d.MAC, d.Vendor, d.Name, d.Model, d.Services, d.Sources, d.Detail)
	}
	if sum.Error != "" {
		t.Fatalf("discover error: %s", sum.Error)
	}
	if sum.Devices == nil || sum.DurationMs < 5000 {
		t.Fatalf("unexpected summary: dur=%.0f devices=%v", sum.DurationMs, sum.Devices)
	}
}
