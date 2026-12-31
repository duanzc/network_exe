package probe

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// PortScanRequest describes a TCP port connectivity test.
type PortScanRequest struct {
	TaskID      string   `json:"taskId"`
	Hosts       []string `json:"hosts"`
	Ports       []int    `json:"ports"`
	Concurrency int      `json:"concurrency"`
	TimeoutMs   int      `json:"timeoutMs"`
}

// PortResult is one host/port probe outcome.
type PortResult struct {
	TaskID  string  `json:"taskId"`
	Host    string  `json:"host"`
	IP      string  `json:"ip"`
	Port    int     `json:"port"`
	Service string  `json:"service"`
	Status  string  `json:"status"` // open | closed | filtered | unreachable | error
	RTTms   float64 `json:"rttMs"`
	Message string  `json:"message,omitempty"`
	Time    string  `json:"time"`
}

// PortScanSummary summarizes a finished scan.
type PortScanSummary struct {
	TaskID      string  `json:"taskId"`
	Total       int     `json:"total"`
	Open        int     `json:"open"`
	Closed      int     `json:"closed"`
	Filtered    int     `json:"filtered"`
	Unreachable int     `json:"unreachable"`
	Errors      int     `json:"errors"`
	DurationMs  float64 `json:"durationMs"`
	FinishedAt  string  `json:"finishedAt"`
	Stopped     bool    `json:"stopped"`
}

// CommonPorts maps well-known ports to service names.
var CommonPorts = map[int]string{
	20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
	80: "HTTP", 102: "S7 / ISO-TSAP", 110: "POP3", 123: "NTP", 135: "RPC", 137: "NetBIOS", 139: "NetBIOS",
	143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 502: "Modbus TCP",
	514: "Syslog", 554: "RTSP", 587: "SMTP", 631: "IPP", 873: "Rsync", 993: "IMAPS", 995: "POP3S",
	1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle", 1883: "MQTT", 2049: "NFS", 2375: "Docker",
	3306: "MySQL", 3389: "RDP", 4840: "OPC UA", 5000: "HTTP-Alt", 5432: "PostgreSQL", 5672: "AMQP",
	5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt", 8001: "HTTP-Alt", 8080: "HTTP-Alt", 8081: "HTTP-Alt",
	8443: "HTTPS-Alt", 8883: "MQTTS", 8888: "HTTP-Alt", 9000: "HTTP-Alt", 9090: "HTTP-Alt",
	9100: "Printer", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

// ServiceName returns the common service name for a port.
func ServiceName(port int) string {
	if s, ok := CommonPorts[port]; ok {
		return s
	}
	return ""
}

type portJob struct {
	host string
	ip   string
	port int
}

// RunPortScan executes a TCP connect scan matrix and streams events: port:result, port:done.
func RunPortScan(ctx context.Context, req PortScanRequest, emit func(string, any)) {
	started := time.Now()
	if req.Concurrency <= 0 {
		req.Concurrency = 100
	}
	if req.Concurrency > 512 {
		req.Concurrency = 512
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 1500
	}
	if req.TimeoutMs > 10000 {
		req.TimeoutMs = 10000
	}

	// normalize ports
	seenPort := map[int]bool{}
	var ports []int
	for _, p := range req.Ports {
		if p > 0 && p < 65536 && !seenPort[p] {
			seenPort[p] = true
			ports = append(ports, p)
		}
	}
	// normalize hosts
	seenHost := map[string]bool{}
	var hosts []string
	for _, h := range req.Hosts {
		hh := NormalizeTarget(h)
		if hh != "" && !seenHost[hh] {
			seenHost[hh] = true
			hosts = append(hosts, hh)
		}
	}
	summary := PortScanSummary{TaskID: req.TaskID, Total: len(hosts) * len(ports)}
	if len(hosts) == 0 || len(ports) == 0 {
		summary.FinishedAt = time.Now().Format("2006-01-02 15:04:05")
		emit("port:done", summary)
		return
	}

	// resolve hosts
	var jobs []portJob
	type resolved struct {
		ip  string
		err error
	}
	res := map[string]resolved{}
	for _, h := range hosts {
		ips, err := ResolveIPv4(ctx, h)
		if err != nil {
			res[h] = resolved{"", err}
			continue
		}
		res[h] = resolved{ips[0], nil}
		// report only first host IP but keep host name
	}
	var mu sync.Mutex
	var openN, closedN, filteredN, unreachableN, errorN int64
	var firstResolveErr string
	for _, h := range hosts {
		r := res[h]
		if r.err != nil {
			if firstResolveErr == "" {
				firstResolveErr = r.err.Error()
			}
			for _, p := range ports {
				mu.Lock()
				errorN++
				mu.Unlock()
				emit("port:result", PortResult{
					TaskID: req.TaskID, Host: h, IP: "", Port: p, Service: ServiceName(p),
					Status: "error", RTTms: 0, Message: r.err.Error(), Time: time.Now().Format("15:04:05.000"),
				})
			}
			continue
		}
		for _, p := range ports {
			jobs = append(jobs, portJob{h, r.ip, p})
		}
	}

	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	workers := req.Concurrency
	if workers > len(jobs) {
		workers = len(jobs)
	}
	if workers > 0 {
		jobCh := make(chan portJob)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					if ctx.Err() != nil {
						return
					}
					ok, st, rtt, msg := TCPProbe(j.ip, j.port, timeout)
					pr := PortResult{
						TaskID: req.TaskID, Host: j.host, IP: j.ip, Port: j.port,
						Service: ServiceName(j.port), Status: st, RTTms: rtt, Message: msg,
						Time: time.Now().Format("15:04:05.000"),
					}
					if ok {
						pr.Status = "open"
					}
					switch pr.Status {
					case "open":
						atomic.AddInt64(&openN, 1)
					case "closed":
						atomic.AddInt64(&closedN, 1)
					case "filtered":
						atomic.AddInt64(&filteredN, 1)
					case "unreachable":
						atomic.AddInt64(&unreachableN, 1)
					default:
						atomic.AddInt64(&errorN, 1)
					}
					emit("port:result", pr)
				}
			}()
		}
	push:
		for _, j := range jobs {
			select {
			case jobCh <- j:
			case <-ctx.Done():
				break push
			}
		}
		close(jobCh)
		wg.Wait()
	}

	summary.Open = int(openN)
	summary.Closed = int(closedN)
	summary.Filtered = int(filteredN)
	summary.Unreachable = int(unreachableN)
	summary.Errors = int(errorN)
	summary.DurationMs = float64(time.Since(started).Milliseconds())
	summary.FinishedAt = time.Now().Format("2006-01-02 15:04:05")
	summary.Stopped = ctx.Err() != nil
	emit("port:done", summary)
	_ = firstResolveErr
}

// ParsePorts parses strings like "80,443,8000-8010" into a sorted, unique port list.
func ParsePorts(s string) []int {
	set := map[int]bool{}
	num := ""
	start := ""
	inRange := false
	flush := func() {
		if num == "" {
			return
		}
		if inRange {
			a, aerr := strconv.Atoi(start)
			b, berr := strconv.Atoi(num)
			if aerr == nil && berr == nil && a <= b && b-a <= 4096 {
				for p := a; p <= b; p++ {
					if p > 0 && p < 65536 {
						set[p] = true
					}
				}
			}
			inRange = false
			start = ""
		} else {
			if v, err := strconv.Atoi(num); err == nil && v > 0 && v < 65536 {
				set[v] = true
			}
		}
		num = ""
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			num += string(r)
		case r == '-':
			if num != "" && !inRange {
				start = num
				num = ""
				inRange = true
			} else {
				flush()
			}
		default:
			flush()
		}
	}
	flush()
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// unused guard to keep net import when refactoring
var _ = net.IPv4len
