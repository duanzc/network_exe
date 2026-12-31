package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"netprobe/internal/winapi"
)

// DNSRequest describes a DNS diagnosis request.
type DNSRequest struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`    // A AAAA CNAME MX TXT NS PTR SRV
	Servers []string `json:"servers"` // IPs or "system"; empty = system only
}

// DNSRecord is one formatted answer record.
type DNSRecord struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// DNSResult is the outcome of querying one server.
type DNSResult struct {
	Server    string      `json:"server"`
	IsSystem  bool        `json:"isSystem"`
	OK        bool        `json:"ok"`
	ElapsedMs float64     `json:"elapsedMs"`
	Rcode     string      `json:"rcode"`
	Records   []DNSRecord `json:"records"`
	Error     string      `json:"error,omitempty"`
}

// DNSResponse aggregates all server results for one query.
type DNSResponse struct {
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	Results []DNSResult `json:"results"`
	Error   string      `json:"error,omitempty"`
}

var recordTypes = map[string]uint16{
	"A": dns.TypeA, "AAAA": dns.TypeAAAA, "CNAME": dns.TypeCNAME, "MX": dns.TypeMX,
	"TXT": dns.TypeTXT, "NS": dns.TypeNS, "PTR": dns.TypePTR, "SRV": dns.TypeSRV, "SOA": dns.TypeSOA,
}

// NormalizeName strips URL parts and returns the bare domain / IP.
func NormalizeName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "\"")
	if s == "" {
		return s
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i > 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = strings.Trim(h, "[]")
	}
	return strings.TrimSuffix(s, ".")
}

// SystemServers returns the configured DNS servers.
func SystemServers() []string {
	np, err := winapi.GetNetworkParams()
	if err != nil {
		return nil
	}
	return np.DNS
}

// QueryOne queries a single server for name/qtype.
func QueryOne(ctx context.Context, name, qtype, server string, timeout time.Duration) DNSResult {
	res := DNSResult{Server: server}
	qt, ok := recordTypes[strings.ToUpper(qtype)]
	if !ok {
		res.Error = "不支持的记录类型：" + qtype
		return res
	}
	server = strings.TrimSpace(server)
	if server == "" {
		res.Error = "DNS 服务器为空"
		return res
	}
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53")
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qt)
	m.RecursionDesired = true
	c := &dns.Client{Timeout: timeout}
	start := time.Now()
	r, _, err := c.ExchangeContext(ctx, m, addr)
	res.ElapsedMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	if err != nil {
		res.Error = friendlyErr(err)
		return res
	}
	if r == nil {
		res.Error = "无响应"
		return res
	}
	res.OK = true
	res.Rcode = dns.RcodeToString[r.Rcode]
	res.Records = []DNSRecord{}
	for _, rr := range r.Answer {
		res.Records = append(res.Records, rrToRecord(rr))
	}
	return res
}

// Run performs queries against system DNS and/or the given servers concurrently.
func Run(ctx context.Context, req DNSRequest) DNSResponse {
	resp := DNSResponse{Type: strings.ToUpper(strings.TrimSpace(req.Type))}
	if resp.Type == "" {
		resp.Type = "A"
	}
	name := NormalizeName(req.Name)
	if name == "" {
		resp.Error = "请输入域名或 IP"
		return resp
	}
	if _, ok := recordTypes[resp.Type]; !ok {
		resp.Error = "不支持的记录类型：" + resp.Type
		return resp
	}
	// PTR: convert IP to in-addr.arpa form
	if resp.Type == "PTR" {
		if ip := net.ParseIP(name); ip != nil {
			if rev, err := dns.ReverseAddr(ip.String()); err == nil {
				name = strings.TrimSuffix(rev, ".")
			}
		}
	}
	resp.Name = name

	type target struct {
		server   string
		isSystem bool
	}
	var targets []target
	seen := map[string]bool{}
	hasSystem := false
	for _, s := range req.Servers {
		s = strings.TrimSpace(s)
		if s == "" || strings.EqualFold(s, "system") {
			hasSystem = true
			continue
		}
		if !seen[s] {
			seen[s] = true
			targets = append(targets, target{server: s})
		}
	}
	if len(req.Servers) == 0 {
		hasSystem = true
	}
	if hasSystem {
		sys := SystemServers()
		if len(sys) == 0 {
			resp.Results = append(resp.Results, DNSResult{Server: "系统默认", IsSystem: true, Error: "未获取到系统 DNS 服务器"})
		}
		for _, s := range sys {
			if !seen[s] {
				seen[s] = true
				targets = append([]target{{server: s, isSystem: true}}, targets...)
			}
		}
	}

	results := make([]DNSResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t target) {
			defer wg.Done()
			r := QueryOne(ctx, name, resp.Type, t.server, 3*time.Second)
			r.IsSystem = t.isSystem
			results[i] = r
		}(i, t)
	}
	wg.Wait()
	resp.Results = results
	return resp
}

func rrToRecord(rr dns.RR) DNSRecord {
	rec := DNSRecord{Name: rr.Header().Name, TTL: rr.Header().Ttl, Type: dns.TypeToString[rr.Header().Rrtype]}
	switch v := rr.(type) {
	case *dns.A:
		rec.Value = v.A.String()
	case *dns.AAAA:
		rec.Value = v.AAAA.String()
	case *dns.CNAME:
		rec.Value = v.Target
	case *dns.MX:
		rec.Value = fmt.Sprintf("%d %s", v.Preference, v.Mx)
	case *dns.TXT:
		rec.Value = strings.Join(v.Txt, " ")
	case *dns.NS:
		rec.Value = v.Ns
	case *dns.PTR:
		rec.Value = v.Ptr
	case *dns.SRV:
		rec.Value = fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, v.Target)
	default:
		rec.Value = rr.String()
	}
	return rec
}

func friendlyErr(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "查询超时（无响应）"
	}
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "timeout") || strings.Contains(strings.ToLower(msg), "i/o timeout") {
		return "查询超时（无响应）"
	}
	return msg
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
