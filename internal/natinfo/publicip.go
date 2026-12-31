package natinfo

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"netprobe/internal/sysinfo"
)

// PublicAttempt records one public-IP lookup source.
type PublicAttempt struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	OK       bool   `json:"ok"`
	IP       string `json:"ip,omitempty"`
	Location string `json:"location,omitempty"`
	ISP      string `json:"isp,omitempty"`
	Error    string `json:"error,omitempty"`
	Ms       int64  `json:"ms"`
}

// PublicInfo is the aggregated public egress lookup result.
type PublicInfo struct {
	IP       string          `json:"ip"`
	Source   string          `json:"source"`
	Location string          `json:"location"`
	ISP      string          `json:"isp"`
	Attempts []PublicAttempt `json:"attempts"`
}

// LocalNet describes the local egress path: default adapter, TUN/proxy hijack hints.
type LocalNet struct {
	Hostname      string   `json:"hostname"`
	PrimaryIP     string   `json:"primaryIp"`
	PrimaryIface  string   `json:"primaryIface"`
	PrimaryDesc   string   `json:"primaryDesc"`
	PrimaryType   string   `json:"primaryType"`
	Gateways      []string `json:"gateways"`
	TunDetected   bool     `json:"tunDetected"`
	TunNames      []string `json:"tunNames"`
	ProxyEnabled  bool     `json:"proxyEnabled"`
	ProxyServer   string   `json:"proxyServer"`
	AutoConfigURL string   `json:"autoConfigUrl"`
	EnvProxy      string   `json:"envProxy"`
}

var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func validIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func firstIPv4(s string) string {
	for _, m := range ipv4Re.FindAllString(s, -1) {
		if validIPv4(m) {
			return m
		}
	}
	return ""
}

type httpResult struct {
	body []byte
	err  error
	ms   int64
}

func httpGetLimited(ctx context.Context, url string, timeout time.Duration, maxBytes int64) httpResult {
	start := time.Now()
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodGet, url, nil)
	if err != nil {
		return httpResult{err: err}
	}
	req.Header.Set("User-Agent", "NetProbe/1.6 (+network diagnostics)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return httpResult{err: err, ms: time.Since(start).Milliseconds()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return httpResult{err: err, ms: time.Since(start).Milliseconds()}
	}
	if resp.StatusCode >= 400 {
		return httpResult{err: &statusErr{resp.StatusCode}, ms: time.Since(start).Milliseconds()}
	}
	return httpResult{body: body, ms: time.Since(start).Milliseconds()}
}

type statusErr struct{ code int }

func (e *statusErr) Error() string { return "HTTP " + strconv.Itoa(e.code) }

type ipSource struct {
	name   string
	url    string
	parser func(body []byte) (ip, loc, isp string)
}

func parsePlainIP(body []byte) (string, string, string) {
	return firstIPv4(string(body)), "", ""
}

func parseIPIP(body []byte) (string, string, string) {
	text := strings.TrimSpace(string(body))
	ip := firstIPv4(text)
	loc, isp := "", ""
	if idx := strings.Index(text, "来自于："); idx >= 0 {
		rest := strings.TrimSpace(text[idx+len("来自于："):])
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			isp = fields[len(fields)-1]
			loc = strings.Join(fields[:len(fields)-1], " ")
		} else {
			loc = rest
		}
	}
	return ip, loc, isp
}

func parseIPInfo(body []byte) (string, string, string) {
	var v struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Region  string `json:"region"`
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	if json.Unmarshal(body, &v) != nil {
		return "", "", ""
	}
	loc := strings.Join(nonEmpty(v.Country, v.Region, v.City), " ")
	return v.IP, loc, v.Org
}

func parseIPSB(body []byte) (string, string, string) {
	var v struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		City    string `json:"city"`
		ISP     string `json:"isp"`
		Org     string `json:"organization"`
		ASN     string `json:"asn_organization"`
	}
	if json.Unmarshal(body, &v) != nil {
		return "", "", ""
	}
	isp := v.ISP
	if isp == "" {
		isp = v.Org
	}
	if isp == "" {
		isp = v.ASN
	}
	if v.Country == "" && v.City == "" {
		// 纯文本接口
		return firstIPv4(string(body)), "", ""
	}
	return v.IP, strings.Join(nonEmpty(v.Country, v.City), " "), isp
}

func nonEmpty(items ...string) []string {
	var out []string
	for _, s := range items {
		if strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

var publicSources = []ipSource{
	{"ipip.net", "https://myip.ipip.net", parseIPIP},
	{"ip.sb", "https://api.ip.sb/geoip", parseIPSB},
	{"ipinfo.io", "https://ipinfo.io/json", parseIPInfo},
	{"ipify.org", "https://api.ipify.org?format=json", parseIPInfo},
	{"3322.net", "https://ip.3322.net", parsePlainIP},
}

// lookupPublicIP queries public IP sources in order until one succeeds.
func lookupPublicIP(ctx context.Context) PublicInfo {
	out := PublicInfo{Attempts: []PublicAttempt{}}
	for i, src := range publicSources {
		if i >= 3 && out.IP != "" {
			break // 已有结果时最多尝试 3 个来源，减少耗时
		}
		r := httpGetLimited(ctx, src.url, 4*time.Second, 64<<10)
		att := PublicAttempt{Name: src.name, URL: src.url, Ms: r.ms}
		if r.err != nil {
			att.Error = r.err.Error()
			out.Attempts = append(out.Attempts, att)
			continue
		}
		ip, loc, isp := src.parser(r.body)
		if ip == "" || !validIPv4(ip) {
			att.Error = "响应中未解析到 IPv4 地址"
			out.Attempts = append(out.Attempts, att)
			continue
		}
		att.OK, att.IP, att.Location, att.ISP = true, ip, loc, isp
		out.Attempts = append(out.Attempts, att)
		if out.IP == "" {
			out.IP, out.Source, out.Location, out.ISP = ip, src.name, loc, isp
		}
	}
	return out
}

func regString(k registry.Key, name string) string {
	s, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return s
}

// collectLocalNet gathers the default adapter, TUN adapters and system proxy state.
func collectLocalNet() LocalNet {
	ln := LocalNet{Gateways: []string{}, TunNames: []string{}}
	info := sysinfo.Get()
	ln.Hostname = info.Hostname
	ln.PrimaryIP = info.PrimaryIP
	ln.PrimaryIface = info.PrimaryIface
	ln.Gateways = append(ln.Gateways, info.Gateways...)
	for _, a := range info.Adapters {
		if a.IsDefault {
			ln.PrimaryDesc = a.Desc
			ln.PrimaryType = a.Type
		}
		if a.Loopback {
			continue
		}
		if isTunLike(a) && (a.IsDefault || len(a.IPv4) > 0) {
			ln.TunNames = append(ln.TunNames, a.Name+" ("+a.Desc+")")
		}
	}
	ln.TunDetected = len(ln.TunNames) > 0
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && v != 0 {
			ln.ProxyEnabled = true
		}
		ln.ProxyServer = regString(k, "ProxyServer")
		ln.AutoConfigURL = regString(k, "AutoConfigURL")
		_ = k.Close()
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			ln.EnvProxy = v
			break
		}
	}
	return ln
}

func isTunLike(a sysinfo.AdapterInfo) bool {
	text := strings.ToLower(a.Name + " " + a.Desc + " " + a.Type)
	for _, kw := range []string{"隧道", "tunnel", "tun", "wintun", "wireguard", "tailscale", "mihomo", "clash", "sing-box", "singbox", "v2ray", "xray", "zerotier", "openvpn", "tap-windows", "wintun", "vpn", "anyconnect", "sangfor", "easyconnect", "l2tp", "pptp", "ipsec", "nordlynx", "warp"} {
		if strings.Contains(text, kw) {
			// 排除 Wi-Fi Direct 等纯虚拟适配器的误报：tun/tunnel/vpn 关键词足够特异
			return true
		}
	}
	return false
}

// probeLocalOutbound returns the local IP:port the OS would use to reach dst.
func probeLocalOutbound(dst *net.UDPAddr) (string, int) {
	c, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		return "", 0
	}
	defer c.Close()
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la != nil {
		return la.IP.String(), la.Port
	}
	return "", 0
}
