package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// NormalizeTarget turns a user-entered target (IP, domain, URL, host:port) into a bare host.
func NormalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "\"")
	if s == "" {
		return s
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	if i := strings.IndexAny(s, "/?#"); i > 0 {
		s = s[:i]
	}
	return s
}

// SplitHostPort splits "host:port" or "host" (using defaultPort when absent).
func SplitHostPort(s string, defaultPort int) (host string, port int) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", defaultPort
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			p := defaultPort
			if ps := u.Port(); ps != "" {
				if v, err := strconv.Atoi(ps); err == nil {
					p = v
				}
			}
			return u.Hostname(), p
		}
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if v, err := strconv.Atoi(p); err == nil && v > 0 && v < 65536 {
			return strings.Trim(h, "[]"), v
		}
	}
	if ip := net.ParseIP(s); ip != nil {
		return s, defaultPort
	}
	if i := strings.IndexAny(s, "/?#"); i > 0 {
		s = s[:i]
	}
	return s, defaultPort
}

// ResolveIPv4 resolves host to one or more IPv4 addresses. IPv6-only results return an error.
func ResolveIPv4(ctx context.Context, host string) ([]string, error) {
	host = NormalizeTarget(host)
	if host == "" {
		return nil, errors.New("目标为空")
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return []string{v4.String()}, nil
		}
		return nil, errors.New("暂不支持 IPv6 地址")
	}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(rctx, host)
	if err != nil {
		return nil, fmt.Errorf("域名解析失败：%v", err)
	}
	var v4 []string
	var hasV6 bool
	seen := map[string]bool{}
	for _, ia := range ips {
		if a := ia.IP.To4(); a != nil {
			s := a.String()
			if !seen[s] {
				seen[s] = true
				v4 = append(v4, s)
			}
		} else {
			hasV6 = true
		}
	}
	if len(v4) == 0 {
		if hasV6 {
			return nil, errors.New("域名仅解析到 IPv6 地址，当前版本仅支持 IPv4 探测")
		}
		return nil, errors.New("域名未解析到任何地址")
	}
	return v4, nil
}

// ClassifyDialError maps a TCP dial error to a probe status.
// status: closed (refused) / filtered (timeout) / unreachable / error
func ClassifyDialError(err error) string {
	if err == nil {
		return "ok"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "filtered"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.WSAECONNREFUSED:
			return "closed"
		case windows.WSAETIMEDOUT:
			return "filtered"
		case windows.WSAEHOSTUNREACH, windows.WSAENETUNREACH, windows.WSAEHOSTDOWN, windows.WSAENETDOWN:
			return "unreachable"
		}
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return "closed"
	case strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout"):
		return "filtered"
	case strings.Contains(msg, "unreachable"):
		return "unreachable"
	}
	return "error"
}

// TCPProbe performs one TCP connect probe.
func TCPProbe(ip string, port int, timeout time.Duration) (ok bool, status string, rttMs float64, msg string) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	rttMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	if err == nil {
		_ = conn.Close()
		return true, "ok", rttMs, ""
	}
	st := ClassifyDialError(err)
	return false, st, rttMs, statusText(st, err)
}

func statusText(status string, err error) string {
	switch status {
	case "closed":
		return "连接被拒绝"
	case "filtered":
		return "连接超时"
	case "unreachable":
		return "主机/网络不可达"
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
