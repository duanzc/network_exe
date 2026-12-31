package httpcheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"
)

// HTTPRequest describes an HTTP/HTTPS check.
type HTTPRequest struct {
	URL            string            `json:"url"`
	Method         string            `json:"method"`
	Headers        map[string]string `json:"headers"`
	TimeoutMs      int               `json:"timeoutMs"`
	FollowRedirect bool              `json:"followRedirect"`
}

// Timings breaks down where time was spent.
type Timings struct {
	DNSMs     float64 `json:"dnsMs"`
	ConnectMs float64 `json:"connectMs"`
	TLSMs     float64 `json:"tlsMs"`
	TTFBMs    float64 `json:"ttfbMs"`
	TotalMs   float64 `json:"totalMs"`
}

// TLSInfo describes the server certificate.
type TLSInfo struct {
	Enabled       bool     `json:"enabled"`
	Version       string   `json:"version"`
	Cipher        string   `json:"cipher"`
	ALPN          string   `json:"alpn"`
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer"`
	NotBefore     string   `json:"notBefore"`
	NotAfter      string   `json:"notAfter"`
	DaysLeft      int      `json:"daysLeft"`
	Expired       bool     `json:"expired"`
	SelfSigned    bool     `json:"selfSigned"`
	HostnameMatch bool     `json:"hostnameMatch"`
	HostnameErr   string   `json:"hostnameErr,omitempty"`
	Trusted       bool     `json:"trusted"`
	TrustErr      string   `json:"trustErr,omitempty"`
	SANs          []string `json:"sans"`
	Serial        string   `json:"serial"`
	ChainLen      int      `json:"chainLen"`
}

// HeaderKV is one response header.
type HeaderKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// HTTPResult is the outcome of a check.
type HTTPResult struct {
	OK         bool       `json:"ok"`
	URL        string     `json:"url"`
	FinalURL   string     `json:"finalUrl"`
	Method     string     `json:"method"`
	StatusCode int        `json:"statusCode"`
	Status     string     `json:"status"`
	Proto      string     `json:"proto"`
	Timings    Timings    `json:"timings"`
	TLS        TLSInfo    `json:"tls"`
	Headers    []HeaderKV `json:"headers"`
	BodyBytes  int64      `json:"bodyBytes"`
	Redirects  int        `json:"redirects"`
	Error      string     `json:"error,omitempty"`
	Time       string     `json:"time"`
}

func normalizeURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return s
}

// Check performs one HTTP(S) request with timing breakdown and TLS inspection.
func Check(ctx context.Context, req HTTPRequest) HTTPResult {
	res := HTTPResult{URL: req.URL, Method: strings.ToUpper(req.Method), Time: time.Now().Format("2006-01-02 15:04:05")}
	if res.Method == "" {
		res.Method = "GET"
	}
	rawURL := normalizeURL(req.URL)
	if rawURL == "" {
		res.Error = "请输入 URL"
		return res
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		res.Error = "URL 格式不正确"
		return res
	}
	res.URL = rawURL
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 10000
	}
	if req.TimeoutMs > 120000 {
		req.TimeoutMs = 120000
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	hostname := u.Hostname()

	var dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone, firstByte time.Time
	var mu = make(chan struct{}, 1)
	mu <- struct{}{}
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			<-mu
			dnsDone = time.Now()
			mu <- struct{}{}
		},
		ConnectStart: func(string, string) {
			if connStart.IsZero() {
				connStart = time.Now()
			}
		},
		ConnectDone: func(string, string, error) {
			<-mu
			if connDone.IsZero() {
				connDone = time.Now()
			}
			mu <- struct{}{}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			<-mu
			tlsDone = time.Now()
			mu <- struct{}{}
		},
		GotFirstResponseByte: func() { firstByte = time.Now() },
	}

	redirects := 0
	tr := &http.Transport{
		Proxy: nil, // 直连，避免系统代理干扰测试结果
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			redirects++
			if !req.FollowRedirect {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return errors.New("重定向次数过多")
			}
			return nil
		},
	}

	start := time.Now()
	hreq, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), res.Method, rawURL, nil)
	if err != nil {
		res.Error = "构造请求失败：" + err.Error()
		return res
	}
	hreq.Header.Set("User-Agent", "NetProbe/1.0")
	hreq.Header.Set("Accept", "*/*")
	for k, v := range req.Headers {
		k = strings.TrimSpace(k)
		if k != "" {
			hreq.Header.Set(k, v)
		}
	}

	resp, err := client.Do(hreq)
	if err != nil {
		res.Timings.TotalMs = msSince(start)
		res.Error = describeErr(err, hostname)
		return res
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, resp.Body)
	end := time.Now()

	res.OK = true
	res.FinalURL = resp.Request.URL.String()
	res.StatusCode = resp.StatusCode
	res.Status = resp.Status
	res.Proto = resp.Proto
	res.BodyBytes = n
	res.Redirects = redirects
	res.Timings.TotalMs = ms(end.Sub(start))
	if firstByte.After(start) {
		res.Timings.TTFBMs = ms(firstByte.Sub(start))
	}
	if !dnsStart.IsZero() && dnsDone.After(dnsStart) {
		res.Timings.DNSMs = ms(dnsDone.Sub(dnsStart))
	}
	if !connStart.IsZero() {
		connEnd := connDone
		if connEnd.IsZero() {
			connEnd = end
		}
		res.Timings.ConnectMs = ms(connEnd.Sub(connStart))
	}
	if !tlsStart.IsZero() && tlsDone.After(tlsStart) {
		res.Timings.TLSMs = ms(tlsDone.Sub(tlsStart))
	}
	for k, v := range resp.Header {
		res.Headers = append(res.Headers, HeaderKV{Key: k, Value: strings.Join(v, ", ")})
	}
	// stable order: keep natural, no requirement
	if resp.TLS != nil {
		res.TLS = inspectTLS(resp.TLS, hostname)
	}
	return res
}

func inspectTLS(cs *tls.ConnectionState, hostname string) TLSInfo {
	info := TLSInfo{Enabled: true}
	info.Version = tls.VersionName(cs.Version)
	info.Cipher = tls.CipherSuiteName(cs.CipherSuite)
	info.ALPN = cs.NegotiatedProtocol
	info.ChainLen = len(cs.PeerCertificates)
	if len(cs.PeerCertificates) == 0 {
		return info
	}
	leaf := cs.PeerCertificates[0]
	info.Subject = leaf.Subject.String()
	info.Issuer = leaf.Issuer.String()
	info.NotBefore = leaf.NotBefore.Local().Format("2006-01-02 15:04:05")
	info.NotAfter = leaf.NotAfter.Local().Format("2006-01-02 15:04:05")
	info.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	info.Expired = time.Now().After(leaf.NotAfter)
	info.SelfSigned = bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignatureFrom(leaf) == nil
	info.Serial = strings.ToUpper(leaf.SerialNumber.Text(16))
	info.SANs = append(info.SANs, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}
	if err := leaf.VerifyHostname(hostname); err != nil {
		info.HostnameMatch = false
		info.HostnameErr = err.Error()
	} else {
		info.HostnameMatch = true
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: hostname, Intermediates: inter}
	if _, err := leaf.Verify(opts); err != nil {
		info.Trusted = false
		info.TrustErr = simplifyVerifyErr(err)
	} else {
		info.Trusted = true
	}
	return info
}

func simplifyVerifyErr(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "certificate has expired") || strings.Contains(msg, "Certificate has expired"):
		return "证书已过期"
	case strings.Contains(msg, "not valid yet"):
		return "证书尚未生效"
	case strings.Contains(msg, "x509: certificate signed by unknown authority"):
		return "证书链不受信任（自签名或非公共 CA 签发）"
	case strings.Contains(msg, "certificate is not valid for any names"):
		return "证书域名不匹配"
	}
	return msg
}

func describeErr(err error, hostname string) string {
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return "请求超时（服务无响应或被防火墙丢弃）"
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "connectex"):
		return "连接被拒绝（端口未开放或服务未启动）"
	case strings.Contains(lower, "no such host"):
		return "域名解析失败：" + hostname
	case strings.Contains(lower, "certificate") || strings.Contains(lower, "tls"):
		return "TLS 握手失败：" + msg
	}
	return msg
}

func ms(d time.Duration) float64 {
	return float64((d.Microseconds()+5)/10) / 100.0
}

func msSince(t time.Time) float64 {
	return ms(time.Since(t))
}
