package natinfo

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PortMapping is one UPnP IGD port mapping entry.
type PortMapping struct {
	ExternalPort   int    `json:"externalPort"`
	Protocol       string `json:"protocol"`
	InternalPort   int    `json:"internalPort"`
	InternalClient string `json:"internalClient"`
	Description    string `json:"description"`
	Enabled        bool   `json:"enabled"`
	LeaseDuration  int    `json:"leaseDuration"`
}

// UPnPResult is the UPnP IGD detection outcome.
type UPnPResult struct {
	Found        bool          `json:"found"`
	IGD          string        `json:"igd,omitempty"`
	Manufacturer string        `json:"manufacturer,omitempty"`
	Model        string        `json:"model,omitempty"`
	ServiceType  string        `json:"serviceType,omitempty"`
	ControlURL   string        `json:"controlUrl,omitempty"`
	WANIP        string        `json:"wanIp,omitempty"`
	MappingCount int           `json:"mappingCount"`
	Mappings     []PortMapping `json:"mappings"`
	Error        string        `json:"error,omitempty"`
}

type upnpService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

type upnpDevice struct {
	DeviceType   string        `xml:"deviceType"`
	FriendlyName string        `xml:"friendlyName"`
	Manufacturer string        `xml:"manufacturer"`
	ModelName    string        `xml:"modelName"`
	ServiceList  []upnpService `xml:"serviceList>service"`
	DeviceList   []upnpDevice  `xml:"deviceList>device"`
}

type upnpDesc struct {
	URLBase string     `xml:"URLBase"`
	Device  upnpDevice `xml:"device"`
}

func ssdpDiscover(ctx context.Context, timeout time.Duration) []string {
	targets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
		"urn:schemas-upnp-org:device:WANDevice:1",
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range targets {
		msg := "M-SEARCH * HTTP/1.1\r\n" +
			"HOST: 239.255.255.250:1900\r\n" +
			"MAN: \"ssdp:discover\"\r\n" +
			"MX: 2\r\n" +
			"ST: " + st + "\r\n" +
			"USER-AGENT: Windows/10 UPnP/1.0 NetProbe/1.6\r\n\r\n"
		_, _ = conn.WriteToUDP([]byte(msg), dst)
	}
	deadline := time.Now().Add(timeout)
	seen := map[string]bool{}
	var locations []string
	buf := make([]byte, 4096)
	for {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		_ = conn.SetReadDeadline(deadline)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		text := string(buf[:n])
		loc := ""
		for _, line := range strings.Split(text, "\r\n") {
			if len(line) > 9 && strings.EqualFold(line[:9], "location:") {
				loc = strings.TrimSpace(line[9:])
				break
			}
		}
		if loc == "" || seen[loc] {
			continue
		}
		seen[loc] = true
		locations = append(locations, loc)
	}
	return locations
}

func findWANService(d *upnpDevice) (*upnpService, []string) {
	// 优先 WANIPConnection，其次 WANPPPConnection（广度优先，最多 3 层）
	queue := []*upnpDevice{d}
	for depth := 0; depth < 4 && len(queue) > 0; depth++ {
		var next []*upnpDevice
		for _, dev := range queue {
			var ppp *upnpService
			for i := range dev.ServiceList {
				sv := &dev.ServiceList[i]
				st := strings.ToLower(sv.ServiceType)
				if strings.Contains(st, "wanipconnection") {
					return sv, nil
				}
				if strings.Contains(st, "wanpppconnection") {
					ppp = sv
				}
			}
			if ppp != nil {
				return ppp, nil
			}
			for i := range dev.DeviceList {
				next = append(next, &dev.DeviceList[i])
			}
		}
		queue = next
	}
	return nil, nil
}

func resolveControlURL(base, location, control string) string {
	if control == "" {
		return ""
	}
	if u, err := url.Parse(control); err == nil && u.IsAbs() {
		return control
	}
	if base != "" {
		if b, err := url.Parse(base); err == nil && b.IsAbs() {
			if r, err := b.Parse(control); err == nil {
				return r.String()
			}
		}
	}
	if l, err := url.Parse(location); err == nil {
		if r, err := l.Parse(control); err == nil {
			return r.String()
		}
	}
	return control
}

var soapFieldRe = regexp.MustCompile(`<(New[A-Za-z0-9]+)>([^<]*)</[A-Za-z0-9]+>`)

func soapCall(ctx context.Context, controlURL, serviceType, action, args string) (map[string]string, error) {
	body := `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + action + ` xmlns:u="` + serviceType + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodPost, controlURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+serviceType+"#"+action+`"`)
	req.Header.Set("User-Agent", "NetProbe/1.6 UPnP/1.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, &statusErr{resp.StatusCode}
	}
	out := map[string]string{}
	for _, m := range soapFieldRe.FindAllStringSubmatch(string(raw), -1) {
		out[m[1]] = htmlUnescape(strings.TrimSpace(m[2]))
	}
	return out, nil
}

func htmlUnescape(s string) string {
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'")
	return r.Replace(s)
}

func runUPnP(ctx context.Context) UPnPResult {
	res := UPnPResult{Mappings: []PortMapping{}}
	if ctx == nil {
		ctx = context.Background()
	}
	locations := ssdpDiscover(ctx, 2600*time.Millisecond)
	if len(locations) == 0 {
		res.Error = "未收到 UPnP/SSDP 响应：路由器可能未开启 UPnP，或屏蔽了 239.255.255.250:1900"
		return res
	}
	if len(locations) > 4 {
		locations = locations[:4]
	}
	for _, loc := range locations {
		r := httpGetLimited(ctx, loc, 3*time.Second, 512<<10)
		if r.err != nil {
			continue
		}
		var desc upnpDesc
		if err := xml.Unmarshal(r.body, &desc); err != nil {
			continue
		}
		sv, _ := findWANService(&desc.Device)
		if sv == nil {
			continue
		}
		ctrl := resolveControlURL(desc.URLBase, loc, sv.ControlURL)
		res.Found = true
		res.IGD = desc.Device.FriendlyName
		res.Manufacturer = desc.Device.Manufacturer
		res.Model = desc.Device.ModelName
		res.ServiceType = sv.ServiceType
		res.ControlURL = ctrl
		if vals, err := soapCall(ctx, ctrl, sv.ServiceType, "GetExternalIPAddress", ""); err == nil {
			res.WANIP = vals["NewExternalIPAddress"]
		} else {
			res.Error = "GetExternalIPAddress 失败: " + err.Error()
		}
		count := 0
		if vals, err := soapCall(ctx, ctrl, sv.ServiceType, "GetPortMappingNumberOfEntries", ""); err == nil {
			count, _ = strconv.Atoi(vals["NewPortMappingNumberOfEntries"])
		}
		res.MappingCount = count
		maxList := count
		if maxList > 30 {
			maxList = 30
		}
		for i := 0; i < maxList; i++ {
			vals, err := soapCall(ctx, ctrl, sv.ServiceType, "GetGenericPortMappingEntry",
				fmt.Sprintf("<NewPortMappingIndex>%d</NewPortMappingIndex>", i))
			if err != nil {
				break
			}
			ep, _ := strconv.Atoi(vals["NewExternalPort"])
			ip, _ := strconv.Atoi(vals["NewInternalPort"])
			lease, _ := strconv.Atoi(vals["NewLeaseDuration"])
			res.Mappings = append(res.Mappings, PortMapping{
				ExternalPort:   ep,
				Protocol:       vals["NewProtocol"],
				InternalPort:   ip,
				InternalClient: vals["NewInternalClient"],
				Description:    vals["NewPortDescription"],
				Enabled:        strings.EqualFold(vals["NewEnabled"], "1"),
				LeaseDuration:  lease,
			})
		}
		break
	}
	if !res.Found {
		res.Error = "发现了 SSDP 设备，但未找到 IGD WANIPConnection/WANPPPConnection 服务"
	}
	return res
}
