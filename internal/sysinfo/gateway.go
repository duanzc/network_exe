package sysinfo

import (
	"math"
	"net"
	"sync"
	"time"

	"netprobe/internal/winapi"
)

// GatewayProbe is the reachability result of one adapter's default gateway.
type GatewayProbe struct {
	IfIndex int     `json:"ifIndex"`
	Name    string  `json:"name"`
	Subnet  string  `json:"subnet"`
	Gateway string  `json:"gateway"`
	OK      bool    `json:"ok"`
	RTTms   float64 `json:"rttMs"` // average of successful echoes; 0 means <1ms on Windows
	Sent    int     `json:"sent"`
	Recv    int     `json:"recv"`
	Error   string  `json:"error,omitempty"`
}

// ProbeGateways sends ICMP echo probes to the default gateway of every active
// adapter that has both an IPv4 address and a gateway (one goroutine per adapter).
// Used by the multi-NIC overview to check each subnet's local gateway independently.
func ProbeGateways(info SysInfo) []GatewayProbe {
	var targets []GatewayProbe
	for _, a := range info.Adapters {
		if !a.Up || a.Loopback || len(a.IPv4) == 0 || len(a.Gateways) == 0 {
			continue
		}
		targets = append(targets, GatewayProbe{
			IfIndex: a.Index,
			Name:    a.Name,
			Subnet:  a.IPv4[0].CIDR,
			Gateway: a.Gateways[0],
		})
	}
	out := make([]GatewayProbe, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t GatewayProbe) {
			defer wg.Done()
			out[i] = probeOneGateway(t)
		}(i, t)
	}
	wg.Wait()
	if out == nil {
		out = []GatewayProbe{}
	}
	return out
}

func probeOneGateway(p GatewayProbe) GatewayProbe {
	ip := net.ParseIP(p.Gateway)
	if ip == nil || ip.To4() == nil {
		p.Error = "网关地址无效"
		return p
	}
	var sum float64
	p.Sent = 3
	for i := 0; i < p.Sent; i++ {
		r := winapi.IcmpEcho(ip, nil, 0, 900)
		if r.OK {
			p.Recv++
			sum += r.RTTms
		}
		if i < p.Sent-1 {
			time.Sleep(70 * time.Millisecond)
		}
	}
	if p.Recv > 0 {
		p.OK = true
		p.RTTms = math.Round(sum/float64(p.Recv)*10) / 10
	} else {
		p.Error = "网关无应答（ICMP 超时 / 不可达，或网关禁 Ping）"
	}
	return p
}
