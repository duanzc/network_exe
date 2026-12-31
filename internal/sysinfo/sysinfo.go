package sysinfo

import (
	"net"
	"os"
	"sort"
	"strings"

	"netprobe/internal/winapi"
)

// IPInfo describes one IPv4 address on an adapter.
type IPInfo struct {
	IP     string `json:"ip"`
	Mask   string `json:"mask"`
	Prefix int    `json:"prefix"`
	CIDR   string `json:"cidr"` // network CIDR, e.g. 192.168.1.0/24
}

// AdapterInfo describes one network interface.
type AdapterInfo struct {
	Index     int      `json:"index"`
	Name      string   `json:"name"`
	Desc      string   `json:"desc"`     // driver description, e.g. "Intel(R) Wi-Fi 6 AX101"
	Type      string   `json:"type"`     // 以太网 / Wi-Fi / 虚拟网卡 / 隧道/VPN / ...
	LinkMbps  float64  `json:"linkMbps"` // negotiated link speed in Mbps (0 = unknown)
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
	IPv4      []IPInfo `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
	Gateways  []string `json:"gateways"`
	DNS       []string `json:"dns"` // DNS servers configured on this adapter
	IsDefault bool     `json:"isDefault"`
}

// SysInfo is the local host network snapshot.
type SysInfo struct {
	Hostname     string        `json:"hostname"`
	Domain       string        `json:"domain"`
	IsAdmin      bool          `json:"isAdmin"`
	Adapters     []AdapterInfo `json:"adapters"`
	Gateway      string        `json:"gateway"`
	Gateways     []string      `json:"gateways"`
	DNS          []string      `json:"dns"`
	PrimaryIP    string        `json:"primaryIp"`
	PrimaryIface string        `json:"primaryIface"`
	PrimaryCIDR  string        `json:"primaryCidr"`
	PrimaryAddr  string        `json:"primaryAddr"`
	PrimaryMAC   string        `json:"primaryMac"`
	LocalSubnets []string      `json:"localSubnets"`
}

func isAPIPA(ip string) bool {
	return strings.HasPrefix(ip, "169.254.")
}

// Get collects adapter, route and DNS information.
func Get() SysInfo {
	var out SysInfo
	out.Hostname, _ = os.Hostname()
	out.IsAdmin = winapi.IsAdmin()
	out.Adapters = []AdapterInfo{}
	out.Gateways = []string{}
	out.DNS = []string{}
	out.LocalSubnets = []string{}

	routes, _ := winapi.GetRoutes()
	details := map[int]winapi.AdapterNetDetail{}
	for _, d := range winapi.GetAdapterNetDetails() {
		details[d.IfIndex] = d
	}
	type defRoute struct {
		ifIndex uint32
		gw      string
		metric  uint32
	}
	var defs []defRoute
	seenGW := map[string]bool{}
	for _, r := range routes {
		if r.Dest.Equal(net.IPv4zero) && r.Mask.Equal(net.IPv4zero) {
			gw := r.NextHop.String()
			if gw == "0.0.0.0" || gw == "<nil>" {
				continue
			}
			defs = append(defs, defRoute{r.IfIndex, gw, r.Metric})
			if !seenGW[gw] {
				seenGW[gw] = true
				out.Gateways = append(out.Gateways, gw)
			}
		}
	}
	sort.SliceStable(defs, func(i, j int) bool { return defs[i].metric < defs[j].metric })
	gwByIf := map[uint32]string{}
	for _, d := range defs {
		if _, ok := gwByIf[d.ifIndex]; !ok {
			gwByIf[d.ifIndex] = d.gw
		}
	}

	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		a := AdapterInfo{
			Index:    ifc.Index,
			Name:     ifc.Name,
			MTU:      ifc.MTU,
			Up:       ifc.Flags&net.FlagUp != 0,
			Loopback: ifc.Flags&net.FlagLoopback != 0,
			IPv4:     []IPInfo{},
			IPv6:     []string{},
			Gateways: []string{},
			DNS:      []string{},
		}
		if d, ok := details[ifc.Index]; ok {
			a.Desc = d.Description
			a.Type = winapi.AdapterTypeLabel(d.IfType)
			a.LinkMbps = d.LinkMbps
			if len(d.DNS) > 0 {
				a.DNS = append(a.DNS, d.DNS...)
			}
			if len(d.Gateways) > 0 {
				a.Gateways = append(a.Gateways, d.Gateways...)
			}
		}
		if a.Type == "" {
			if a.Loopback {
				a.Type = "回环"
			} else {
				a.Type = "未知"
			}
		}
		if len(ifc.HardwareAddr) > 0 {
			a.MAC = strings.ToUpper(ifc.HardwareAddr.String())
		}
		if gw, ok := gwByIf[uint32(ifc.Index)]; ok {
			// 路由表的默认网关优先，去重后放在最前
			gws := []string{gw}
			for _, g := range a.Gateways {
				if g != gw {
					gws = append(gws, g)
				}
			}
			a.Gateways = gws
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			ipnet, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				ones, _ := ipnet.Mask.Size()
				netIP := ip4.Mask(ipnet.Mask)
				cidr := (&net.IPNet{IP: netIP, Mask: ipnet.Mask}).String()
				a.IPv4 = append(a.IPv4, IPInfo{
					IP:     ip4.String(),
					Mask:   net.IP(ipnet.Mask).String(),
					Prefix: ones,
					CIDR:   cidr,
				})
			} else if ipnet.IP.IsGlobalUnicast() && !ipnet.IP.IsLinkLocalUnicast() {
				a.IPv6 = append(a.IPv6, ipnet.IP.String())
			}
		}
		out.Adapters = append(out.Adapters, a)
	}

	// choose primary adapter
	primaryIdx := -1
	for i, a := range out.Adapters {
		if a.Up && !a.Loopback && len(a.IPv4) > 0 && len(a.Gateways) > 0 && !isAPIPA(a.IPv4[0].IP) {
			primaryIdx = i
			break
		}
	}
	if primaryIdx < 0 {
		for i, a := range out.Adapters {
			if a.Up && !a.Loopback && len(a.IPv4) > 0 && !isAPIPA(a.IPv4[0].IP) {
				primaryIdx = i
				break
			}
		}
	}
	if primaryIdx < 0 {
		for i, a := range out.Adapters {
			if a.Up && !a.Loopback && len(a.IPv4) > 0 {
				primaryIdx = i
				break
			}
		}
	}
	if primaryIdx >= 0 {
		a := &out.Adapters[primaryIdx]
		a.IsDefault = true
		v := a.IPv4[0]
		out.PrimaryIface = a.Name
		out.PrimaryIP = v.IP
		out.PrimaryCIDR = v.CIDR
		out.PrimaryAddr = v.IP + "/" + itoa(v.Prefix)
		out.PrimaryMAC = a.MAC
		if len(a.Gateways) > 0 {
			out.Gateway = a.Gateways[0]
		}
	}
	if out.Gateway == "" && len(out.Gateways) > 0 {
		out.Gateway = out.Gateways[0]
	}

	for _, a := range out.Adapters {
		if a.Up && !a.Loopback {
			for _, v := range a.IPv4 {
				if v.CIDR != "" && !contains(out.LocalSubnets, v.CIDR) {
					out.LocalSubnets = append(out.LocalSubnets, v.CIDR)
				}
			}
		}
	}

	if np, err := winapi.GetNetworkParams(); err == nil {
		out.DNS = np.DNS
		out.Domain = np.Domain
	}
	return out
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
