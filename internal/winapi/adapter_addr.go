//go:build windows

package winapi

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AdapterNetDetail carries per-interface details that Go's net.Interfaces()
// does not expose: friendly description, link type, link speed and the
// interface's own DNS server list (from GetAdaptersAddresses).
type AdapterNetDetail struct {
	IfIndex      int
	FriendlyName string
	Description  string
	IfType       uint32
	OperStatus   uint32
	LinkMbps     float64
	DNS          []string
	Gateways     []string
}

const (
	gaaFlagIncludeGateways = 0x80
	ifTypeEthernet         = 6
	ifTypeIEEE80211        = 71
)

// GetAdapterNetDetails enumerates IPv4 adapters via GetAdaptersAddresses.
// It never requires administrator rights.
func GetAdapterNetDetails() []AdapterNetDetail {
	size := uint32(16384)
	var buf []byte
	var first *windows.IpAdapterAddresses
	for attempt := 0; attempt < 5; attempt++ {
		buf = make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, gaaFlagIncludeGateways, 0, first, &size)
		if err == nil {
			break
		}
		if err == syscall.ERROR_BUFFER_OVERFLOW || err == windows.ERROR_INSUFFICIENT_BUFFER {
			first = nil
			continue
		}
		return nil
	}
	if first == nil {
		return nil
	}
	var out []AdapterNetDetail
	seen := map[int]bool{}
	for a := first; a != nil; a = a.Next {
		idx := int(a.IfIndex)
		if idx <= 0 || seen[idx] {
			continue
		}
		seen[idx] = true
		d := AdapterNetDetail{
			IfIndex:      idx,
			FriendlyName: windows.UTF16PtrToString(a.FriendlyName),
			Description:  windows.UTF16PtrToString(a.Description),
			IfType:       a.IfType,
			OperStatus:   a.OperStatus,
			DNS:          []string{},
			Gateways:     []string{},
		}
		// 部分虚拟网卡 / 未连接的 Wi-Fi Direct 网卡会上报 UINT64_MAX 或荒谬的链路速率，统一视为“未知”
		if a.TransmitLinkSpeed > 0 && a.TransmitLinkSpeed <= 1e12 {
			d.LinkMbps = float64(a.TransmitLinkSpeed) / 1e6
		}
		dnsSeen := map[string]bool{}
		for p := a.FirstDnsServerAddress; p != nil; p = p.Next {
			ip := p.Address.IP()
			if ip == nil {
				continue
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			s := v4.String()
			if s == "0.0.0.0" || dnsSeen[s] {
				continue
			}
			dnsSeen[s] = true
			d.DNS = append(d.DNS, s)
		}
		gwSeen := map[string]bool{}
		for p := a.FirstGatewayAddress; p != nil; p = p.Next {
			ip := p.Address.IP()
			if ip == nil {
				continue
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			s := v4.String()
			if s == "0.0.0.0" || gwSeen[s] {
				continue
			}
			gwSeen[s] = true
			d.Gateways = append(d.Gateways, s)
		}
		out = append(out, d)
	}
	return out
}

// AdapterTypeLabel converts an IANA ifType value to a short Chinese label.
func AdapterTypeLabel(ifType uint32) string {
	switch ifType {
	case 0:
		return "未知"
	case 1:
		return "其他"
	case ifTypeEthernet:
		return "以太网"
	case ifTypeIEEE80211:
		return "Wi-Fi"
	case 24:
		return "回环"
	case 53:
		return "虚拟网卡"
	case 131:
		return "隧道/VPN"
	case 144:
		return "蜂窝/移动网络"
	default:
		return "其他网卡"
	}
}
