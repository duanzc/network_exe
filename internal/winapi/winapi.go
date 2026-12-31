//go:build windows

package winapi

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile    = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle   = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho      = modIphlpapi.NewProc("IcmpSendEcho")
	procSendARP           = modIphlpapi.NewProc("SendARP")
	procGetIpForwardTable = modIphlpapi.NewProc("GetIpForwardTable")
	procGetNetworkParams  = modIphlpapi.NewProc("GetNetworkParams")
	procGetExtTcpTable    = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtUdpTable    = modIphlpapi.NewProc("GetExtendedUdpTable")
)

// ipOptionInformation mirrors IP_OPTION_INFORMATION.
type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// icmpEchoReply mirrors ICMP_ECHO_REPLY (64-bit layout).
type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

// ICMP status codes returned by IcmpSendEcho.
const (
	IPSuccess               = 0
	IPDestNetUnreachable    = 11002
	IPDestHostUnreachable   = 11003
	IPDestProtUnreachable   = 11004
	IPDestPortUnreachable   = 11005
	IPReqTimedOut           = 11010
	IPTTLExpiredTransit     = 11013
	IPTTLExpiredReassembly  = 11014
	IPPacketTooBig          = 11009
	IPGeneralFailure        = 11050
)

// IPFlagDF is the "Don't Fragment" flag of IP_OPTION_INFORMATION.Flags.
const IPFlagDF = 0x2

// EchoResult is the outcome of one ICMP echo probe.
type EchoResult struct {
	OK     bool
	Status uint32
	From   net.IP
	RTTms  float64
	TTL    int
	Errno  uint32 // GetLastError when no reply at all
}

func ulongToIP(v uint32) net.IP {
	b := make(net.IP, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// IcmpEcho sends one ICMP echo request to an IPv4 destination.
// ttl <= 0 means system default. Works without administrator rights.
func IcmpEcho(dst net.IP, payload []byte, ttl, timeoutMs int) EchoResult {
	return IcmpEchoEx(dst, payload, ttl, timeoutMs, 0)
}

// IcmpEchoEx is IcmpEcho with explicit IP option flags (e.g. IPFlagDF for path-MTU probing).
func IcmpEchoEx(dst net.IP, payload []byte, ttl, timeoutMs, flags int) EchoResult {
	ip4 := dst.To4()
	if ip4 == nil {
		return EchoResult{Errno: 87}
	}
	if timeoutMs <= 0 {
		timeoutMs = 1000
	}
	h, _, hErr := procIcmpCreateFile.Call()
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		errno, _ := hErr.(syscall.Errno)
		return EchoResult{Errno: uint32(errno)}
	}
	defer procIcmpCloseHandle.Call(h)

	var o ipOptionInformation
	var optPtr uintptr
	if ttl > 0 || flags != 0 {
		// IP_OPTION_INFORMATION.Ttl = 0 makes Windows send TTL 0 (immediately
		// expired), so fall back to a sane TTL whenever the options block is used.
		t := ttl
		if t <= 0 {
			t = 128
		}
		o.TTL = uint8(t)
		o.Flags = uint8(flags)
		optPtr = uintptr(unsafe.Pointer(&o))
	}

	if payload == nil {
		payload = []byte("netprobe")
	}
	replySize := int(unsafe.Sizeof(icmpEchoReply{})) + len(payload) + 64
	reply := make([]byte, replySize)

	ret, _, callErr := procIcmpSendEcho.Call(
		h,
		uintptr(binary.LittleEndian.Uint32(ip4)),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		optPtr,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(replySize),
		uintptr(timeoutMs),
	)
	if ret == 0 {
		errno, _ := callErr.(syscall.Errno)
		return EchoResult{Errno: uint32(errno)}
	}
	rep := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
	res := EchoResult{
		Status: rep.Status,
		OK:     rep.Status == IPSuccess,
		RTTms:  float64(rep.RoundTripTime),
		TTL:    int(rep.Options.TTL),
		From:   ulongToIP(rep.Address),
	}
	return res
}

// SendARP resolves the MAC address of an IPv4 host on the local link.
func SendARP(ip net.IP) (net.HardwareAddr, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, syscall.EINVAL
	}
	var mac [8]byte
	length := uint32(6)
	ret, _, _ := procSendARP.Call(
		uintptr(binary.LittleEndian.Uint32(ip4)),
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&length)),
	)
	if ret != 0 {
		return nil, syscall.Errno(ret)
	}
	if length < 6 {
		return nil, syscall.ERROR_NOT_FOUND
	}
	hw := make(net.HardwareAddr, 6)
	copy(hw, mac[:6])
	return hw, nil
}

// MibIpForwardRow mirrors MIB_IPFORWARDROW.
type MibIpForwardRow struct {
	Dest        uint32
	Mask        uint32
	Policy      uint32
	NextHop     uint32
	IfIndex     uint32
	Type        uint32
	Proto       uint32
	Age         uint32
	NextHopAS   uint32
	Metric1     uint32
	Metric2     uint32
	Metric3     uint32
	Metric4     uint32
	Metric5     uint32
}

// Route is a decoded IPv4 route entry.
type Route struct {
	Dest    net.IP
	Mask    net.IP
	NextHop net.IP
	IfIndex uint32
	Metric  uint32
}

// GetRoutes returns the IPv4 routing table.
func GetRoutes() ([]Route, error) {
	var size uint32
	procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		size = 4096
	}
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		ret, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
		if ret == 122 { // ERROR_INSUFFICIENT_BUFFER
			continue
		}
		if ret != 0 {
			return nil, syscall.Errno(ret)
		}
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		if n == 0 {
			return nil, nil
		}
		rows := unsafe.Slice((*MibIpForwardRow)(unsafe.Pointer(&buf[4])), int(n))
		out := make([]Route, 0, n)
		for _, r := range rows {
			out = append(out, Route{
				Dest:    ulongToIP(r.Dest),
				Mask:    ulongToIP(r.Mask),
				NextHop: ulongToIP(r.NextHop),
				IfIndex: r.IfIndex,
				Metric:  r.Metric1,
			})
		}
		return out, nil
	}
	return nil, syscall.Errno(122)
}

// IPAddrString mirrors IP_ADDR_STRING.
type IPAddrString struct {
	Next      *IPAddrString
	IpAddress [16]byte
	IpMask    [16]byte
	Context   uint32
}

// FixedInfo mirrors FIXED_INFO.
type FixedInfo struct {
	HostName         [132]byte
	DomainName       [132]byte
	CurrentDnsServer *IPAddrString
	DnsServerList    IPAddrString
	NodeType         uint32
	ScopeId          [260]byte
	EnableRouting    uint32
	EnableProxy      uint32
	EnableDns        uint32
}

// NetParams holds host + DNS info from GetNetworkParams.
type NetParams struct {
	HostName string
	Domain   string
	DNS      []string
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// GetNetworkParams returns the host name and the system DNS server list.
func GetNetworkParams() (NetParams, error) {
	var size uint32
	procGetNetworkParams.Call(0, uintptr(unsafe.Pointer(&size)))
	if size == 0 {
		size = 4096
	}
	if size < 1024 {
		size = 1024
	}
	buf := make([]byte, size+64)
	sz := uint32(len(buf))
	ret, _, _ := procGetNetworkParams.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if ret != 0 {
		return NetParams{}, syscall.Errno(ret)
	}
	fi := (*FixedInfo)(unsafe.Pointer(&buf[0]))
	out := NetParams{
		HostName: cstr(fi.HostName[:]),
		Domain:   cstr(fi.DomainName[:]),
	}
	seen := map[string]bool{}
	p := &fi.DnsServerList
	for i := 0; p != nil && i < 16; i++ {
		ip := cstr(p.IpAddress[:])
		if ip != "" && ip != "0.0.0.0" && !seen[ip] {
			seen[ip] = true
			out.DNS = append(out.DNS, ip)
		}
		p = p.Next
	}
	return out, nil
}

// RawTcpRow is a decoded MIB_TCPROW_OWNER_PID.
type RawTcpRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	PID        uint32
}

// RawUdpRow is a decoded MIB_UDPROW_OWNER_PID.
type RawUdpRow struct {
	LocalAddr uint32
	LocalPort uint32
	PID       uint32
}

// GetTcpTable returns all IPv4 TCP endpoints with owning PID.
func GetTcpTable() ([]RawTcpRow, error) {
	const afInet = 2
	const tcpTableOwnerPidAll = 5
	var size uint32
	procGetExtTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidAll, 0)
	if size == 0 {
		return nil, syscall.ERROR_NOT_FOUND
	}
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		ret, _, _ := procGetExtTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidAll, 0)
		if ret == 122 {
			continue
		}
		if ret != 0 {
			return nil, syscall.Errno(ret)
		}
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		rows := unsafe.Slice((*RawTcpRow)(unsafe.Pointer(&buf[4])), int(n))
		out := make([]RawTcpRow, 0, n)
		out = append(out, rows...)
		return out, nil
	}
	return nil, syscall.Errno(122)
}

// GetUdpTable returns all IPv4 UDP endpoints with owning PID.
func GetUdpTable() ([]RawUdpRow, error) {
	const afInet = 2
	const udpTableOwnerPid = 1
	var size uint32
	procGetExtUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPid, 0)
	if size == 0 {
		return nil, syscall.ERROR_NOT_FOUND
	}
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		ret, _, _ := procGetExtUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPid, 0)
		if ret == 122 {
			continue
		}
		if ret != 0 {
			return nil, syscall.Errno(ret)
		}
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		rows := unsafe.Slice((*RawUdpRow)(unsafe.Pointer(&buf[4])), int(n))
		out := make([]RawUdpRow, 0, n)
		out = append(out, rows...)
		return out, nil
	}
	return nil, syscall.Errno(122)
}

// IsAdmin reports whether the current process is elevated.
func IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
