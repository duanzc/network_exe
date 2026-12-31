//go:build windows

package winapi

import (
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetIpNetTable = modIphlpapi.NewProc("GetIpNetTable")

// mibIpNetRow mirrors MIB_IPNETROW (IPv4, fixed 24-byte layout).
type mibIpNetRow struct {
	Index       uint32
	PhysAddrLen uint32
	PhysAddr    [8]byte
	Addr        uint32
	Type        uint32
}

// ARPEntry is one row of the IPv4 ARP table (MIB_IPNETROW).
type ARPEntry struct {
	IP      string
	MAC     string
	IfIndex uint32
	Type    uint32 // 3 = dynamic, 4 = static, 2 = invalid
	State   string
}

// GetARPTable returns the system IPv4 ARP (neighbor) table via GetIpNetTable.
func GetARPTable() ([]ARPEntry, error) {
	var size uint32
	procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		return nil, nil
	}
	for i := 0; i < 4; i++ {
		buf := make([]byte, size+16)
		sz := uint32(len(buf))
		ret, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)), 0)
		if ret == 122 { // ERROR_INSUFFICIENT_BUFFER
			size = sz + 64
			continue
		}
		if ret != 0 {
			return nil, syscall.Errno(ret)
		}
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		if n == 0 {
			return nil, nil
		}
		rows := unsafe.Slice((*mibIpNetRow)(unsafe.Pointer(&buf[4])), int(n))
		out := make([]ARPEntry, 0, n)
		for _, r := range rows {
			// dwAddr holds the IPv4 address in network byte order in memory.
			ip := make(net.IP, 4)
			binary.LittleEndian.PutUint32(ip, r.Addr)
			l := r.PhysAddrLen
			if l > 8 {
				l = 8
			}
			if r.Type == 2 || l == 0 {
				continue // invalid / incomplete entry
			}
			var mac string
			allZero := true
			if l > 0 {
				parts := make([]string, 0, l)
				for j := uint32(0); j < l; j++ {
					if r.PhysAddr[j] != 0 {
						allZero = false
					}
					parts = append(parts, hexByte(r.PhysAddr[j]))
				}
				mac = strings.Join(parts, ":")
			}
			if allZero {
				continue
			}
			st := "未知"
			switch r.Type {
			case 3:
				st = "动态"
			case 4:
				st = "静态"
			}
			out = append(out, ARPEntry{IP: ip.String(), MAC: mac, IfIndex: r.Index, Type: r.Type, State: st})
		}
		return out, nil
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

const hexDigits = "0123456789ABCDEF"

func hexByte(b byte) string {
	return string([]byte{hexDigits[b>>4], hexDigits[b&0x0f]})
}
