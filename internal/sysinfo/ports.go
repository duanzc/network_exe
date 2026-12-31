package sysinfo

import (
	"encoding/binary"
	"math/bits"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"netprobe/internal/winapi"
)

// LocalPort is one local TCP/UDP endpoint with owning process.
type LocalPort struct {
	Proto      string `json:"proto"`
	LocalIP    string `json:"localIp"`
	LocalPort  int    `json:"localPort"`
	RemoteIP   string `json:"remoteIp,omitempty"`
	RemotePort int    `json:"remotePort,omitempty"`
	State      string `json:"state"`
	PID        uint32 `json:"pid"`
	Process    string `json:"process"`
}

var tcpStates = map[uint32]string{
	1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
	6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK",
	11: "TIME_WAIT", 12: "DELETE_TCB",
}

func leIP(v uint32) string {
	b := make(net.IP, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b.String()
}

func portOf(v uint32) int {
	return int(bits.ReverseBytes16(uint16(v & 0xffff)))
}

// GetLocalPorts lists all IPv4 TCP/UDP endpoints with process names.
func GetLocalPorts() ([]LocalPort, error) {
	out := []LocalPort{}
	snap := processNameSnapshot()
	procCache := map[uint32]string{}
	procName := func(pid uint32) string {
		if n, ok := procCache[pid]; ok {
			return n
		}
		n := snap[pid]
		if n == "" {
			n = processName(pid)
		}
		procCache[pid] = n
		return n
	}
	if rows, err := winapi.GetTcpTable(); err == nil {
		for _, r := range rows {
			lp := LocalPort{
				Proto:     "TCP",
				LocalIP:   leIP(r.LocalAddr),
				LocalPort: portOf(r.LocalPort),
				State:     tcpStates[r.State],
				PID:       r.PID,
				Process:   procName(r.PID),
			}
			if r.RemoteAddr != 0 || r.RemotePort != 0 {
				lp.RemoteIP = leIP(r.RemoteAddr)
				lp.RemotePort = portOf(r.RemotePort)
				if lp.RemoteIP == "0.0.0.0" {
					lp.RemoteIP = ""
				}
			}
			if lp.State == "" {
				lp.State = "UNKNOWN"
			}
			out = append(out, lp)
		}
	}
	if rows, err := winapi.GetUdpTable(); err == nil {
		for _, r := range rows {
			out = append(out, LocalPort{
				Proto:     "UDP",
				LocalIP:   leIP(r.LocalAddr),
				LocalPort: portOf(r.LocalPort),
				State:     "LISTEN",
				PID:       r.PID,
				Process:   procName(r.PID),
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := out[i].State == "LISTEN", out[j].State == "LISTEN"
		if li != lj {
			return li
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		if out[i].LocalPort != out[j].LocalPort {
			return out[i].LocalPort < out[j].LocalPort
		}
		return out[i].LocalIP < out[j].LocalIP
	})
	return out, nil
}

var (
	modKernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procCreateToolhelp = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32First = modKernel32.NewProc("Process32FirstW")
	procProcess32Next  = modKernel32.NewProc("Process32NextW")
)

type processEntry32 struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [windows.MAX_PATH]uint16
}

// processNameSnapshot builds pid -> exe name via Toolhelp32 (works for system PIDs too).
func processNameSnapshot() map[uint32]string {
	out := map[uint32]string{}
	const th32csSnapProcess = 0x00000002
	h, _, _ := procCreateToolhelp.Call(th32csSnapProcess, 0)
	if h == 0 || h == uintptr(windows.InvalidHandle) {
		return out
	}
	defer windows.CloseHandle(windows.Handle(h))
	var pe processEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	r, _, _ := procProcess32First.Call(h, uintptr(unsafe.Pointer(&pe)))
	for r != 0 {
		out[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
		r, _, _ = procProcess32Next.Call(h, uintptr(unsafe.Pointer(&pe)))
	}
	return out
}

func processName(pid uint32) string {
	if pid == 0 {
		return "System Idle Process"
	}
	if pid == 4 {
		return "System"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 520)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:n]))
}

var _ = strings.TrimSpace
