//go:build windows

package winapi

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unsafe"
)

var procGetIfEntry2 = modIphlpapi.NewProc("GetIfEntry2")

// MIB_IF_ROW2 field offsets on 64-bit Windows (see ifmib.h).
// Kept as constants because the struct is large and only a handful of
// fields are needed; a byte buffer of mibIfRow2Size is always passed so the
// API can write the complete structure safely.
const (
	mibIfRow2Size        = 1352
	mibIfRow2BufferSize  = 1408
	offIfRowIndex        = 8
	offIfRowAlias        = 28
	offIfRowDescription  = 542
	offIfRowType         = 1132
	offIfRowOperStatus   = 1160
	offIfRowRecvLinkSpd  = 1200
	offIfRowInOctets     = 1208
	offIfRowInUcastPkts  = 1216
	offIfRowInNUcastPkts = 1224
	offIfRowInDiscards   = 1232
	offIfRowInErrors     = 1240
	offIfRowOutOctets    = 1280
	offIfRowOutUcastPkts = 1288
	offIfRowOutNUcast    = 1296
	offIfRowOutDiscards  = 1304
	offIfRowOutErrors    = 1312
)

// IF types / operational status values (ifmib.h).
const (
	IfTypeSoftwareLoopback = 24
	IfOperStatusUp         = 1
)

// IfEntry is a trimmed MIB_IF_ROW2 snapshot for one interface.
type IfEntry struct {
	Index        int
	Alias        string // friendly name, e.g. "WLAN"
	Description  string // driver description, e.g. "Intel(R) Wi-Fi 6 AX101"
	Type         uint32
	OperStatus   uint32
	RecvLinkMbps float64
	InOctets     uint64
	InUcastPkts  uint64
	InNUcastPkts uint64 // broadcast + multicast
	InDiscards   uint64
	InErrors     uint64
	OutOctets    uint64
	OutUcastPkts uint64
	OutNUcast    uint64
	OutDiscards  uint64
	OutErrors    uint64
}

func utf16At(buf []byte, off, maxChars int) string {
	end := off
	limit := off + maxChars*2
	if limit > len(buf) {
		limit = len(buf)
	}
	for end+1 < limit {
		if buf[end] == 0 && buf[end+1] == 0 {
			break
		}
		end += 2
	}
	n := (end - off) / 2
	if n <= 0 {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(buf[off+2*i:])
	}
	return string(utf16.Decode(u))
}

// GetIfEntries enumerates interfaces via GetIfEntry2 (no admin required) and
// returns their friendly name, description and 64-bit traffic counters.
func GetIfEntries() ([]IfEntry, error) {
	if err := procGetIfEntry2.Find(); err != nil {
		return nil, err
	}
	out := make([]IfEntry, 0, 16)
	buf := make([]byte, mibIfRow2BufferSize)
	for idx := 1; idx <= 512; idx++ {
		for i := range buf {
			buf[i] = 0
		}
		binary.LittleEndian.PutUint32(buf[offIfRowIndex:], uint32(idx))
		r1, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&buf[0])))
		if r1 != 0 {
			continue
		}
		e := IfEntry{
			Index:        idx,
			Alias:        utf16At(buf, offIfRowAlias, 257),
			Description:  utf16At(buf, offIfRowDescription, 257),
			Type:         binary.LittleEndian.Uint32(buf[offIfRowType:]),
			OperStatus:   binary.LittleEndian.Uint32(buf[offIfRowOperStatus:]),
			RecvLinkMbps: float64(binary.LittleEndian.Uint64(buf[offIfRowRecvLinkSpd:])) / 1e6,
			InOctets:     binary.LittleEndian.Uint64(buf[offIfRowInOctets:]),
			InUcastPkts:  binary.LittleEndian.Uint64(buf[offIfRowInUcastPkts:]),
			InNUcastPkts: binary.LittleEndian.Uint64(buf[offIfRowInNUcastPkts:]),
			InDiscards:   binary.LittleEndian.Uint64(buf[offIfRowInDiscards:]),
			InErrors:     binary.LittleEndian.Uint64(buf[offIfRowInErrors:]),
			OutOctets:    binary.LittleEndian.Uint64(buf[offIfRowOutOctets:]),
			OutUcastPkts: binary.LittleEndian.Uint64(buf[offIfRowOutUcastPkts:]),
			OutNUcast:    binary.LittleEndian.Uint64(buf[offIfRowOutNUcast:]),
			OutDiscards:  binary.LittleEndian.Uint64(buf[offIfRowOutDiscards:]),
			OutErrors:    binary.LittleEndian.Uint64(buf[offIfRowOutErrors:]),
		}
		if e.Alias == "" && e.Description == "" {
			continue
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, errors.New("未枚举到任何网络接口")
	}
	return out, nil
}
