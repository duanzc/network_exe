package natinfo

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// StunServerResult is the binding result from one STUN server.
type StunServerResult struct {
	Server     string  `json:"server"`
	OK         bool    `json:"ok"`
	MappedIP   string  `json:"mappedIp,omitempty"`
	MappedPort int     `json:"mappedPort,omitempty"`
	LocalIP    string  `json:"localIp,omitempty"`
	LocalPort  int     `json:"localPort,omitempty"`
	RespFrom   string  `json:"respFrom,omitempty"`
	RTTms      float64 `json:"rttMs,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// StunSummary aggregates STUN probes into a NAT behaviour classification.
type StunSummary struct {
	Servers    []StunServerResult `json:"servers"`
	MappedIP   string             `json:"mappedIp"`
	MappedPort int                `json:"mappedPort"`
	LocalIP    string             `json:"localIp"`
	LocalPort  int                `json:"localPort"`
	NatType    string             `json:"natType"`  // none | full_cone | restricted | port_restricted | cone | symmetric | unknown
	NatLabel   string             `json:"natLabel"` // 中文类型
	Note       string             `json:"note"`
	PublicIPs  []string           `json:"publicIps"`
	ChangeIP   *bool              `json:"changeIp,omitempty"`   // 切换 IP+端口 测试是否收到应答
	ChangePort *bool              `json:"changePort,omitempty"` // 仅切换端口 测试是否收到应答
}

var stunServers = []string{
	"stun.miwifi.com:3478",
	"stun.qq.com:3478",
	"stun.chat.bilibili.com:3478",
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
}

const stunMagic uint32 = 0x2112A442

func stunTxID() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

func buildStunBinding(txID [12]byte, changeFlags uint32) []byte {
	msg := make([]byte, 20, 28)
	binary.BigEndian.PutUint16(msg[0:], 0x0001) // Binding Request
	binary.BigEndian.PutUint32(msg[4:], stunMagic)
	copy(msg[8:20], txID[:])
	if changeFlags != 0 {
		binary.BigEndian.PutUint16(msg[2:], 8)
		msg = append(msg, 0x00, 0x03, 0x00, 0x04) // CHANGE-REQUEST
		var v [4]byte
		binary.BigEndian.PutUint32(v[:], changeFlags)
		msg = append(msg, v[:]...)
	}
	return msg
}

// parseStunResponse extracts the mapped address from a Binding Success response.
func parseStunResponse(buf []byte, txID [12]byte) (ip string, port int, err error) {
	if len(buf) < 20 {
		return "", 0, fmt.Errorf("response too short")
	}
	typ := binary.BigEndian.Uint16(buf[0:2])
	if typ != 0x0101 {
		return "", 0, fmt.Errorf("unexpected stun type 0x%04x", typ)
	}
	if binary.BigEndian.Uint32(buf[4:8]) != stunMagic {
		return "", 0, fmt.Errorf("bad magic cookie")
	}
	for i := 0; i < 12; i++ {
		if buf[8+i] != txID[i] {
			return "", 0, fmt.Errorf("transaction id mismatch")
		}
	}
	off := 20
	for off+4 <= len(buf) {
		at := binary.BigEndian.Uint16(buf[off : off+2])
		al := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		off += 4
		if off+al > len(buf) {
			break
		}
		val := buf[off : off+al]
		off += (al + 3) &^ 3
		switch at {
		case 0x0020: // XOR-MAPPED-ADDRESS
			if len(val) < 8 {
				continue
			}
			p := int(binary.BigEndian.Uint16(val[2:4])) ^ int(stunMagic>>16)
			ipb := make([]byte, 4)
			var magic [4]byte
			binary.BigEndian.PutUint32(magic[:], stunMagic)
			for i := 0; i < 4; i++ {
				ipb[i] = val[4+i] ^ magic[i]
			}
			return net.IP(ipb).String(), p, nil
		case 0x0001: // MAPPED-ADDRESS (RFC 3489)
			if len(val) < 8 {
				continue
			}
			p := int(binary.BigEndian.Uint16(val[2:4]))
			return net.IP(val[4:8]).String(), p, nil
		}
	}
	return "", 0, fmt.Errorf("no mapped address attribute")
}

func stunQuery(server string, changeFlags uint32, timeout time.Duration) (mappedIP string, mappedPort int, localIP string, localPort int, respFrom *net.UDPAddr, rtt time.Duration, err error) {
	srv, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return "", 0, "", 0, nil, 0, err
	}
	localIP, _ = probeLocalOutbound(srv)
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return "", 0, "", 0, nil, 0, err
	}
	defer conn.Close()
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localPort = la.Port
	}
	txID := stunTxID()
	req := buildStunBinding(txID, changeFlags)
	start := time.Now()
	if _, err = conn.WriteToUDP(req, srv); err != nil {
		return "", 0, localIP, localPort, nil, 0, err
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 1500)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, from, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			return "", 0, localIP, localPort, nil, 0, rerr
		}
		ip, port, perr := parseStunResponse(buf[:n], txID)
		if perr != nil {
			if time.Now().After(deadline) {
				return "", 0, localIP, localPort, nil, 0, perr
			}
			continue
		}
		return ip, port, localIP, localPort, from, time.Since(start), nil
	}
}

func isPrivateIPv4(s string) bool {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return false
	}
	switch {
	case ip[0] == 10:
		return true
	case ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31:
		return true
	case ip[0] == 192 && ip[1] == 168:
		return true
	case ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127:
		return true
	case ip[0] == 169 && ip[1] == 254:
		return true
	case ip[0] == 127:
		return true
	}
	return false
}

// runStun probes the STUN server list and classifies NAT behaviour.
func runStun() StunSummary {
	sum := StunSummary{Servers: []StunServerResult{}, PublicIPs: []string{}, NatType: "unknown", NatLabel: "未知"}
	type mapped struct {
		ip   string
		port int
	}
	seen := map[string]bool{}
	var mappedList []mapped
	timeout := 1500 * time.Millisecond
	for i, server := range stunServers {
		if i >= 4 {
			break
		}
		ip, port, lip, lport, from, rtt, err := stunQuery(server, 0, timeout)
		r := StunServerResult{Server: server, LocalIP: lip, LocalPort: lport}
		if err != nil {
			r.Error = stunErrText(err)
			sum.Servers = append(sum.Servers, r)
			continue
		}
		r.OK, r.MappedIP, r.MappedPort = true, ip, port
		r.RTTms = float64(rtt.Microseconds()) / 1000
		if from != nil {
			r.RespFrom = from.String()
		}
		sum.Servers = append(sum.Servers, r)
		key := ip + ":" + strconv.Itoa(port)
		if !seen[key] {
			seen[key] = true
			mappedList = append(mappedList, mapped{ip, port})
		}
		if !seen["ip:"+ip] {
			seen["ip:"+ip] = true
			sum.PublicIPs = append(sum.PublicIPs, ip)
		}
		if sum.MappedIP == "" {
			sum.MappedIP, sum.MappedPort, sum.LocalIP, sum.LocalPort = ip, port, lip, lport
		}
	}
	if sum.MappedIP == "" {
		sum.Note = "STUN 服务器均无响应（UDP 可能被防火墙、代理或网络策略阻断），无法判断 NAT 类型"
		return sum
	}
	// 无 NAT：本机出口 IP 与映射公网 IP 相同，且端口未改变
	if sum.LocalIP == sum.MappedIP && !isPrivateIPv4(sum.MappedIP) && sum.LocalPort == sum.MappedPort {
		sum.NatType, sum.NatLabel = "none", "无 NAT（公网直连）"
		sum.Note = "本机出口地址即公网地址，端口未经过转换"
		return sum
	}
	// 多服务器映射不一致 → 对称 NAT（端点相关映射）
	if len(mappedList) >= 2 {
		sum.NatType, sum.NatLabel = "symmetric", "对称 NAT（Symmetric）"
		sum.Note = fmt.Sprintf("不同 STUN 服务器看到的映射地址不同（%d 个不同映射），P2P 直连 / 端口打洞困难", len(mappedList))
		return sum
	}
	// RFC 3489 切换测试
	primary := sum.Servers[0].Server
	for _, s := range sum.Servers {
		if s.OK {
			primary = s.Server
			break
		}
	}
	switchTimeout := 1300 * time.Millisecond
	_, _, _, _, fromIP, _, errIP := stunQuery(primary, 0x06, switchTimeout) // 切换 IP 与端口
	changeIP := errIP == nil && fromIP != nil
	sum.ChangeIP = &changeIP
	if changeIP {
		sum.NatType, sum.NatLabel = "full_cone", "全锥形 NAT（Full Cone）"
		sum.Note = "映射地址固定，且任意外部主机均可主动发包到达映射端口"
		return sum
	}
	_, _, _, _, _, _, errPort := stunQuery(primary, 0x02, switchTimeout) // 仅切换端口
	changePort := errPort == nil
	sum.ChangePort = &changePort
	if changePort {
		sum.NatType, sum.NatLabel = "restricted", "地址受限锥形 NAT（Address Restricted）"
		sum.Note = "映射地址固定，仅已通信过的外部 IP 可入站（端口不限）"
		return sum
	}
	okCount := 0
	for _, s := range sum.Servers {
		if s.OK {
			okCount++
		}
	}
	if okCount >= 2 {
		sum.NatType, sum.NatLabel = "port_restricted", "端口受限锥形 NAT（Port Restricted）"
		sum.Note = "多台 STUN 服务器看到的映射一致，但切换来源测试均未收到应答（可能为端口受限锥形 NAT，或服务器不支持 RFC3489 切换请求）"
		return sum
	}
	sum.NatType, sum.NatLabel = "cone", "锥形 NAT（受限型）"
	sum.Note = "仅 1 台 STUN 服务器响应，且服务器未通过切换测试，类型为推测值"
	return sum
}

func stunErrText(err error) string {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "超时"
	}
	s := err.Error()
	if strings.Contains(s, "refused") {
		return "连接被拒绝"
	}
	return s
}
