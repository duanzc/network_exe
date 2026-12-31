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

// stunSingle sends one Binding request (optionally with CHANGE-REQUEST flags)
// over the shared socket and waits for the matching response.
func stunSingle(conn *net.UDPConn, srv *net.UDPAddr, flags uint32, timeout time.Duration) (respFrom *net.UDPAddr, err error) {
	tx := stunTxID()
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.WriteToUDP(buildStunBinding(tx, flags), srv); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, from, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			return nil, rerr
		}
		if _, _, perr := parseStunResponse(buf[:n], tx); perr == nil {
			return from, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no matching response")
		}
	}
}

// runStun probes the STUN server list and classifies NAT behaviour.
//
// All four servers are queried in parallel over the SAME local UDP socket:
// keeping the local port identical is what makes cross-server mapping
// comparison meaningful (a different external port per server would otherwise
// look like endpoint-dependent mapping and misclassify ordinary cone NATs as
// symmetric).
func runStun() StunSummary {
	sum := StunSummary{Servers: []StunServerResult{}, PublicIPs: []string{}, NatType: "unknown", NatLabel: "未知"}
	type mapped struct {
		ip   string
		port int
	}
	seen := map[string]bool{}
	var mappedList []mapped

	n := len(stunServers)
	if n > 4 {
		n = 4
	}
	results := make([]StunServerResult, n)
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		sum.Note = "无法创建本地 UDP 套接字：" + err.Error()
		return sum
	}
	defer conn.Close()
	localPort := 0
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la != nil {
		localPort = la.Port
	}
	type pendingProbe struct {
		idx    int
		tx     [12]byte
		sentAt time.Time
	}
	var pending []pendingProbe
	deadline := time.Now().Add(1500 * time.Millisecond)
	// 1) 向所有服务器同时发出 Binding 请求（同一本地端口）
	for i := 0; i < n; i++ {
		server := stunServers[i]
		results[i].Server = server
		results[i].LocalPort = localPort
		srv, rerr := net.ResolveUDPAddr("udp4", server)
		if rerr != nil {
			results[i].Error = stunErrText(rerr)
			continue
		}
		if lip, _ := probeLocalOutbound(srv); lip != "" {
			results[i].LocalIP = lip
		}
		tx := stunTxID()
		_ = conn.SetDeadline(deadline)
		if _, werr := conn.WriteToUDP(buildStunBinding(tx, 0), srv); werr != nil {
			results[i].Error = stunErrText(werr)
			continue
		}
		pending = append(pending, pendingProbe{idx: i, tx: tx, sentAt: time.Now()})
	}
	// 2) 单循环收包，按 transaction id 分发（并行请求、乱序应答都能对上）
	buf := make([]byte, 1500)
	for len(pending) > 0 {
		_ = conn.SetReadDeadline(deadline)
		nn, from, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			break
		}
		if nn < 20 {
			continue
		}
		var tx [12]byte
		copy(tx[:], buf[8:20])
		for pi := 0; pi < len(pending); pi++ {
			if pending[pi].tx != tx {
				continue
			}
			ip, port, perr := parseStunResponse(buf[:nn], tx)
			if perr != nil {
				continue
			}
			r := &results[pending[pi].idx]
			r.OK, r.MappedIP, r.MappedPort = true, ip, port
			r.RTTms = float64(time.Since(pending[pi].sentAt).Microseconds()) / 1000
			if from != nil {
				r.RespFrom = from.String()
			}
			pending = append(pending[:pi], pending[pi+1:]...)
			break
		}
	}
	for i := range results {
		if !results[i].OK && results[i].Error == "" {
			results[i].Error = "超时"
		}
	}

	for _, r := range results {
		if !r.OK {
			sum.Servers = append(sum.Servers, r)
			continue
		}
		sum.Servers = append(sum.Servers, r)
		key := r.MappedIP + ":" + strconv.Itoa(r.MappedPort)
		if !seen[key] {
			seen[key] = true
			mappedList = append(mappedList, mapped{ip: r.MappedIP, port: r.MappedPort})
		}
		if !seen["ip:"+r.MappedIP] {
			seen["ip:"+r.MappedIP] = true
			sum.PublicIPs = append(sum.PublicIPs, r.MappedIP)
		}
		if sum.MappedIP == "" {
			sum.MappedIP, sum.MappedPort, sum.LocalIP, sum.LocalPort = r.MappedIP, r.MappedPort, r.LocalIP, r.LocalPort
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
		sum.Note = fmt.Sprintf("同一本地端口向不同 STUN 服务器探测，映射结果不一致（%d 个不同映射），为端点相关映射，P2P 直连 / 端口打洞困难", len(mappedList))
		return sum
	}
	// RFC 3489 切换测试（使用同一本地端口，确保映射不变）
	var primarySrv *net.UDPAddr
	primary := ""
	for _, s := range sum.Servers {
		if s.OK {
			primary = s.Server
			break
		}
	}
	if primary != "" {
		primarySrv, _ = net.ResolveUDPAddr("udp4", primary)
	}
	if primarySrv != nil {
		switchTimeout := 1300 * time.Millisecond
		fromIP, errIP := stunSingle(conn, primarySrv, 0x06, switchTimeout) // 切换 IP 与端口
		changeIP := errIP == nil && fromIP != nil
		sum.ChangeIP = &changeIP
		if changeIP {
			sum.NatType, sum.NatLabel = "full_cone", "全锥形 NAT（Full Cone）"
			sum.Note = "同一本地端口经多服务器验证映射一致，且切换来源 IP+端口后仍收到应答：外部任意主机均可入站"
			return sum
		}
		_, errPort := stunSingle(conn, primarySrv, 0x02, switchTimeout) // 仅切换端口
		changePort := errPort == nil
		sum.ChangePort = &changePort
		if changePort {
			sum.NatType, sum.NatLabel = "restricted", "地址受限锥形 NAT（Address Restricted）"
			sum.Note = "映射地址固定，仅已通信过的外部 IP 可入站（端口不限）"
			return sum
		}
	}
	okCount := 0
	for _, s := range sum.Servers {
		if s.OK {
			okCount++
		}
	}
	if okCount >= 2 {
		sum.NatType, sum.NatLabel = "port_restricted", "端口受限锥形 NAT（Port Restricted）"
		sum.Note = "多台 STUN 服务器（同一本地端口）看到的映射一致，但切换来源测试均未收到应答（可能为端口受限锥形 NAT，或服务器不支持 RFC3489 切换请求）"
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
