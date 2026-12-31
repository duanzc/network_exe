//go:build windows

package winapi

import (
	"fmt"
	"net"
	"testing"
	"time"
	"unsafe"
)

func TestSizes(t *testing.T) {
	t.Logf("sizeof icmpEchoReply = %d (expect 40)", unsafe.Sizeof(icmpEchoReply{}))
	t.Logf("sizeof fixedInfo = %d", unsafe.Sizeof(FixedInfo{}))
	t.Logf("sizeof ipAddrString = %d", unsafe.Sizeof(IPAddrString{}))
	t.Logf("sizeof ipOptionInformation = %d", unsafe.Sizeof(ipOptionInformation{}))
	if unsafe.Sizeof(icmpEchoReply{}) != 40 {
		t.Fatalf("unexpected icmpEchoReply size")
	}
}

func TestIcmpLocalAndPublic(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "223.5.5.5"} {
		r := IcmpEcho(net.ParseIP(ip), []byte("hello-netprobe"), 0, 1500)
		t.Logf("ping %s -> ok=%v status=%d from=%v rtt=%.0fms ttl=%d errno=%d", ip, r.OK, r.Status, r.From, r.RTTms, r.TTL, r.Errno)
	}
}

func TestIcmpTTL(t *testing.T) {
	dst := net.ParseIP("223.5.5.5")
	for ttl := 1; ttl <= 12; ttl++ {
		r := IcmpEcho(dst, []byte("ttl-probe"), ttl, 1500)
		t.Logf("ttl=%2d ok=%v status=%d from=%v rtt=%.0fms ttlSeen=%d errno=%d", ttl, r.OK, r.Status, r.From, r.RTTms, r.TTL, r.Errno)
		if r.OK {
			break
		}
	}
}

func TestRoutesAndParams(t *testing.T) {
	routes, err := GetRoutes()
	t.Logf("routes err=%v count=%d", err, len(routes))
	for _, r := range routes {
		if r.Dest.Equal(net.IPv4zero) && r.Mask.Equal(net.IPv4zero) {
			t.Logf("DEFAULT route: gw=%v ifIndex=%d metric=%d", r.NextHop, r.IfIndex, r.Metric)
		}
	}
	// print first 5 routes
	for i, r := range routes {
		if i >= 5 {
			break
		}
		t.Logf("route: %v/%v via %v if=%d metric=%d", r.Dest, r.Mask, r.NextHop, r.IfIndex, r.Metric)
	}
	np, err := GetNetworkParams()
	t.Logf("netparams err=%v host=%q domain=%q dns=%v", err, np.HostName, np.Domain, np.DNS)
}

func TestARPGateway(t *testing.T) {
	routes, _ := GetRoutes()
	for _, r := range routes {
		if r.Dest.Equal(net.IPv4zero) && r.Mask.Equal(net.IPv4zero) {
			mac, err := SendARP(r.NextHop)
			t.Logf("SendARP gw %v -> mac=%v err=%v", r.NextHop, mac, err)
			return
		}
	}
}

func TestTCPTable(t *testing.T) {
	rows, err := GetTcpTable()
	t.Logf("tcp rows=%d err=%v", len(rows), err)
	listening := 0
	for _, r := range rows {
		if r.State == 2 {
			listening++
		}
	}
	t.Logf("listening=%d", listening)
	for i, r := range rows {
		if i >= 5 {
			break
		}
		port := (r.LocalPort & 0xff)<<8 | (r.LocalPort>>8)&0xff
		t.Logf("sample: state=%d port=%d pid=%d addr=%v", r.State, port, r.PID, ulongToIP(r.LocalAddr))
	}
	urows, uerr := GetUdpTable()
	t.Logf("udp rows=%d err=%v", len(urows), uerr)
	_ = fmt.Sprint(time.Now())
}
