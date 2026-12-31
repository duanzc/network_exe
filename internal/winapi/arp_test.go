//go:build windows

package winapi

import (
	"net"
	"testing"
)

func TestARPTable(t *testing.T) {
	entries, err := GetARPTable()
	if err != nil {
		t.Fatalf("GetARPTable: %v", err)
	}
	t.Logf("arp entries: %d", len(entries))
	for i, e := range entries {
		if i < 20 {
			t.Logf("  if=%d ip=%-15s mac=%-17s type=%d(%s)", e.IfIndex, e.IP, e.MAC, e.Type, e.State)
		}
	}
	if len(entries) == 0 {
		t.Fatal("empty ARP table")
	}
	for _, e := range entries {
		if net.ParseIP(e.IP) == nil {
			t.Fatalf("bad ip %q", e.IP)
		}
		if e.MAC == "" || len(e.MAC) != 17 {
			t.Fatalf("bad mac %q for %s", e.MAC, e.IP)
		}
	}
}

func TestIcmpDF(t *testing.T) {
	// find a default gateway to probe (local link, replies to ICMP usually)
	routes, _ := GetRoutes()
	var gw net.IP
	for _, r := range routes {
		if r.Dest.Equal(net.IPv4zero) && r.Mask.Equal(net.IPv4zero) && r.NextHop.String() != "0.0.0.0" {
			gw = r.NextHop
			if gw.String() == "192.168.1.1" {
				break
			}
		}
	}
	if gw == nil {
		t.Skip("no default gateway")
	}
	t.Logf("gateway %s", gw)
	for _, size := range []int{32, 1400, 1472, 1473, 2000} {
		payload := make([]byte, size)
		r := IcmpEchoEx(gw, payload, 0, 1200, IPFlagDF)
		t.Logf("payload=%d mtu=%d -> ok=%v status=%d errno=%d rtt=%.0f from=%v", size, size+28, r.OK, r.Status, r.Errno, r.RTTms, r.From)
	}
}
