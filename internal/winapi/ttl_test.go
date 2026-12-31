//go:build windows

package winapi

import (
	"net"
	"testing"
)

func TestTTLExpireDetail(t *testing.T) {
	for _, target := range []string{"114.114.114.114", "8.8.8.8", "192.168.1.1"} {
		dst := net.ParseIP(target)
		for ttl := 1; ttl <= 6; ttl++ {
			r := IcmpEcho(dst, []byte("ttl-probe-123456"), ttl, 1200)
			t.Logf("[%s] ttl=%d ok=%v status=%d from=%v rtt=%.0f errno=%d", target, ttl, r.OK, r.Status, r.From, r.RTTms, r.Errno)
			if r.OK {
				break
			}
		}
	}
}

func TestARPLocal(t *testing.T) {
	for _, ip := range []string{"192.168.1.1", "192.168.1.35", "192.168.1.99"} {
		mac, err := SendARP(net.ParseIP(ip))
		t.Logf("SendARP %s -> %v err=%v", ip, mac, err)
	}
}
