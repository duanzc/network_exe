package natinfo

import (
	"context"
	"testing"
	"time"
)

func TestHelpers(t *testing.T) {
	if !isPrivateIPv4("192.168.1.1") || !isPrivateIPv4("10.0.0.8") || !isPrivateIPv4("100.64.3.4") {
		t.Errorf("private detection wrong")
	}
	if isPrivateIPv4("223.5.5.5") || isPrivateIPv4("116.228.1.1") {
		t.Errorf("public flagged as private")
	}
	if got := resolveControlURL("http://192.168.1.1:1900/", "http://192.168.1.1:1900/desc.xml", "/ctl/IPConn"); got != "http://192.168.1.1:1900/ctl/IPConn" {
		t.Errorf("resolveControlURL = %q", got)
	}
	if got := resolveControlURL("", "http://192.168.1.1:5000/rootDesc.xml", "ctl/IPConn"); got != "http://192.168.1.1:5000/ctl/IPConn" {
		t.Errorf("resolveControlURL rel = %q", got)
	}
	// STUN 编码往返：XOR-MAPPED-ADDRESS 解析
	tx := stunTxID()
	req := buildStunBinding(tx, 0)
	if len(req) != 20 {
		t.Fatalf("binding len = %d", len(req))
	}
	resp := make([]byte, 20, 32)
	resp[0], resp[1] = 0x01, 0x01
	copy(resp[4:8], []byte{0x21, 0x12, 0xA4, 0x42})
	copy(resp[8:20], tx[:])
	// attr 0x0020 len 8: reserved(0) family(1) xport(2) xip(4)
	port := 54321
	ip := []byte{203, 0, 113, 7}
	xport := port ^ int(stunMagic>>16)
	xip := make([]byte, 4)
	magic := []byte{0x21, 0x12, 0xA4, 0x42}
	for i := range ip {
		xip[i] = ip[i] ^ magic[i]
	}
	attr := []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01, byte(xport >> 8), byte(xport), xip[0], xip[1], xip[2], xip[3]}
	resp = append(resp, attr...)
	resp[2], resp[3] = 0x00, byte(len(attr))
	gip, gport, err := parseStunResponse(resp, tx)
	if err != nil || gip != "203.0.113.7" || gport != 54321 {
		t.Fatalf("parse = %q:%d err=%v", gip, gport, err)
	}
}

// TestLiveRunNatCheck 运行完整检测（依赖外网；仅用于本机人工验证，不作为稳定断言）。
func TestLiveRunNatCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var stages []string
	r := Run(ctx, func(p Progress) { stages = append(stages, p.Stage+":"+p.State) })
	t.Logf("elapsed=%dms stages=%v", r.ElapsedMs, stages)
	t.Logf("local: ip=%s iface=%s type=%s tun=%v(%v) proxy=%v(%s) env=%s", r.Local.PrimaryIP, r.Local.PrimaryIface, r.Local.PrimaryType, r.Local.TunDetected, r.Local.TunNames, r.Local.ProxyEnabled, r.Local.ProxyServer, r.Local.EnvProxy)
	t.Logf("public: %+v", r.Public)
	t.Logf("stun: nat=%s(%s) mapped=%s:%d local=%s:%d changeIP=%v changePort=%v note=%s", r.Stun.NatType, r.Stun.NatLabel, r.Stun.MappedIP, r.Stun.MappedPort, r.Stun.LocalIP, r.Stun.LocalPort, r.Stun.ChangeIP, r.Stun.ChangePort, r.Stun.Note)
	for _, s := range r.Stun.Servers {
		t.Logf("  stun server %s ok=%v %s:%d rtt=%.1f err=%s", s.Server, s.OK, s.MappedIP, s.MappedPort, s.RTTms, s.Error)
	}
	t.Logf("upnp: found=%v igd=%q model=%q wanip=%q count=%d mappings=%v err=%s", r.UPnP.Found, r.UPnP.IGD, r.UPnP.Model, r.UPnP.WANIP, r.UPnP.MappingCount, r.UPnP.Mappings, r.UPnP.Error)
	t.Logf("level=%s conclusion=%s", r.Level, r.Conclusion)
	for _, f := range r.Findings {
		t.Logf("  [%s] %s: %s", f.Level, f.Title, f.Detail)
	}
	for _, s := range r.Suggestions {
		t.Logf("  -> %s", s)
	}
	if r.Conclusion == "" || len(r.Findings) == 0 {
		t.Errorf("diagnose produced empty output")
	}
}
