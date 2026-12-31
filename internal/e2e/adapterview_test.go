package e2e

import (
	"testing"

	"netprobe/internal/sysinfo"
)

// TestAdapterView checks the per-adapter details powering the v1.5 multi-NIC view:
// type/speed/DNS from GetAdaptersAddresses and per-adapter gateway reachability.
func TestAdapterView(t *testing.T) {
	info := sysinfo.Get()
	active := 0
	for _, a := range info.Adapters {
		t.Logf("adapter #%d %-16q type=%s link=%.0fMbps dns=%v gw=%v desc=%q", a.Index, a.Name, a.Type, a.LinkMbps, a.DNS, a.Gateways, a.Desc)
		if a.Type == "" {
			t.Errorf("adapter %q has empty Type", a.Name)
		}
		if a.DNS == nil {
			t.Errorf("adapter %q DNS slice is nil (want empty slice, not null)", a.Name)
		}
		if a.Up && !a.Loopback && len(a.IPv4) > 0 {
			active++
			if a.LinkMbps < 0 {
				t.Errorf("active adapter %q has negative link speed %.0f", a.Name, a.LinkMbps)
			}
			if a.LinkMbps == 0 {
				t.Logf("note: active adapter %q reports unknown link speed", a.Name)
			}
			if len(a.Gateways) == 0 {
				t.Logf("note: active adapter %q has no default gateway (isolated segment)", a.Name)
			}
		}
	}
	if active == 0 {
		t.Skip("no active IPv4 adapter on this machine")
	}

	probes := sysinfo.ProbeGateways(info)
	t.Logf("probes: %d", len(probes))
	for _, p := range probes {
		t.Logf("  if#%d %q gw=%s subnet=%s ok=%v rtt=%.1fms recv=%d/%d err=%q", p.IfIndex, p.Name, p.Gateway, p.Subnet, p.OK, p.RTTms, p.Recv, p.Sent, p.Error)
		if p.Sent != 3 {
			t.Errorf("gateway probe sent=%d want 3", p.Sent)
		}
		if p.OK && p.Recv == 0 {
			t.Errorf("gateway %s marked OK with zero replies", p.Gateway)
		}
		if !p.OK && p.Error == "" {
			t.Errorf("gateway %s failed without error message", p.Gateway)
		}
	}
	// 每个带网关的已启用网卡都应出现在探测结果里
	withGw := 0
	for _, a := range info.Adapters {
		if a.Up && !a.Loopback && len(a.IPv4) > 0 && len(a.Gateways) > 0 {
			withGw++
		}
	}
	if len(probes) != withGw {
		t.Errorf("probes=%d want %d (one per active adapter with gateway)", len(probes), withGw)
	}
}
