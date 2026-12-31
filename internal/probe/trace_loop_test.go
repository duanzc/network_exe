package probe

import "testing"

func TestFindTraceLoop(t *testing.T) {
	hops := []TraceHop{{Hop: 1, IP: "192.168.1.1"}, {Hop: 2, IP: "10.0.0.1"}, {Hop: 3, IP: "10.0.0.2"}, {Hop: 4, IP: "10.0.0.1"}}
	found, first, repeat, ip := findTraceLoop(hops)
	if !found || first != 2 || repeat != 4 || ip != "10.0.0.1" {
		t.Fatalf("unexpected loop result: %v %d %d %s", found, first, repeat, ip)
	}
	if found, _, _, _ := findTraceLoop([]TraceHop{{Hop: 1, IP: "192.168.1.1"}, {Hop: 2, IP: ""}, {Hop: 3, IP: "10.0.0.1"}}); found {
		t.Fatal("no loop expected")
	}
}

func TestAnalyzeTraceLoop(t *testing.T) {
	sum := TraceSummary{Hops: []TraceHop{
		{Hop: 1, IP: "192.168.1.1"},
		{Hop: 2, IP: "10.1.0.1"},
		{Hop: 3, IP: "10.1.0.2"},
		{Hop: 4, IP: "10.1.0.1"},
	}}
	if !analyzeTraceLoop(&sum) {
		t.Fatal("loop not detected")
	}
	if !sum.Loop || len(sum.LoopHops) != 2 || sum.LoopHops[0] != 2 || sum.LoopHops[1] != 4 {
		t.Fatalf("bad loop meta: %+v", sum)
	}
	if sum.Hops[0].InLoop || !sum.Hops[1].InLoop || !sum.Hops[2].InLoop || !sum.Hops[3].InLoop {
		t.Fatalf("bad InLoop marks: %+v", sum.Hops)
	}
	if len(sum.LoopPath) != 3 || sum.LoopPath[0] != "10.1.0.1" || sum.LoopPath[2] != "10.1.0.1" {
		t.Fatalf("bad loop path: %v", sum.LoopPath)
	}
	if sum.LoopNote == "" {
		t.Fatal("empty loop note")
	}
}
