package storm

import "testing"

func mkSample(taskID string, idx, total int, rates ...AdapterRate) Sample {
	return Sample{TaskID: taskID, Index: idx, Total: total, ElapsedMs: idx * 1000, Adapters: rates}
}

func TestRateVerdict(t *testing.T) {
	req := LoopRequest{WarnPps: 200, BadPps: 1000, PctWarn: 30}
	cases := []struct {
		name string
		r    AdapterRate
		want string
	}{
		{"quiet", AdapterRate{NonUniPps: 5, NonUniPct: 2}, "ok"},
		{"quiet high pct ignored", AdapterRate{NonUniPps: 3, NonUniPct: 90}, "ok"},
		{"warn by pps", AdapterRate{NonUniPps: 250, NonUniPct: 5}, "warn"},
		{"warn by pct", AdapterRate{NonUniPps: 40, NonUniPct: 35}, "warn"},
		{"pct below min pps", AdapterRate{NonUniPps: 19, NonUniPct: 80}, "ok"},
		{"bad", AdapterRate{NonUniPps: 1200, NonUniPct: 90}, "bad"},
	}
	for _, c := range cases {
		if got := rateVerdict(c.r, req); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestSummarizeOK(t *testing.T) {
	req := LoopRequest{TaskID: "t1", DurationSec: 5, IntervalMs: 1000, WarnPps: 200, BadPps: 1000, PctWarn: 30}
	targets := []targetInfo{{name: "WLAN", desc: "Intel", index: 9, link: 432}}
	var samples []Sample
	for i := 1; i <= 5; i++ {
		r := AdapterRate{Name: "WLAN", UniPps: 100, NonUniPps: 4, NonUniPct: 4, RxPps: 104, Verdict: rateVerdict(AdapterRate{NonUniPps: 4, NonUniPct: 4}, req)}
		samples = append(samples, mkSample("t1", i, 5, r))
	}
	s := summarize(samples, req, targets, false)
	if s.Verdict != "ok" || len(s.Adapters) != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	a := s.Adapters[0]
	if a.MaxNonUniPps != 4 || a.AvgNonUniPps != 4 || a.Samples != 5 || a.AvgUniPps != 100 || a.HighSamples != 0 {
		t.Fatalf("unexpected adapter summary: %+v", a)
	}
	if len(s.Advice) != 0 {
		t.Fatalf("ok verdict should not carry advice: %v", s.Advice)
	}
}

func TestSummarizeWarnAndBad(t *testing.T) {
	req := LoopRequest{TaskID: "t2", DurationSec: 6, IntervalMs: 1000, WarnPps: 200, BadPps: 1000, PctWarn: 30}
	targets := []targetInfo{{name: "WLAN", index: 9, link: 432}, {name: "以太网", index: 13}}
	var samples []Sample
	// WLAN: one spike only → not enough (need >= 2) → ok; 以太网: 3 samples at 1500 pps → bad
	seq := []float64{10, 500, 10, 10, 10, 10}
	for i, v := range seq {
		rw := AdapterRate{Name: "WLAN", NonUniPps: v, NonUniPct: 50}
		rw.Verdict = rateVerdict(rw, req)
		re := AdapterRate{Name: "以太网", NonUniPps: 0, NonUniPct: 0, Verdict: "ok"}
		if i >= 2 && i <= 4 {
			re = AdapterRate{Name: "以太网", NonUniPps: 1500, NonUniPct: 95}
			re.Verdict = rateVerdict(re, req)
		}
		samples = append(samples, mkSample("t2", i+1, len(seq), rw, re))
	}
	s := summarize(samples, req, targets, false)
	if s.Verdict != "bad" {
		t.Fatalf("want bad, got %s (%s)", s.Verdict, s.Conclusion)
	}
	if s.Adapters[0].Verdict != "ok" {
		t.Fatalf("single spike should not flag WLAN: %+v", s.Adapters[0])
	}
	if s.Adapters[1].Verdict != "bad" || s.Adapters[1].BadSamples != 3 || s.Adapters[1].MaxNonUniPps != 1500 {
		t.Fatalf("unexpected 以太网 summary: %+v", s.Adapters[1])
	}
	if len(s.Advice) == 0 {
		t.Fatal("bad verdict should carry advice")
	}
}

func TestSummarizeWarn(t *testing.T) {
	req := LoopRequest{TaskID: "t3", DurationSec: 4, IntervalMs: 1000, WarnPps: 200, BadPps: 1000, PctWarn: 30}
	targets := []targetInfo{{name: "WLAN", index: 9}}
	var samples []Sample
	for i := 1; i <= 4; i++ {
		r := AdapterRate{Name: "WLAN", NonUniPps: 320, NonUniPct: 12}
		r.Verdict = rateVerdict(r, req)
		samples = append(samples, mkSample("t3", i, 4, r))
	}
	s := summarize(samples, req, targets, false)
	if s.Verdict != "warn" || s.Adapters[0].HighSamples != 4 || s.Adapters[0].BadSamples != 0 {
		t.Fatalf("want warn: %+v", s)
	}
}
