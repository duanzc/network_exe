package iperf

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func TestThroughputUpDownBidi(t *testing.T) {
	port := freePort(t)
	var srvEvents atomic.Int32
	srv, err := StartServer(port, func(ev string, data any) { srvEvents.Add(1) })
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()

	for _, dir := range []string{"up", "down", "bidi"} {
		ticks := 0
		var got Result
		done := make(chan struct{})
		RunClient(context.Background(), ClientRequest{TaskID: "t-" + dir, Host: "127.0.0.1", Port: port, Dir: dir, Streams: 2, DurationSec: 2, TimeoutMs: 2000}, func(ev string, data any) {
			switch ev {
			case "iperf:tick":
				ticks++
			case "iperf:done":
				got = data.(Result)
				close(done)
			}
		})
		<-done
		t.Logf("%s: up=%.1f down=%.1f avg=%.1f Mbps bytesUp=%d bytesDown=%d serverRx=%d serverTx=%d ticks=%d err=%q", dir, got.UpMbps, got.DownMbps, got.AvgMbps, got.BytesUp, got.BytesDown, got.ServerRx, got.ServerTx, ticks, got.Error)
		if got.Error != "" {
			t.Fatalf("%s: unexpected error: %s", dir, got.Error)
		}
		switch dir {
		case "up":
			if got.BytesUp <= 0 || got.UpMbps <= 0 {
				t.Errorf("up: no upload traffic")
			}
			if got.ServerRx <= 0 {
				t.Errorf("up: server did not report received bytes")
			}
		case "down":
			if got.BytesDown <= 0 || got.DownMbps <= 0 {
				t.Errorf("down: no download traffic")
			}
			if got.ServerTx <= 0 {
				t.Errorf("down: server did not report sent bytes")
			}
		case "bidi":
			if got.BytesUp <= 0 || got.BytesDown <= 0 {
				t.Errorf("bidi: want traffic both ways, up=%d down=%d", got.BytesUp, got.BytesDown)
			}
		}
		if ticks < 1 {
			t.Errorf("%s: expected at least one tick", dir)
		}
		time.Sleep(150 * time.Millisecond) // 让服务端会话收尾
	}
	if srvEvents.Load() == 0 {
		t.Errorf("server emitted no iperf:srv events")
	}
}

func TestServerSnapshotShowsActiveSession(t *testing.T) {
	port := freePort(t)
	srv, err := StartServer(port, func(ev string, data any) {})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunClient(context.Background(), ClientRequest{TaskID: "t-snap", Host: "127.0.0.1", Port: port, Dir: "bidi", Streams: 2, DurationSec: 3, TimeoutMs: 2000}, func(ev string, data any) {})
	}()
	deadline := time.Now().Add(2500 * time.Millisecond)
	var snap ServerSnapshot
	for time.Now().Before(deadline) {
		snap = srv.Snapshot()
		if snap.ActiveClient != "" && snap.ActiveConns > 0 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if snap.ActiveClient == "" || snap.ActiveConns == 0 {
		t.Errorf("snapshot during session: want active client / conns, got %+v", snap)
	}
	if snap.ActiveDir != "bidi" {
		t.Errorf("snapshot activeDir = %q, want bidi", snap.ActiveDir)
	}
	<-done
	time.Sleep(200 * time.Millisecond)
	after := srv.Snapshot()
	if after.ActiveClient != "" || after.ActiveConns != 0 {
		t.Errorf("snapshot after session should be idle, got %+v", after)
	}
}

func TestClientConnectFailure(t *testing.T) {
	port := freePort(t)
	var got Result
	RunClient(context.Background(), ClientRequest{TaskID: "t-fail", Host: "127.0.0.1", Port: port, Dir: "up", Streams: 1, DurationSec: 1, TimeoutMs: 600}, func(ev string, data any) {
		if ev == "iperf:done" {
			got = data.(Result)
		}
	})
	if got.Error == "" || !strings.Contains(got.Error, "无法连接服务端") {
		t.Fatalf("want connect error, got %q", got.Error)
	}
}
