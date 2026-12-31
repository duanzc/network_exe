package patrol

import (
	"net"
	"testing"
	"time"
)

func waitRecords(t *testing.T, m *Manager, n int) State {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		st := m.State()
		if len(st.Records) >= n && !st.Running {
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %d records, have %d", n, len(m.State().Records))
	return State{}
}

func TestPatrolAddRunAndPersist(t *testing.T) {
	t.Setenv("NETPROBE_DATA_DIR", t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	events := 0
	m := NewManager(func(ev string, data any) { events++ })
	m.Start()
	item, err := m.AddItem(Item{Name: "本地测试服务", Host: "127.0.0.1", Ports: []int{openPort}, IntervalMin: 1440})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	bad, err := m.AddItem(Item{Name: "不存在的端口", Host: "127.0.0.1", Ports: []int{1}, IntervalMin: 60})
	if err != nil {
		t.Fatalf("add bad: %v", err)
	}
	if len(m.State().Items) != 2 {
		t.Fatalf("want 2 items")
	}
	// 单设备巡检（正常）
	m.RunItem(item.ID)
	st := waitRecords(t, m, 1)
	rec := st.Records[0]
	if !rec.OK || rec.ItemID != item.ID || len(rec.Ports) != 1 || !rec.Ports[0].Open {
		t.Fatalf("unexpected ok record: %+v", rec)
	}
	// 异常设备 + 禁用开关
	m.ToggleItem(bad.ID) // disable
	if m.State().Items[1].Enabled {
		t.Errorf("toggle should disable item")
	}
	m.ToggleItem(bad.ID) // enable again
	m.RunItem(bad.ID)
	st = waitRecords(t, m, 2)
	last := st.Records[len(st.Records)-1]
	if last.OK || last.Error == "" {
		t.Fatalf("want failed record with error, got %+v", last)
	}
	// 汇总统计
	stt := m.Stats()
	if stt.Total != 2 || stt.Enabled != 2 || stt.Failed != 1 {
		t.Errorf("unexpected stats: %+v", stt)
	}
	// 持久化：重新加载后仍在
	m2 := NewManager(nil)
	if len(m2.State().Items) != 2 || len(m2.State().Records) != 2 {
		t.Errorf("persist reload failed: items=%d records=%d", len(m2.State().Items), len(m2.State().Records))
	}
	// 删除
	if err := m.DeleteItem(bad.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
	if len(m.State().Items) != 1 {
		t.Errorf("want 1 item after delete")
	}
	m.ClearRecords()
	if len(m.State().Records) != 0 {
		t.Errorf("records should be cleared")
	}
	t.Logf("events=%d", events)
}
