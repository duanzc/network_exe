package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"netprobe/internal/report"
)

// HistoryEntry is one saved test record.
type HistoryEntry struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Title   string          `json:"title"`
	Target  string          `json:"target"`
	Time    string          `json:"time"`
	Summary string          `json:"summary"`
	Level   string          `json:"level"` // pass | warn | fail | info
	Report  *report.Payload `json:"report,omitempty"`
}

const maxHistory = 60

var mu sync.Mutex

// DataDir returns the directory used for history and config files.
// A portable mode is enabled by placing an empty "portable.flag" next to the exe.
func DataDir() string {
	if d := os.Getenv("NETPROBE_DATA_DIR"); d != "" {
		return d
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "portable.flag")); err == nil {
			return filepath.Join(dir, "data")
		}
	}
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		return filepath.Join(cfg, "NetProbe")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".netprobe")
	}
	return "data"
}

func historyFile() string { return filepath.Join(DataDir(), "history.json") }

func readLocked() []HistoryEntry {
	data, err := os.ReadFile(historyFile())
	if err != nil {
		return []HistoryEntry{}
	}
	var list []HistoryEntry
	if err := json.Unmarshal(data, &list); err != nil {
		return []HistoryEntry{}
	}
	return list
}

func writeLocked(list []HistoryEntry) error {
	dir := DataDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(historyFile(), data, 0o644)
}

// List returns saved history entries, newest first.
func List() []HistoryEntry {
	mu.Lock()
	defer mu.Unlock()
	return readLocked()
}

// Add stores a new history entry.
func Add(e HistoryEntry) (HistoryEntry, error) {
	mu.Lock()
	defer mu.Unlock()
	list := readLocked()
	if e.ID == "" {
		e.ID = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	if e.Time == "" {
		e.Time = time.Now().Format("2006-01-02 15:04:05")
	}
	list = append([]HistoryEntry{e}, list...)
	if len(list) > maxHistory {
		list = list[:maxHistory]
	}
	return e, writeLocked(list)
}

// Delete removes one history entry.
func Delete(id string) error {
	mu.Lock()
	defer mu.Unlock()
	list := readLocked()
	out := make([]HistoryEntry, 0, len(list))
	for _, e := range list {
		if e.ID != id {
			out = append(out, e)
		}
	}
	return writeLocked(out)
}

// Clear removes all history entries.
func Clear() error {
	mu.Lock()
	defer mu.Unlock()
	return writeLocked([]HistoryEntry{})
}
