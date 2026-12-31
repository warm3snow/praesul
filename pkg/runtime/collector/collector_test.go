package collector

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestDiffEmitsExecAndExit(t *testing.T) {
	now := time.Now().UTC()
	var events []model.Event
	emit := func(ev model.Event) { events = append(events, ev) }

	prev := map[int]ProcessInfo{
		10: {PID: 10, PPID: 1, Cmdline: "init"},
		11: {PID: 11, PPID: 10, Cmdline: "old-child"},
	}
	curr := map[int]ProcessInfo{
		10: {PID: 10, PPID: 1, Cmdline: "init"},
		12: {PID: 12, PPID: 10, Cmdline: "claude-code run", Exe: "/usr/local/bin/claude-code", UID: 1000, Cgroup: "0::/user.slice"},
	}
	Diff(prev, curr, "host-1", now, emit)
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %+v", events)
	}
	var sawExec, sawExit bool
	for _, ev := range events {
		switch ev.Kind {
		case "proc.exec":
			sawExec = true
			if ev.PID != 12 || ev.PPID != 10 || ev.Data["cmdline"] != "claude-code run" {
				t.Fatalf("unexpected exec event: %+v", ev)
			}
		case "proc.exit":
			sawExit = true
			if ev.PID != 11 {
				t.Fatalf("unexpected exit event: %+v", ev)
			}
		}
	}
	if !sawExec || !sawExit {
		t.Fatalf("missing exec or exit: %+v", events)
	}
}

type fakeSource struct {
	mu   sync.Mutex
	snap [][]ProcessInfo
	idx  int
}

func (f *fakeSource) Snapshot() ([]ProcessInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.idx >= len(f.snap) {
		return f.snap[len(f.snap)-1], nil
	}
	out := f.snap[f.idx]
	f.idx++
	return out, nil
}

func TestProcessCollectorStart(t *testing.T) {
	src := &fakeSource{snap: [][]ProcessInfo{
		{{PID: 1, PPID: 0, Cmdline: "init"}},
		{{PID: 1, PPID: 0, Cmdline: "init"}, {PID: 50, PPID: 1, Cmdline: "aider run"}},
	}}
	c := &ProcessCollector{Source: src, Interval: 5 * time.Millisecond, Host: "h1"}
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var kinds []string
	done := make(chan error, 1)
	go func() {
		done <- c.Start(ctx, func(ev model.Event) {
			mu.Lock()
			kinds = append(kinds, ev.Kind+":"+ev.Data["cmdline"].(string))
			mu.Unlock()
		})
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := ""
	for _, k := range kinds {
		joined += k + "|"
	}
	if !contains(joined, "proc.exec:aider run") {
		t.Fatalf("expected aider exec event, got %s", joined)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
