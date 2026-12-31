package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestSpoolFIFOAndTrim(t *testing.T) {
	sp, err := NewSpool(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if err := sp.Enqueue([]model.Event{{ID: model.NewID("evt"), Kind: "proc.exec", Data: map[string]any{"n": i}}}); err != nil {
			t.Fatal(err)
		}
	}
	if sp.Pending() != 2 {
		t.Fatalf("expected spool trimmed to 2 batches, got %d", sp.Pending())
	}
	var got []int
	if err := sp.Replay(context.Background(), func(events []model.Event) error {
		for _, ev := range events {
			got = append(got, int(ev.Data["n"].(float64)))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("expected FIFO batches 2,3, got %v", got)
	}
	if sp.Pending() != 0 {
		t.Fatalf("expected empty spool, got %d", sp.Pending())
	}
}

func TestSpoolReplayStopsOnFailure(t *testing.T) {
	sp, err := NewSpool(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	_ = sp.Enqueue([]model.Event{{ID: "e1", Kind: "proc.exec"}})
	_ = sp.Enqueue([]model.Event{{ID: "e2", Kind: "proc.exec"}})
	if err := sp.Replay(context.Background(), func([]model.Event) error { return errors.New("down") }); err == nil {
		t.Fatal("expected replay error")
	}
	if sp.Pending() != 2 {
		t.Fatalf("expected both batches kept, got %d", sp.Pending())
	}
	count := 0
	if err := sp.Replay(context.Background(), func([]model.Event) error { count++; return nil }); err != nil {
		t.Fatal(err)
	}
	if count != 2 || sp.Pending() != 0 {
		t.Fatalf("expected 2 replayed batches, got count=%d pending=%d", count, sp.Pending())
	}
}

func TestRunnerSpoolsAndRetries(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var received atomic.Int64
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		received.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"alerts":[]}`))
	}))
	defer core.Close()

	r, err := New(Config{CoreURL: core.URL, SpoolDir: t.TempDir(), SpoolMaxFiles: 10})
	if err != nil {
		t.Fatal(err)
	}
	r.deliver([]model.Event{{ID: "e1", Kind: "proc.exec"}})
	if r.spool.Pending() != 1 {
		t.Fatalf("expected 1 spooled batch, got %d", r.spool.Pending())
	}
	fail.Store(false)
	r.retrySpool()
	if r.spool.Pending() != 0 {
		t.Fatalf("expected spool drained, got %d", r.spool.Pending())
	}
	if received.Load() != 1 {
		t.Fatalf("expected 1 replay post, got %d", received.Load())
	}
	if st := r.Stats(); st.Spooled != 1 || st.Replayed != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
