package agent

import (
	"context"
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func BenchmarkSpoolEnqueueReplay(b *testing.B) {
	sp, err := NewSpool(b.TempDir(), 100000)
	if err != nil {
		b.Fatal(err)
	}
	events := make([]model.Event, 16)
	for i := range events {
		events[i] = model.Event{
			ID:        model.NewID("evt"),
			SessionID: "bench-session",
			Host:      "bench-host",
			Kind:      "proc.exec",
			Data:      map[string]any{"cmdline": "ls -la /tmp", "exe": "/bin/ls"},
		}
	}
	ctx := context.Background()
	deliver := func([]model.Event) error { return nil }
	b.ReportAllocs()
	b.ResetTimer()
	total := 0
	for i := 0; i < b.N; i++ {
		if err := sp.Enqueue(events); err != nil {
			b.Fatal(err)
		}
		if err := sp.Replay(ctx, deliver); err != nil {
			b.Fatal(err)
		}
		total += len(events)
	}
	b.ReportMetric(float64(total)/b.Elapsed().Seconds(), "events/s")
}
