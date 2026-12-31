package runtime

import (
	"context"
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/store"
)

func BenchmarkRuntimeIngestMixed(b *testing.B) {
	st, err := store.New("")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	eng, err := NewEngine(st, Config{Host: "bench-host"})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	const batchSize = 32
	b.ReportAllocs()
	b.ResetTimer()
	total := 0
	for i := 0; i < b.N; i++ {
		pid := 10000 + i
		ts := now.Add(time.Duration(i) * time.Millisecond)
		events := make([]model.Event, 0, batchSize)
		events = append(events, model.Event{
			Kind: "proc.exec", Timestamp: ts, PID: pid, PPID: 1,
			Data: map[string]any{"cmdline": "claude-code bench", "exe": "/usr/local/bin/claude-code"},
		})
		for j := 1; j < batchSize; j++ {
			evTS := ts.Add(time.Duration(j) * time.Microsecond)
			switch j % 6 {
			case 0:
				events = append(events, model.Event{
					Kind: "proc.exec", Timestamp: evTS, PID: pid, PPID: 1,
					Data: map[string]any{"cmdline": "ls -la /tmp", "exe": "/bin/ls"},
				})
			case 1:
				events = append(events, model.Event{
					Kind: "file.open", Timestamp: evTS, PID: pid,
					Data: map[string]any{"path": "/tmp/bench.txt"},
				})
			case 2:
				events = append(events, model.Event{
					Kind: "net.connect", Timestamp: evTS, PID: pid,
					Data: map[string]any{"domain": "api.example.com", "remote": "api.example.com:443"},
				})
			case 3:
				events = append(events, model.Event{
					Kind: "llm.request", Timestamp: evTS, PID: pid,
					Data: map[string]any{"model": "gpt-4o", "prompt": "summarize this document"},
				})
			case 4:
				events = append(events, model.Event{
					Kind: "llm.response", Timestamp: evTS, PID: pid,
					Data: map[string]any{"model": "gpt-4o", "response": "Here is the summary.", "tool_calls": ""},
				})
			case 5:
				events = append(events, model.Event{
					Kind: "file.open", Timestamp: evTS, PID: pid,
					Data: map[string]any{"path": "/home/dev/.ssh/id_rsa"},
				})
			}
		}
		if _, err := eng.Ingest(ctx, events); err != nil {
			b.Fatal(err)
		}
		total += len(events)
	}
	b.ReportMetric(float64(total)/b.Elapsed().Seconds(), "events/s")
}
