// Package collector provides Runtime Engine event collectors. The portable
// process collector observes process creation/exit via /proc (Linux) or ps
// (macOS); the LLM proxy tap in pkg/runtime/tap captures model traffic.
package collector

import (
	"context"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

// EventFunc receives collected events.
type EventFunc func(model.Event)

// Collector is a long-running event source.
type Collector interface {
	Name() string
	Start(ctx context.Context, emit EventFunc) error
}

// ProcessInfo is a point-in-time process snapshot entry.
type ProcessInfo struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	UID     int    `json:"uid"`
	Cmdline string `json:"cmdline"`
	Exe     string `json:"exe"`
	Cgroup  string `json:"cgroup,omitempty"`
}

// ProcessSource produces process snapshots.
type ProcessSource interface {
	Snapshot() ([]ProcessInfo, error)
}

// ProcessCollector diffs process snapshots and emits proc.exec / proc.exit.
type ProcessCollector struct {
	Source   ProcessSource
	Interval time.Duration
	Host     string
	Now      func() time.Time
}

// NewProcessCollector creates a collector using the platform's default source.
func NewProcessCollector(interval time.Duration) *ProcessCollector {
	return &ProcessCollector{Source: DefaultSource(), Interval: interval}
}

func (c *ProcessCollector) Name() string { return "proc" }

// Start polls the process table until the context is canceled.
func (c *ProcessCollector) Start(ctx context.Context, emit EventFunc) error {
	if c.Source == nil {
		c.Source = DefaultSource()
	}
	if c.Interval <= 0 {
		c.Interval = time.Second
	}
	now := c.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	known := map[int]ProcessInfo{}
	poll := func() error {
		snap, err := c.Source.Snapshot()
		if err != nil {
			return err
		}
		curr := make(map[int]ProcessInfo, len(snap))
		for _, p := range snap {
			if p.PID > 0 {
				curr[p.PID] = p
			}
		}
		Diff(known, curr, c.Host, now(), emit)
		known = curr
		return nil
	}
	if err := poll(); err != nil {
		return err
	}
	ticker := time.NewTicker(c.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			// Transient snapshot errors (for example a process disappearing
			// mid-scan) are tolerated on subsequent polls.
			_ = poll()
		}
	}
}

// Diff emits proc.exec for new PIDs and proc.exit for vanished PIDs.
func Diff(prev, curr map[int]ProcessInfo, host string, now time.Time, emit EventFunc) {
	if emit == nil {
		return
	}
	for pid, p := range curr {
		if _, ok := prev[pid]; ok {
			continue
		}
		emit(model.Event{
			ID:        model.NewID("evt"),
			Host:      host,
			Kind:      "proc.exec",
			Timestamp: now,
			PID:       p.PID,
			PPID:      p.PPID,
			Data: map[string]any{
				"cmdline": p.Cmdline,
				"exe":     p.Exe,
				"uid":     p.UID,
				"cgroup":  p.Cgroup,
			},
		})
	}
	for pid, p := range prev {
		if _, ok := curr[pid]; ok {
			continue
		}
		emit(model.Event{
			ID:        model.NewID("evt"),
			Host:      host,
			Kind:      "proc.exit",
			Timestamp: now,
			PID:       p.PID,
			PPID:      p.PPID,
			Data: map[string]any{
				"cmdline": p.Cmdline,
				"exe":     p.Exe,
			},
		})
	}
}
