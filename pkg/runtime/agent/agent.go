// Package agent wires the Runtime Engine's local collectors (process table and
// LLM tap proxy) to either a local engine or a remote core ingest endpoint.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/runtime"
	"github.com/warm3snow/praesul/pkg/runtime/collector"
	"github.com/warm3snow/praesul/pkg/runtime/tap"
)

// Config configures the runtime agent runner.
type Config struct {
	Engine      *runtime.Engine // local engine (optional)
	CoreURL     string          // remote core URL (optional)
	Token       string
	Host        string
	Interval    time.Duration
	Collect     bool
	EBPF        bool
	TapListen   string
	Upstream    string
	UpstreamKey string
	// SpoolDir persists undelivered batches when forwarding to CoreURL.
	// When empty and CoreURL is set, an OS temp directory is used.
	SpoolDir      string
	SpoolMaxFiles int
}

// Stats is a snapshot of agent delivery counters.
type Stats struct {
	Spooled  int64 `json:"spooled"`
	Replayed int64 `json:"replayed"`
	SpoolErr int64 `json:"spool_errors"`
}

// Runner runs collectors and delivers events in batches.
type Runner struct {
	cfg     Config
	ch      chan model.Event
	hc      *http.Client
	spool   *Spool
	spoolMu sync.Mutex

	spooled  atomic.Int64
	replayed atomic.Int64
	spoolErr atomic.Int64
}

// New validates the configuration.
func New(cfg Config) (*Runner, error) {
	if cfg.Engine == nil && strings.TrimSpace(cfg.CoreURL) == "" {
		return nil, errors.New("runtime agent requires either a local engine or a core URL")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	if cfg.TapListen != "" && cfg.Upstream == "" {
		return nil, errors.New("tap listener requires an upstream URL")
	}
	if cfg.EBPF {
		if _, err := collector.NewEBPFCollector(); err != nil {
			return nil, err
		}
	}
	r := &Runner{cfg: cfg, ch: make(chan model.Event, 2048), hc: &http.Client{Timeout: 15 * time.Second}}
	if strings.TrimSpace(cfg.CoreURL) != "" {
		dir := strings.TrimSpace(cfg.SpoolDir)
		if dir == "" {
			dir = filepath.Join(os.TempDir(), "praesul-spool")
		}
		sp, err := NewSpool(dir, cfg.SpoolMaxFiles)
		if err != nil {
			return nil, err
		}
		r.spool = sp
	}
	return r, nil
}

// Stats returns a snapshot of agent delivery counters.
func (r *Runner) Stats() Stats {
	return Stats{Spooled: r.spooled.Load(), Replayed: r.replayed.Load(), SpoolErr: r.spoolErr.Load()}
}

func (r *Runner) emit(ev model.Event) {
	select {
	case r.ch <- ev:
	default:
		log.Printf("runtime agent: event queue full, dropping %s event", ev.Kind)
	}
}

// Run starts the collector and optional tap proxy, and blocks until ctx is
// canceled or a fatal error occurs.
func (r *Runner) Run(ctx context.Context) error {
	if !r.cfg.Collect && !r.cfg.EBPF && r.cfg.TapListen == "" {
		<-ctx.Done()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 4)
	var produce sync.WaitGroup
	var consume sync.WaitGroup

	consume.Add(1)
	go func() {
		defer consume.Done()
		r.consume()
	}()

	if r.cfg.EBPF {
		ec, err := collector.NewEBPFCollector()
		if err != nil {
			return err
		}
		produce.Add(1)
		go func() {
			defer produce.Done()
			log.Printf("runtime agent: eBPF collector started (tracepoints: exec/openat/connect/exit)")
			if err := ec.Start(runCtx, r.emit); err != nil && runCtx.Err() == nil {
				errCh <- fmt.Errorf("ebpf collector: %w", err)
			}
		}()
	} else if r.cfg.Collect {
		pc := collector.NewProcessCollector(r.cfg.Interval)
		produce.Add(1)
		go func() {
			defer produce.Done()
			log.Printf("runtime agent: process collector started (interval=%s)", r.cfg.Interval)
			if err := pc.Start(runCtx, r.emit); err != nil && runCtx.Err() == nil {
				errCh <- fmt.Errorf("process collector: %w", err)
			}
		}()
	}

	var tapSrv *http.Server
	if r.cfg.TapListen != "" {
		proxy, err := tap.New(tap.Options{
			Upstream: r.cfg.Upstream,
			APIKey:   r.cfg.UpstreamKey,
			Host:     r.cfg.Host,
			OnEvent:  r.emit,
		})
		if err != nil {
			return err
		}
		tapSrv = &http.Server{Addr: r.cfg.TapListen, Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
		produce.Add(1)
		go func() {
			defer produce.Done()
			log.Printf("runtime agent: LLM tap listening on %s -> %s", r.cfg.TapListen, r.cfg.Upstream)
			if err := tapSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("llm tap: %w", err)
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
		cancel()
	}
	if tapSrv != nil {
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
		_ = tapSrv.Shutdown(shutdownCtx)
		cancelShutdown()
	}
	produce.Wait()
	close(r.ch)
	consume.Wait()
	return runErr
}

func (r *Runner) consume() {
	batch := make([]model.Event, 0, 128)
	ticker := time.NewTicker(500 * time.Millisecond)
	retryTicker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	defer retryTicker.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		events := batch
		batch = make([]model.Event, 0, 128)
		r.deliver(events)
	}
	for {
		select {
		case ev, ok := <-r.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, ev)
			if len(batch) >= 128 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-retryTicker.C:
			r.retrySpool()
		}
	}
}

func (r *Runner) deliver(events []model.Event) {
	if r.cfg.Engine != nil {
		alerts, err := r.cfg.Engine.Ingest(context.Background(), events)
		if err != nil {
			log.Printf("runtime engine ingest failed: %v", err)
			return
		}
		for _, a := range alerts {
			log.Printf("ALERT %s severity=%s action=%s session=%s rule=%s title=%q", a.ID, a.Severity, a.Action, a.SessionID, a.RuleID, a.Title)
		}
		return
	}
	r.spoolMu.Lock()
	defer r.spoolMu.Unlock()
	if r.spool != nil && r.spool.Pending() > 0 {
		if err := r.spool.Enqueue(events); err != nil {
			r.spoolErr.Add(1)
			log.Printf("forward ingest spool enqueue failed: %v", err)
			return
		}
		r.replaySpoolLocked()
		return
	}
	if err := r.post(events); err != nil {
		log.Printf("forward ingest failed: %v", err)
		if r.spool != nil {
			if serr := r.spool.Enqueue(events); serr != nil {
				r.spoolErr.Add(1)
				log.Printf("forward ingest spool enqueue failed: %v", serr)
			} else {
				r.spooled.Add(int64(len(events)))
				log.Printf("spooled %d events to %s", len(events), r.spool.Dir())
			}
		}
	}
}

func (r *Runner) retrySpool() {
	if r.spool == nil {
		return
	}
	r.spoolMu.Lock()
	defer r.spoolMu.Unlock()
	r.replaySpoolLocked()
}

func (r *Runner) replaySpoolLocked() {
	if r.spool == nil || r.spool.Pending() == 0 {
		return
	}
	err := r.spool.Replay(context.Background(), func(events []model.Event) error {
		if err := r.post(events); err != nil {
			return err
		}
		r.replayed.Add(int64(len(events)))
		return nil
	})
	if err != nil {
		log.Printf("spool replay paused: %v", err)
	}
}

func (r *Runner) post(events []model.Event) error {
	payload, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	url := strings.TrimRight(r.cfg.CoreURL, "/") + "/api/v1/runtime/ingest"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if r.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("core returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Alerts []model.Alert `json:"alerts"`
	}
	if json.Unmarshal(body, &out) == nil {
		for _, a := range out.Alerts {
			log.Printf("ALERT %s severity=%s action=%s session=%s rule=%s title=%q", a.ID, a.Severity, a.Action, a.SessionID, a.RuleID, a.Title)
		}
	}
	return nil
}
