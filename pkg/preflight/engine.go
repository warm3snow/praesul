// Package preflight implements the Preflight Engine: pre-launch verification
// of AI agents, MCP servers, agent skills, model endpoints and AI
// infrastructure, plus admission gating and passport issuance.
package preflight

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/preflight/admission"
	"github.com/warm3snow/praesul/pkg/preflight/agent"
	"github.com/warm3snow/praesul/pkg/preflight/infra"
	"github.com/warm3snow/praesul/pkg/preflight/mcp"
	premodel "github.com/warm3snow/praesul/pkg/preflight/model"
	"github.com/warm3snow/praesul/pkg/preflight/skill"
	"github.com/warm3snow/praesul/pkg/store"
)

// ErrQueueFull is returned by Submit when the async scan queue is saturated.
var ErrQueueFull = errors.New("scan queue is full")

// Scanner is implemented by each Preflight module.
type Scanner interface {
	Kind() model.ScanKind
	Scan(ctx context.Context, req model.ScanRequest) ([]model.Finding, error)
}

// Engine orchestrates scanners, persists findings and issues Agent Passports.
type Engine struct {
	store     *store.Store
	scanners  map[model.ScanKind]Scanner
	admission admission.Policy

	workers     int
	queueSize   int
	scanTimeout time.Duration

	queue     chan scanJob
	startOnce sync.Once
	closeMu   sync.RWMutex
	closed    bool
	wg        sync.WaitGroup

	submitted atomic.Int64
	completed atomic.Int64
	failed    atomic.Int64
	rejected  atomic.Int64
}

type scanJob struct {
	runID string
	req   model.ScanRequest
}

// Options configures the engine.
type Options struct {
	AdmissionPolicy *admission.Policy
	// Workers is the number of async scan workers (default 2).
	Workers int
	// QueueSize is the async queue capacity (default 64).
	QueueSize int
	// ScanTimeout bounds each scan execution (default 5m; negative disables).
	ScanTimeout time.Duration
}

// NewEngine creates an engine with the given scanners.
func NewEngine(st *store.Store, opts Options, scanners ...Scanner) *Engine {
	workers := opts.Workers
	if workers <= 0 {
		workers = 2
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = 64
	}
	timeout := opts.ScanTimeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	e := &Engine{
		store:       st,
		scanners:    map[model.ScanKind]Scanner{},
		admission:   admission.DefaultPolicy(),
		workers:     workers,
		queueSize:   queueSize,
		scanTimeout: timeout,
		queue:       make(chan scanJob, queueSize),
	}
	if opts.AdmissionPolicy != nil {
		e.admission = *opts.AdmissionPolicy
	}
	for _, s := range scanners {
		if s != nil {
			e.scanners[s.Kind()] = s
		}
	}
	return e
}

// DefaultEngine wires all built-in Preflight scanners.
func DefaultEngine(st *store.Store, opts Options) *Engine {
	return NewEngine(st, opts,
		&mcp.Scanner{},
		&skill.Scanner{},
		&agent.Scanner{},
		&premodel.Scanner{},
		&infra.Scanner{},
	)
}

// Metrics returns preflight engine counters and queue gauges for /metrics.
func (e *Engine) Metrics() map[string]int64 {
	return map[string]int64{
		"praesul_preflight_scans_submitted_total": e.submitted.Load(),
		"praesul_preflight_scans_completed_total": e.completed.Load(),
		"praesul_preflight_scans_failed_total":    e.failed.Load(),
		"praesul_preflight_scans_rejected_total":  e.rejected.Load(),
		"praesul_preflight_queue_depth":           int64(len(e.queue)),
		"praesul_preflight_queue_capacity":        int64(cap(e.queue)),
	}
}

// Close stops the async worker pool and waits for in-flight scans to finish.
func (e *Engine) Close() {
	e.closeMu.Lock()
	defer e.closeMu.Unlock()
	if e.closed {
		return
	}
	e.closed = true
	close(e.queue)
	e.wg.Wait()
}

func (e *Engine) startWorkers() {
	for i := 0; i < e.workers; i++ {
		e.wg.Add(1)
		go e.worker()
	}
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for job := range e.queue {
		run, ok := e.store.GetScanRun(job.runID)
		if !ok {
			continue
		}
		selected, err := e.selectScanners(job.req)
		if err != nil {
			e.failRun(&run, err)
			continue
		}
		if _, err := e.execute(context.Background(), job.req, selected, &run); err != nil {
			log.Printf("preflight scan %s failed: %v", run.ID, err)
		}
	}
}

// Result is returned by a scan run.
type Result struct {
	Run      model.ScanRun   `json:"run"`
	Findings []model.Finding `json:"findings"`
	Passport *model.Passport `json:"passport,omitempty"`
}

func (e *Engine) validate(req *model.ScanRequest) ([]Scanner, error) {
	req.Kind = model.ScanKind(strings.ToLower(strings.TrimSpace(string(req.Kind))))
	if req.Target == "" {
		return nil, errors.New("scan target is required")
	}
	return e.selectScanners(*req)
}

// Submit queues a scan for asynchronous execution and returns the queued run.
// Use GetScanRun / the scan API to observe progress and results.
func (e *Engine) Submit(req model.ScanRequest) (model.ScanRun, error) {
	if _, err := e.validate(&req); err != nil {
		return model.ScanRun{}, err
	}
	run := model.ScanRun{
		ID:           model.NewID("scan"),
		AgentID:      req.AgentID,
		AgentVersion: req.AgentVersion,
		Kind:         req.Kind,
		Target:       req.Target,
		Options:      redactOptions(req.Options),
		Status:       model.ScanStatusQueued,
		StartedAt:    time.Now().UTC(),
		Summary:      model.ScanSummary{BySeverity: map[model.Severity]int{}},
	}
	if err := e.store.PutScanRun(run); err != nil {
		return model.ScanRun{}, err
	}

	e.closeMu.RLock()
	defer e.closeMu.RUnlock()
	if e.closed {
		return run, errors.New("preflight engine is closed")
	}
	e.startOnce.Do(e.startWorkers)
	select {
	case e.queue <- scanJob{runID: run.ID, req: req}:
		e.submitted.Add(1)
		return run, nil
	default:
		e.rejected.Add(1)
		e.failRun(&run, ErrQueueFull)
		return run, ErrQueueFull
	}
}

// Run executes a scan request synchronously and returns the run, findings and
// (when the request is attached to an agent) the issued Agent Passport.
func (e *Engine) Run(ctx context.Context, req model.ScanRequest) (*Result, error) {
	selected, err := e.validate(&req)
	if err != nil {
		return nil, err
	}
	run := model.ScanRun{
		ID:           model.NewID("scan"),
		AgentID:      req.AgentID,
		AgentVersion: req.AgentVersion,
		Kind:         req.Kind,
		Target:       req.Target,
		Options:      redactOptions(req.Options),
		Status:       model.ScanStatusRunning,
		StartedAt:    time.Now().UTC(),
		Summary:      model.ScanSummary{BySeverity: map[model.Severity]int{}},
	}
	return e.execute(ctx, req, selected, &run)
}

func (e *Engine) failRun(run *model.ScanRun, err error) {
	e.failed.Add(1)
	run.Status = model.ScanStatusFailed
	run.Error = err.Error()
	run.FinishedAt = time.Now().UTC()
	_ = e.store.PutScanRun(*run)
}

func (e *Engine) execute(ctx context.Context, req model.ScanRequest, selected []Scanner, run *model.ScanRun) (*Result, error) {
	if e.scanTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.scanTimeout)
		defer cancel()
	}
	run.Status = model.ScanStatusRunning
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	if run.Summary.BySeverity == nil {
		run.Summary.BySeverity = map[model.Severity]int{}
	}
	if err := e.store.PutScanRun(*run); err != nil {
		return nil, err
	}
	fail := func(err error) (*Result, error) {
		e.failRun(run, err)
		return nil, err
	}

	var findings []model.Finding
	for _, s := range selected {
		found, err := s.Scan(ctx, req)
		if err != nil {
			return fail(fmt.Errorf("%s scanner: %w", s.Kind(), err))
		}
		for i := range found {
			f := found[i]
			if f.ID == "" {
				f.ID = model.NewID("finding")
			}
			f.AgentID = req.AgentID
			f.AgentVersion = req.AgentVersion
			f.ScanRunID = run.ID
			f.Source = "preflight"
			if f.Engine == "" {
				f.Engine = string(s.Kind())
			}
			if f.Status == "" {
				f.Status = "open"
			}
			if f.CreatedAt.IsZero() {
				f.CreatedAt = time.Now().UTC()
			}
			findings = append(findings, f)
		}
	}

	decision := e.admission.Evaluate(findings)
	run.Status = model.ScanStatusCompleted
	run.FinishedAt = time.Now().UTC()
	run.Summary = model.ScanSummary{
		Total:      len(findings),
		BySeverity: decision.Counts,
		Verdict:    decision.Verdict,
		RiskScore:  decision.RiskScore,
	}
	if err := e.store.PutScanRun(*run); err != nil {
		return nil, err
	}
	if err := e.store.AddFindings(findings); err != nil {
		return nil, err
	}

	e.completed.Add(1)
	res := &Result{Run: *run, Findings: findings}
	if req.AgentID != "" {
		passport, err := e.issuePassport(req, *run, findings, decision)
		if err != nil {
			return nil, err
		}
		res.Passport = passport
	}
	return res, nil
}

func (e *Engine) issuePassport(req model.ScanRequest, run model.ScanRun, findings []model.Finding, decision admission.Decision) (*model.Passport, error) {
	p := model.Passport{
		ID:           model.NewID("passport"),
		AgentID:      req.AgentID,
		AgentVersion: req.AgentVersion,
		Verdict:      decision.Verdict,
		RiskScore:    decision.RiskScore,
		Counts:       decision.Counts,
		ScanRunIDs:   []string{run.ID},
		IssuedAt:     time.Now().UTC(),
	}
	p.Digest = passportDigest(p, findings)
	stored, err := e.store.PutPassport(p)
	if err != nil {
		return nil, err
	}
	return &stored, nil
}

func passportDigest(p model.Passport, findings []model.Finding) string {
	payload := map[string]any{
		"agent_id":      p.AgentID,
		"agent_version": p.AgentVersion,
		"verdict":       p.Verdict,
		"risk_score":    p.RiskScore,
		"counts":        p.Counts,
		"findings":      findings,
	}
	sum := sha256.Sum256([]byte(model.CanonicalJSON(payload)))
	return hex.EncodeToString(sum[:])
}

func (e *Engine) selectScanners(req model.ScanRequest) ([]Scanner, error) {
	if req.Kind == model.ScanKindBundle {
		lower := strings.ToLower(req.Target)
		kinds := []model.ScanKind{}
		switch {
		case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
			kinds = []model.ScanKind{model.ScanKindAgent, model.ScanKindModel, model.ScanKindInfra}
		case strings.HasSuffix(lower, ".json"):
			kinds = []model.ScanKind{model.ScanKindMCP}
		default:
			kinds = []model.ScanKind{model.ScanKindMCP, model.ScanKindSkill}
		}
		out := make([]Scanner, 0, len(kinds))
		for _, k := range kinds {
			s, ok := e.scanners[k]
			if !ok {
				return nil, fmt.Errorf("scanner %q is not enabled", k)
			}
			out = append(out, s)
		}
		return out, nil
	}
	s, ok := e.scanners[req.Kind]
	if !ok {
		return nil, fmt.Errorf("unknown or disabled scan kind %q", req.Kind)
	}
	return []Scanner{s}, nil
}

// redactOptions masks credentials before scan options are persisted or
// returned through the API.
func redactOptions(opts map[string]string) map[string]string {
	if len(opts) == 0 {
		return nil
	}
	out := make(map[string]string, len(opts))
	for k, v := range opts {
		if isSensitiveKey(k) {
			out[k] = "***"
		} else {
			out[k] = v
		}
	}
	return out
}

func isSensitiveKey(key string) bool {
	l := strings.ToLower(strings.TrimSpace(key))
	for _, s := range []string{
		"api_key", "api-key", "apikey", "token", "secret", "password",
		"passwd", "authorization", "cookie", "credential",
	} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}
