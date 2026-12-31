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
	"strings"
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
}

// Options configures the engine.
type Options struct {
	AdmissionPolicy *admission.Policy
}

// NewEngine creates an engine with the given scanners.
func NewEngine(st *store.Store, opts Options, scanners ...Scanner) *Engine {
	e := &Engine{
		store:     st,
		scanners:  map[model.ScanKind]Scanner{},
		admission: admission.DefaultPolicy(),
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

// Result is returned by a scan run.
type Result struct {
	Run      model.ScanRun   `json:"run"`
	Findings []model.Finding `json:"findings"`
	Passport *model.Passport `json:"passport,omitempty"`
}

// Run executes a scan request and returns the run, findings and (when the
// request is attached to an agent) the issued Agent Passport.
func (e *Engine) Run(ctx context.Context, req model.ScanRequest) (*Result, error) {
	req.Kind = model.ScanKind(strings.ToLower(strings.TrimSpace(string(req.Kind))))
	if req.Target == "" {
		return nil, errors.New("scan target is required")
	}
	selected, err := e.selectScanners(req)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	run := model.ScanRun{
		ID:           model.NewID("scan"),
		AgentID:      req.AgentID,
		AgentVersion: req.AgentVersion,
		Kind:         req.Kind,
		Target:       req.Target,
		Options:      req.Options,
		Status:       model.ScanStatusRunning,
		StartedAt:    now,
		Summary:      model.ScanSummary{BySeverity: map[model.Severity]int{}},
	}
	if err := e.store.PutScanRun(run); err != nil {
		return nil, err
	}

	fail := func(err error) (*Result, error) {
		run.Status = model.ScanStatusFailed
		run.Error = err.Error()
		run.FinishedAt = time.Now().UTC()
		_ = e.store.PutScanRun(run)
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
	if err := e.store.PutScanRun(run); err != nil {
		return nil, err
	}
	if err := e.store.AddFindings(findings); err != nil {
		return nil, err
	}

	res := &Result{Run: run, Findings: findings}
	if req.AgentID != "" {
		passport, err := e.issuePassport(req, run, findings, decision)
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
