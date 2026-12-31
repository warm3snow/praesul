// Package runtime implements the Runtime Engine: it attributes runtime events
// to agent sessions, runs detection rules, applies response policy (alert /
// HITL approval / block), stores findings and builds hash-chained evidence.
package runtime

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/runtime/attribution"
	"github.com/warm3snow/praesul/pkg/runtime/detect"
	"github.com/warm3snow/praesul/pkg/runtime/evidence"
	"github.com/warm3snow/praesul/pkg/runtime/inventory"
	"github.com/warm3snow/praesul/pkg/runtime/response"
	"github.com/warm3snow/praesul/pkg/store"
)

// Config configures the Runtime Engine.
type Config struct {
	Host       string
	Signatures []attribution.Signature
	ExtraRules []detect.Rule
	Policy     response.Policy
	// DedupeWindow suppresses repeated alerts for the same rule/session/target.
	// Zero uses the detector default (60s); negative disables deduplication.
	DedupeWindow time.Duration
	// SessionTTL closes idle sessions whose exit event was lost. Zero uses 30m;
	// negative disables stale session reaping.
	SessionTTL time.Duration
	// Enforcer optionally performs a real action when a policy block fires.
	Enforcer response.Enforcer
}

// Engine is the runtime detection and response pipeline.
type Engine struct {
	store     *store.Store
	tracker   *attribution.Tracker
	detector  *detect.Detector
	responder *response.Manager
	enforcer  response.Enforcer
	host      string
	mu        sync.Mutex

	eventsIngested atomic.Int64
	alertsCreated  atomic.Int64
	blocked        atomic.Int64
	enforced       atomic.Int64
}

// NewEngine creates a Runtime Engine bound to a store.
func NewEngine(st *store.Store, cfg Config) (*Engine, error) {
	if st == nil {
		return nil, errors.New("runtime engine requires a store")
	}
	host := cfg.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	det, err := detect.NewDetectorWithOptions(cfg.ExtraRules, detect.DetectorOptions{DedupeWindow: cfg.DedupeWindow})
	if err != nil {
		return nil, err
	}
	policy := cfg.Policy
	if policy.Mode == "" {
		policy = response.DefaultPolicy()
	}
	tracker := attribution.NewTracker(cfg.Signatures, func(name string) (string, bool) {
		a, ok := st.FindAgentByName(name)
		if ok {
			return a.ID, true
		}
		return "", false
	})
	ttl := cfg.SessionTTL
	if ttl == 0 {
		ttl = 30 * time.Minute
	}
	if ttl > 0 {
		tracker.SetSessionTTL(ttl)
	}
	return &Engine{
		store:     st,
		tracker:   tracker,
		detector:  det,
		responder: response.NewManager(policy),
		enforcer:  cfg.Enforcer,
		host:      host,
	}, nil
}

// Metrics returns runtime engine counters for /metrics.
func (e *Engine) Metrics() map[string]int64 {
	return map[string]int64{
		"praesul_runtime_events_ingested_total": e.eventsIngested.Load(),
		"praesul_runtime_alerts_created_total":  e.alertsCreated.Load(),
		"praesul_runtime_blocks_total":          e.blocked.Load(),
		"praesul_runtime_enforcements_total":    e.enforced.Load(),
	}
}

// Ingest processes a batch of runtime events and returns newly created alerts.
func (e *Engine) Ingest(ctx context.Context, events []model.Event) ([]model.Alert, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.eventsIngested.Add(int64(len(events)))

	var processed []model.Event
	var alerts []model.Alert
	var findings []model.Finding
	sessionUpdates := map[string]model.Session{}
	evidencePkgs := map[string]*model.EvidencePackage{}
	touchedEvidence := map[string]bool{}

	appendEvidence := func(ev model.Event) {
		if ev.SessionID == "" {
			return
		}
		pkg, ok := evidencePkgs[ev.SessionID]
		if !ok {
			if existing, found := e.store.GetEvidence(ev.SessionID); found {
				cp := existing
				pkg = &cp
			} else {
				pkg = &model.EvidencePackage{SessionID: ev.SessionID, AgentID: ev.AgentID, Host: ev.Host}
			}
			evidencePkgs[ev.SessionID] = pkg
		}
		evidence.Append(pkg, ev)
		touchedEvidence[ev.SessionID] = true
	}

	for _, raw := range events {
		ev := raw
		if ev.ID == "" {
			ev.ID = model.NewID("evt")
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		if ev.Host == "" {
			ev.Host = e.host
		}
		if ev.Data == nil {
			ev.Data = map[string]any{}
		}

		obs := e.tracker.Observe(&ev)
		sess := obs.Session
		if obs.Attributed {
			ev.SessionID = sess.ID
			ev.AgentID = sess.AgentID
			ev.RootPID = sess.RootPID
			sessionUpdates[sess.ID] = sess
		}
		processed = append(processed, ev)

		for _, t := range e.detector.Evaluate(ev, sess) {
			alert := model.Alert{
				ID:          model.NewID("alert"),
				SessionID:   ev.SessionID,
				AgentID:     ev.AgentID,
				RuleID:      t.Rule.ID,
				Title:       t.Rule.Title,
				Description: t.Rule.Description,
				Severity:    t.Rule.Severity,
				Category:    t.Rule.Category,
				Evidence:    t.Evidence,
				Remediation: t.Rule.Remediation,
			}
			decision := e.responder.Decide(alert)
			alert.Action = decision.Action
			if ev.SessionID != "" {
				if updated, ok := e.tracker.AddRisk(ev.SessionID, severityWeight(t.Rule.Severity)); ok {
					sess = updated
					sessionUpdates[updated.ID] = updated
				}
			}
			stored, err := e.store.AddAlert(alert)
			if err != nil {
				return alerts, err
			}
			alerts = append(alerts, stored)
			e.alertsCreated.Add(1)

			findings = append(findings, model.Finding{
				ID:          model.NewID("finding"),
				AgentID:     ev.AgentID,
				SessionID:   ev.SessionID,
				Source:      "runtime",
				Engine:      "runtime",
				RuleID:      t.Rule.ID,
				Title:       t.Rule.Title,
				Description: t.Rule.Description,
				Severity:    t.Rule.Severity,
				Category:    t.Rule.Category,
				Location:    targetFor(ev),
				Evidence:    t.Evidence,
				Remediation: t.Rule.Remediation,
				Status:      "open",
				CreatedAt:   time.Now().UTC(),
			})

			if decision.NeedsApproval {
				if _, err := e.store.CreateApproval(model.Approval{
					SessionID: ev.SessionID,
					AlertID:   stored.ID,
					Action:    "review:" + t.Rule.ID,
					Target:    targetFor(ev),
					Reason:    t.Rule.Title,
				}); err != nil {
					return alerts, err
				}
			}
			if decision.Blocked {
				e.blocked.Add(1)
				denyEv := model.Event{
					ID:        model.NewID("evt"),
					SessionID: ev.SessionID,
					AgentID:   ev.AgentID,
					Host:      ev.Host,
					Kind:      "policy.deny",
					Timestamp: time.Now().UTC(),
					PID:       ev.PID,
					RootPID:   ev.RootPID,
					Data: map[string]any{
						"rule_id": t.Rule.ID, "alert_id": stored.ID, "action": "block",
						"target": targetFor(ev),
					},
				}
				processed = append(processed, denyEv)
				appendEvidence(denyEv)
				if e.enforcer != nil {
					result, eerr := e.enforcer.Enforce(ctx, alert, ev)
					enforceEv := model.Event{
						ID:        model.NewID("evt"),
						SessionID: ev.SessionID,
						AgentID:   ev.AgentID,
						Host:      ev.Host,
						Kind:      "policy.enforce",
						Timestamp: time.Now().UTC(),
						PID:       ev.PID,
						RootPID:   ev.RootPID,
						Data: map[string]any{
							"rule_id": t.Rule.ID, "alert_id": stored.ID, "action": "enforce",
							"target": targetFor(ev),
						},
					}
					if eerr != nil {
						enforceEv.Data["error"] = eerr.Error()
					} else {
						enforceEv.Data["result"] = result
						e.enforced.Add(1)
					}
					processed = append(processed, enforceEv)
					appendEvidence(enforceEv)
				}
			}
		}
		appendEvidence(ev)
	}

	for _, sess := range e.tracker.CloseStale(time.Now().UTC()) {
		sessionUpdates[sess.ID] = sess
	}
	if len(processed) > 0 {
		if err := e.store.AddEvents(processed); err != nil {
			return alerts, err
		}
	}
	for _, sess := range sessionUpdates {
		if err := e.store.UpsertSession(sess); err != nil {
			return alerts, err
		}
	}
	for sid := range touchedEvidence {
		if err := e.store.PutEvidence(*evidencePkgs[sid]); err != nil {
			return alerts, err
		}
	}
	if len(findings) > 0 {
		if err := e.store.AddFindings(findings); err != nil {
			return alerts, err
		}
	}
	return alerts, nil
}

// Inventory aggregates observed sessions and events into a runtime inventory.
func (e *Engine) Inventory() []model.InventoryEntry {
	sessions := e.store.ListSessions(store.SessionFilter{})
	events := e.store.ListEvents(store.EventFilter{})
	return inventory.Analyze(sessions, events)
}

func severityWeight(s model.Severity) int {
	switch s {
	case model.SeverityCritical:
		return 40
	case model.SeverityHigh:
		return 20
	case model.SeverityMedium:
		return 8
	case model.SeverityLow:
		return 3
	default:
		return 1
	}
}

func targetFor(ev model.Event) string {
	for _, k := range []string{"cmdline", "path", "domain", "host", "endpoint", "model"} {
		if v, ok := ev.Data[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ev.Kind
}
