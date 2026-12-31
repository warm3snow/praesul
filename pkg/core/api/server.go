// Package api implements the shared HTTP control plane for Praesul. It
// exposes agent registration, Preflight scans/passports, Runtime ingest,
// sessions, alerts, approvals, evidence and metrics.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/preflight"
	"github.com/warm3snow/praesul/pkg/preflight/sarif"
	"github.com/warm3snow/praesul/pkg/runtime"
	"github.com/warm3snow/praesul/pkg/runtime/evidence"
	"github.com/warm3snow/praesul/pkg/runtime/inventory"
	"github.com/warm3snow/praesul/pkg/store"
	"github.com/warm3snow/praesul/pkg/version"
)

// Options configures the API server. Preflight and Runtime are optional; the
// corresponding endpoints return 501 when the engine is not enabled.
type Options struct {
	Store     *store.Store
	Preflight *preflight.Engine
	Runtime   *runtime.Engine
	Token     string
	Version   string
}

// Server is the HTTP API server.
type Server struct {
	opts Options
	mux  *http.ServeMux
}

// New builds an API server with all routes registered.
func New(opts Options) *Server {
	if opts.Version == "" {
		opts.Version = version.Version
	}
	s := &Server{opts: opts, mux: http.NewServeMux()}
	s.routes()
	return s
}

// Handler returns the root HTTP handler including auth middleware.
func (s *Server) Handler() http.Handler {
	return s.auth(s.mux)
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.Token == "" || r.URL.Path == "/healthz" || r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.opts.Token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.healthz)
	m.HandleFunc("GET /metrics", s.metrics)
	m.HandleFunc("GET /api/v1/info", s.info)

	m.HandleFunc("POST /api/v1/agents", s.createAgent)
	m.HandleFunc("GET /api/v1/agents", s.listAgents)
	m.HandleFunc("GET /api/v1/agents/{id}", s.getAgent)
	m.HandleFunc("POST /api/v1/agents/{id}/versions", s.createVersion)
	m.HandleFunc("GET /api/v1/agents/{id}/versions", s.listVersions)
	m.HandleFunc("POST /api/v1/agents/{id}/preflight", s.runAgentPreflight)
	m.HandleFunc("GET /api/v1/agents/{id}/passport", s.getPassport)
	m.HandleFunc("GET /api/v1/agents/{id}/findings", s.getAgentFindings)
	m.HandleFunc("GET /api/v1/agents/{id}/sessions", s.getAgentSessions)

	m.HandleFunc("POST /api/v1/preflight/scans", s.runPreflight)
	m.HandleFunc("GET /api/v1/preflight/scans", s.listScans)
	m.HandleFunc("GET /api/v1/preflight/scans/{id}", s.getScan)
	m.HandleFunc("GET /api/v1/preflight/scans/{id}/sarif", s.getScanSARIF)
	m.HandleFunc("GET /api/v1/findings", s.listFindings)

	m.HandleFunc("POST /api/v1/runtime/ingest", s.ingest)
	m.HandleFunc("GET /api/v1/runtime/sessions", s.listSessions)
	m.HandleFunc("GET /api/v1/runtime/sessions/{id}", s.getSession)
	m.HandleFunc("GET /api/v1/runtime/sessions/{id}/events", s.getSessionEvents)
	m.HandleFunc("GET /api/v1/runtime/sessions/{id}/evidence", s.getSessionEvidence)
	m.HandleFunc("GET /api/v1/runtime/alerts", s.listAlerts)
	m.HandleFunc("POST /api/v1/runtime/alerts/{id}/ack", s.ackAlert)
	m.HandleFunc("POST /api/v1/runtime/alerts/{id}/resolve", s.resolveAlert)
	m.HandleFunc("GET /api/v1/runtime/inventory", s.getInventory)

	m.HandleFunc("GET /api/v1/approvals", s.listApprovals)
	m.HandleFunc("POST /api/v1/approvals/{id}/decide", s.decideApproval)
	m.HandleFunc("GET /api/v1/evidence/{sessionID}", s.getEvidence)
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": msg}})
}

func decodeJSON(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return errors.New("request body is empty")
	}
	return json.Unmarshal(body, v)
}

func (s *Server) requireStore(w http.ResponseWriter) bool {
	if s.opts.Store == nil {
		writeError(w, http.StatusInternalServerError, "no_store", "store is not configured")
		return false
	}
	return true
}

func (s *Server) requirePreflight(w http.ResponseWriter) bool {
	if s.opts.Preflight == nil {
		writeError(w, http.StatusNotImplemented, "preflight_disabled", "preflight engine is not enabled")
		return false
	}
	return true
}

func (s *Server) requireRuntime(w http.ResponseWriter) bool {
	if s.opts.Runtime == nil {
		writeError(w, http.StatusNotImplemented, "runtime_disabled", "runtime engine is not enabled")
		return false
	}
	return true
}

// ---------- meta ----------

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if err := s.opts.Store.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "degraded", "version": s.opts.Version, "error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": s.opts.Version})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	var st model.Stats
	if s.opts.Store != nil {
		st = s.opts.Store.Stats()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	gauges := []struct {
		name string
		help string
		val  int
	}{
		{"praesul_agents", "Registered agents", st.Agents},
		{"praesul_scan_runs", "Preflight scan runs", st.ScanRuns},
		{"praesul_findings", "Findings from both engines", st.Findings},
		{"praesul_passports", "Issued agent passports", st.Passports},
		{"praesul_sessions", "Runtime sessions", st.Sessions},
		{"praesul_shadow_sessions", "Runtime shadow agent sessions", st.ShadowSessions},
		{"praesul_events", "Runtime events ingested", st.Events},
		{"praesul_alerts", "Runtime alerts", st.Alerts},
		{"praesul_open_alerts", "Open runtime alerts", st.OpenAlerts},
		{"praesul_approvals", "HITL approvals", st.Approvals},
		{"praesul_pending_approvals", "Pending HITL approvals", st.PendingApprovals},
	}
	for _, g := range gauges {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", g.name, g.help, g.name, g.name, g.val)
	}
	extra := map[string]int64{}
	if s.opts.Runtime != nil {
		for k, v := range s.opts.Runtime.Metrics() {
			extra[k] = v
		}
	}
	if s.opts.Preflight != nil {
		for k, v := range s.opts.Preflight.Metrics() {
			extra[k] = v
		}
	}
	names := make([]string, 0, len(extra))
	for name := range extra {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		typ := "counter"
		if strings.Contains(name, "queue_depth") || strings.Contains(name, "queue_capacity") {
			typ = "gauge"
		}
		fmt.Fprintf(w, "# TYPE %s %s\n%s %d\n", name, typ, name, extra[name])
	}
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	var st model.Stats
	if s.opts.Store != nil {
		st = s.opts.Store.Stats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"product": version.Product,
		"tagline": version.Tagline,
		"version": s.opts.Version,
		"engines": map[string]bool{
			"preflight": s.opts.Preflight != nil,
			"runtime":   s.opts.Runtime != nil,
		},
		"stats": st,
	})
}

// ---------- agents ----------

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	var a model.Agent
	if err := decodeJSON(r, &a); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(a.Name) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	created, err := s.opts.Store.CreateAgent(a)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": s.opts.Store.ListAgents()})
}

func (s *Server) getAgent(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	a, ok := s.opts.Store.GetAgent(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "agent not found")
		return
	}
	resp := map[string]any{
		"agent":    a,
		"versions": s.opts.Store.ListVersions(id),
	}
	if p, ok := s.opts.Store.LatestPassport(id, ""); ok {
		resp["passport"] = p
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) createVersion(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	var v model.AgentVersion
	if err := decodeJSON(r, &v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	v.AgentID = id
	created, err := s.opts.Store.CreateVersion(v)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		if errors.Is(err, store.ErrExists) {
			writeError(w, http.StatusConflict, "exists", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) listVersions(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": s.opts.Store.ListVersions(r.PathValue("id"))})
}

func (s *Server) runAgentPreflight(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) || !s.requirePreflight(w) {
		return
	}
	id := r.PathValue("id")
	if _, ok := s.opts.Store.GetAgent(id); !ok {
		writeError(w, http.StatusNotFound, "not_found", "agent not found")
		return
	}
	var req model.ScanRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.AgentID = id
	s.runScan(w, r, req)
}

func (s *Server) getPassport(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	p, ok := s.opts.Store.LatestPassport(id, r.URL.Query().Get("version"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "passport not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) getAgentFindings(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	q := r.URL.Query()
	filter := store.FindingFilter{
		AgentID: r.PathValue("id"),
		Source:  q.Get("source"),
		Engine:  q.Get("engine"),
		Status:  q.Get("status"),
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": s.opts.Store.ListFindings(filter)})
}

func (s *Server) getAgentSessions(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	sessions := s.opts.Store.ListSessions(store.SessionFilter{AgentID: r.PathValue("id")})
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

// ---------- preflight ----------

func (s *Server) runPreflight(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) || !s.requirePreflight(w) {
		return
	}
	var req model.ScanRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.runScan(w, r, req)
}

func (s *Server) runScan(w http.ResponseWriter, r *http.Request, req model.ScanRequest) {
	if strings.TrimSpace(req.Target) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "target is required")
		return
	}
	if req.AgentID != "" {
		if _, ok := s.opts.Store.GetAgent(req.AgentID); !ok {
			writeError(w, http.StatusNotFound, "not_found", "agent not found")
			return
		}
	}
	if r.URL.Query().Get("async") == "true" {
		run, err := s.opts.Preflight.Submit(req)
		if err != nil {
			if errors.Is(err, preflight.ErrQueueFull) {
				writeError(w, http.StatusServiceUnavailable, "queue_full", err.Error())
				return
			}
			writeError(w, http.StatusUnprocessableEntity, "scan_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"run": run})
		return
	}
	res, err := s.opts.Preflight.Run(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "scan_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	runs := s.opts.Store.ListScanRuns(r.URL.Query().Get("agent_id"))
	writeJSON(w, http.StatusOK, map[string]any{"scans": runs})
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	run, ok := s.opts.Store.GetScanRun(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	findings := s.opts.Store.ListFindings(store.FindingFilter{ScanRunID: id})
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "findings": findings})
}

func (s *Server) getScanSARIF(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	if _, ok := s.opts.Store.GetScanRun(id); !ok {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	findings := s.opts.Store.ListFindings(store.FindingFilter{ScanRunID: id})
	w.Header().Set("Content-Type", "application/sarif+json")
	_ = sarif.Write(w, findings)
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	q := r.URL.Query()
	filter := store.FindingFilter{
		AgentID:   q.Get("agent_id"),
		Source:    q.Get("source"),
		Engine:    q.Get("engine"),
		ScanRunID: q.Get("scan_run_id"),
		SessionID: q.Get("session_id"),
		Status:    q.Get("status"),
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": s.opts.Store.ListFindings(filter)})
}

// ---------- runtime ----------

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) || !s.requireRuntime(w) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "request body is empty")
		return
	}
	var events []model.Event
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(body, &events); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	} else {
		var wrapper struct {
			Events []model.Event `json:"events"`
		}
		if err := json.Unmarshal(body, &wrapper); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if len(wrapper.Events) == 0 {
			var single model.Event
			if err := json.Unmarshal(body, &single); err != nil || single.Kind == "" {
				writeError(w, http.StatusBadRequest, "bad_request", "expected an event, {\"events\":[...]} or an array")
				return
			}
			events = []model.Event{single}
		} else {
			events = wrapper.Events
		}
	}
	if len(events) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "no events provided")
		return
	}
	alerts, err := s.opts.Runtime.Ingest(r.Context(), events)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ingest_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": len(events), "alerts": alerts})
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	q := r.URL.Query()
	sessions := s.opts.Store.ListSessions(store.SessionFilter{
		AgentID:    q.Get("agent_id"),
		ActiveOnly: q.Get("active") == "true",
		ShadowOnly: q.Get("shadow") == "true",
	})
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	sess, ok := s.opts.Store.GetSession(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session": sess,
		"events":  s.opts.Store.ListEvents(store.EventFilter{SessionID: id}),
		"alerts":  s.opts.Store.ListAlerts(store.AlertFilter{SessionID: id}),
	})
}

func (s *Server) getSessionEvents(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	if _, ok := s.opts.Store.GetSession(id); !ok {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": s.opts.Store.ListEvents(store.EventFilter{SessionID: id})})
}

func (s *Server) getSessionEvidence(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	id := r.PathValue("id")
	pkg, ok := s.opts.Store.GetEvidence(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "evidence not found")
		return
	}
	verified := evidence.Verify(pkg) == nil
	writeJSON(w, http.StatusOK, map[string]any{"package": pkg, "verified": verified})
}

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	q := r.URL.Query()
	alerts := s.opts.Store.ListAlerts(store.AlertFilter{
		SessionID: q.Get("session_id"),
		AgentID:   q.Get("agent_id"),
		Status:    q.Get("status"),
		Severity:  q.Get("severity"),
	})
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request) {
	s.setAlertStatus(w, r, "acknowledged")
}

func (s *Server) resolveAlert(w http.ResponseWriter, r *http.Request) {
	s.setAlertStatus(w, r, "resolved")
}

func (s *Server) setAlertStatus(w http.ResponseWriter, r *http.Request, status string) {
	if !s.requireStore(w) {
		return
	}
	alert, err := s.opts.Store.SetAlertStatus(r.PathValue("id"), status)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "alert not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, alert)
}

func (s *Server) getInventory(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	if s.opts.Runtime != nil {
		writeJSON(w, http.StatusOK, map[string]any{"inventory": s.opts.Runtime.Inventory()})
		return
	}
	entries := inventory.Analyze(s.opts.Store.ListSessions(store.SessionFilter{}), s.opts.Store.ListEvents(store.EventFilter{}))
	writeJSON(w, http.StatusOK, map[string]any{"inventory": entries})
}

// ---------- approvals & evidence ----------

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": s.opts.Store.ListApprovals(r.URL.Query().Get("status"))})
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	var body struct {
		Decision string `json:"decision"`
		By       string `json:"by"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	approval, err := s.opts.Store.DecideApproval(r.PathValue("id"), body.Decision, body.By)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "approval not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "conflict", err.Error())
		default:
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, approval)
}

func (s *Server) getEvidence(w http.ResponseWriter, r *http.Request) {
	if !s.requireStore(w) {
		return
	}
	pkg, ok := s.opts.Store.GetEvidence(r.PathValue("sessionID"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "evidence not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"package": pkg, "verified": evidence.Verify(pkg) == nil})
}
