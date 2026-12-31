// Package store provides a thread-safe, file-backed store for the unified
// Praesul data model. An empty path keeps everything in memory (useful for
// tests and ephemeral engine instances).
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrConflict = errors.New("conflict")
)

type snapshot struct {
	Agents    map[string]*model.Agent           `json:"agents"`
	Versions  map[string]*model.AgentVersion    `json:"versions"`
	ScanRuns  map[string]*model.ScanRun         `json:"scan_runs"`
	Findings  map[string]*model.Finding         `json:"findings"`
	Passports map[string]*model.Passport        `json:"passports"`
	Sessions  map[string]*model.Session         `json:"sessions"`
	Events    []model.Event                     `json:"events"`
	Alerts    map[string]*model.Alert           `json:"alerts"`
	Approvals map[string]*model.Approval        `json:"approvals"`
	Evidence  map[string]*model.EvidencePackage `json:"evidence"`
}

func newSnapshot() *snapshot {
	return &snapshot{
		Agents:    map[string]*model.Agent{},
		Versions:  map[string]*model.AgentVersion{},
		ScanRuns:  map[string]*model.ScanRun{},
		Findings:  map[string]*model.Finding{},
		Passports: map[string]*model.Passport{},
		Sessions:  map[string]*model.Session{},
		Events:    []model.Event{},
		Alerts:    map[string]*model.Alert{},
		Approvals: map[string]*model.Approval{},
		Evidence:  map[string]*model.EvidencePackage{},
	}
}

// Store is the shared persistence layer for both engines and the control plane.
type Store struct {
	mu   sync.RWMutex
	path string
	data *snapshot
}

// New opens (or creates) a store. If path is empty, the store is memory-only.
func New(path string) (*Store, error) {
	s := &Store{path: path, data: newSnapshot()}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read store: %w", err)
	}
	if len(b) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(b, s.data); err != nil {
		return nil, fmt.Errorf("parse store: %w", err)
	}
	s.ensureMaps()
	return s, nil
}

func (s *Store) ensureMaps() {
	d := s.data
	if d.Agents == nil {
		d.Agents = map[string]*model.Agent{}
	}
	if d.Versions == nil {
		d.Versions = map[string]*model.AgentVersion{}
	}
	if d.ScanRuns == nil {
		d.ScanRuns = map[string]*model.ScanRun{}
	}
	if d.Findings == nil {
		d.Findings = map[string]*model.Finding{}
	}
	if d.Passports == nil {
		d.Passports = map[string]*model.Passport{}
	}
	if d.Sessions == nil {
		d.Sessions = map[string]*model.Session{}
	}
	if d.Events == nil {
		d.Events = []model.Event{}
	}
	if d.Alerts == nil {
		d.Alerts = map[string]*model.Alert{}
	}
	if d.Approvals == nil {
		d.Approvals = map[string]*model.Approval{}
	}
	if d.Evidence == nil {
		d.Evidence = map[string]*model.EvidencePackage{}
	}
}

// Save persists the store to disk atomically.
func (s *Store) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if dir := filepath.Dir(s.path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create store dir: %w", err)
		}
	}
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode store: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write store: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("commit store: %w", err)
	}
	return nil
}

// ---------- Agents ----------

func (s *Store) CreateAgent(a model.Agent) (model.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = model.NewID("agent")
	}
	if _, ok := s.data.Agents[a.ID]; ok {
		return model.Agent{}, ErrExists
	}
	if a.Status == "" {
		a.Status = "registered"
	}
	a.CreatedAt = now
	a.UpdatedAt = now
	cp := a
	s.data.Agents[a.ID] = &cp
	if err := s.saveLocked(); err != nil {
		return model.Agent{}, err
	}
	return cp, nil
}

func (s *Store) GetAgent(id string) (model.Agent, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.data.Agents[id]
	if !ok {
		return model.Agent{}, false
	}
	return *a, true
}

// FindAgentByName returns the first agent whose name matches (case-insensitive).
func (s *Store) FindAgentByName(name string) (model.Agent, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Agents {
		if equalFold(a.Name, name) {
			return *a, true
		}
	}
	return model.Agent{}, false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func (s *Store) ListAgents() []model.Agent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Agent, 0, len(s.data.Agents))
	for _, a := range s.data.Agents {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) SetAgentStatus(id, status string) (model.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.data.Agents[id]
	if !ok {
		return model.Agent{}, ErrNotFound
	}
	a.Status = status
	a.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		return model.Agent{}, err
	}
	return *a, nil
}

// ---------- Agent versions ----------

func (s *Store) CreateVersion(v model.AgentVersion) (model.AgentVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data.Agents[v.AgentID]; !ok {
		return model.AgentVersion{}, fmt.Errorf("agent %q: %w", v.AgentID, ErrNotFound)
	}
	if v.Version == "" {
		return model.AgentVersion{}, errors.New("version is required")
	}
	if v.ID == "" {
		v.ID = v.AgentID + "@" + v.Version
	}
	if _, ok := s.data.Versions[v.ID]; ok {
		return model.AgentVersion{}, ErrExists
	}
	v.CreatedAt = time.Now().UTC()
	cp := v
	s.data.Versions[v.ID] = &cp
	if err := s.saveLocked(); err != nil {
		return model.AgentVersion{}, err
	}
	return cp, nil
}

func (s *Store) GetVersion(agentID, version string) (model.AgentVersion, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.data.Versions[agentID+"@"+version]
	if !ok {
		return model.AgentVersion{}, false
	}
	return *v, true
}

func (s *Store) ListVersions(agentID string) []model.AgentVersion {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.AgentVersion{}
	for _, v := range s.data.Versions {
		if agentID == "" || v.AgentID == agentID {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// ---------- Scan runs ----------

func (s *Store) PutScanRun(r model.ScanRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.ID == "" {
		r.ID = model.NewID("scan")
	}
	cp := r
	s.data.ScanRuns[r.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetScanRun(id string) (model.ScanRun, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.data.ScanRuns[id]
	if !ok {
		return model.ScanRun{}, false
	}
	return *r, true
}

func (s *Store) ListScanRuns(agentID string) []model.ScanRun {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.ScanRun{}
	for _, r := range s.data.ScanRuns {
		if agentID == "" || r.AgentID == agentID {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

// ---------- Findings ----------

func (s *Store) AddFindings(findings []model.Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, f := range findings {
		if f.ID == "" {
			f.ID = model.NewID("finding")
		}
		if f.Status == "" {
			f.Status = "open"
		}
		if f.CreatedAt.IsZero() {
			f.CreatedAt = now
		}
		cp := f
		s.data.Findings[cp.ID] = &cp
	}
	return s.saveLocked()
}

// FindingFilter selects findings. Empty fields are wildcards.
type FindingFilter struct {
	AgentID   string
	Source    string
	Engine    string
	ScanRunID string
	SessionID string
	Status    string
}

func (s *Store) ListFindings(f FindingFilter) []model.Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.Finding{}
	for _, x := range s.data.Findings {
		if f.AgentID != "" && x.AgentID != f.AgentID {
			continue
		}
		if f.Source != "" && x.Source != f.Source {
			continue
		}
		if f.Engine != "" && x.Engine != f.Engine {
			continue
		}
		if f.ScanRunID != "" && x.ScanRunID != f.ScanRunID {
			continue
		}
		if f.SessionID != "" && x.SessionID != f.SessionID {
			continue
		}
		if f.Status != "" && x.Status != f.Status {
			continue
		}
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) GetFinding(id string) (model.Finding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.data.Findings[id]
	if !ok {
		return model.Finding{}, false
	}
	return *f, true
}

func (s *Store) SetFindingStatus(id, status string) (model.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.data.Findings[id]
	if !ok {
		return model.Finding{}, ErrNotFound
	}
	f.Status = status
	if err := s.saveLocked(); err != nil {
		return model.Finding{}, err
	}
	return *f, nil
}

// ---------- Passports ----------

func (s *Store) PutPassport(p model.Passport) (model.Passport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		p.ID = model.NewID("passport")
	}
	if p.IssuedAt.IsZero() {
		p.IssuedAt = time.Now().UTC()
	}
	cp := p
	s.data.Passports[cp.ID] = &cp
	if err := s.saveLocked(); err != nil {
		return model.Passport{}, err
	}
	return cp, nil
}

// LatestPassport returns the newest passport for an agent, optionally scoped
// to a specific version.
func (s *Store) LatestPassport(agentID, agentVersion string) (model.Passport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best *model.Passport
	for _, p := range s.data.Passports {
		if p.AgentID != agentID {
			continue
		}
		if agentVersion != "" && p.AgentVersion != agentVersion {
			continue
		}
		if best == nil || p.IssuedAt.After(best.IssuedAt) {
			best = p
		}
	}
	if best == nil {
		return model.Passport{}, false
	}
	return *best, true
}

func (s *Store) ListPassports(agentID string) []model.Passport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.Passport{}
	for _, p := range s.data.Passports {
		if agentID == "" || p.AgentID == agentID {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt.After(out[j].IssuedAt) })
	return out
}

// ---------- Sessions ----------

func (s *Store) UpsertSession(sess model.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.ID == "" {
		sess.ID = model.NewID("sess")
	}
	cp := sess
	s.data.Sessions[cp.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetSession(id string) (model.Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.data.Sessions[id]
	if !ok {
		return model.Session{}, false
	}
	return *sess, true
}

type SessionFilter struct {
	AgentID    string
	ActiveOnly bool
	ShadowOnly bool
}

func (s *Store) ListSessions(f SessionFilter) []model.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.Session{}
	for _, sess := range s.data.Sessions {
		if f.AgentID != "" && sess.AgentID != f.AgentID {
			continue
		}
		if f.ActiveOnly && sess.Status != "active" {
			continue
		}
		if f.ShadowOnly && !sess.Shadow {
			continue
		}
		out = append(out, *sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

// ---------- Events ----------

func (s *Store) AddEvents(events []model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, ev := range events {
		if ev.ID == "" {
			ev.ID = model.NewID("evt")
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = now
		}
		s.data.Events = append(s.data.Events, ev)
	}
	return s.saveLocked()
}

type EventFilter struct {
	SessionID string
	AgentID   string
	Limit     int
}

func (s *Store) ListEvents(f EventFilter) []model.Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.Event{}
	for _, ev := range s.data.Events {
		if f.SessionID != "" && ev.SessionID != f.SessionID {
			continue
		}
		if f.AgentID != "" && ev.AgentID != f.AgentID {
			continue
		}
		out = append(out, ev)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Timestamp.Before(out[j].Timestamp) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out
}

// ---------- Alerts ----------

func (s *Store) AddAlert(a model.Alert) (model.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = model.NewID("alert")
	}
	if a.Status == "" {
		a.Status = "open"
	}
	a.CreatedAt = now
	a.UpdatedAt = now
	cp := a
	s.data.Alerts[cp.ID] = &cp
	if err := s.saveLocked(); err != nil {
		return model.Alert{}, err
	}
	return cp, nil
}

func (s *Store) GetAlert(id string) (model.Alert, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.data.Alerts[id]
	if !ok {
		return model.Alert{}, false
	}
	return *a, true
}

type AlertFilter struct {
	SessionID string
	AgentID   string
	Status    string
	Severity  string
}

func (s *Store) ListAlerts(f AlertFilter) []model.Alert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.Alert{}
	for _, a := range s.data.Alerts {
		if f.SessionID != "" && a.SessionID != f.SessionID {
			continue
		}
		if f.AgentID != "" && a.AgentID != f.AgentID {
			continue
		}
		if f.Status != "" && a.Status != f.Status {
			continue
		}
		if f.Severity != "" && string(a.Severity) != f.Severity {
			continue
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) SetAlertStatus(id, status string) (model.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.data.Alerts[id]
	if !ok {
		return model.Alert{}, ErrNotFound
	}
	a.Status = status
	a.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		return model.Alert{}, err
	}
	return *a, nil
}

// ---------- Approvals ----------

func (s *Store) CreateApproval(a model.Approval) (model.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.ID == "" {
		a.ID = model.NewID("approval")
	}
	if a.Status == "" {
		a.Status = "pending"
	}
	if a.RequestedAt.IsZero() {
		a.RequestedAt = time.Now().UTC()
	}
	cp := a
	s.data.Approvals[cp.ID] = &cp
	if err := s.saveLocked(); err != nil {
		return model.Approval{}, err
	}
	return cp, nil
}

func (s *Store) GetApproval(id string) (model.Approval, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.data.Approvals[id]
	if !ok {
		return model.Approval{}, false
	}
	return *a, true
}

func (s *Store) ListApprovals(status string) []model.Approval {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []model.Approval{}
	for _, a := range s.data.Approvals {
		if status != "" && a.Status != status {
			continue
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.After(out[j].RequestedAt) })
	return out
}

func (s *Store) DecideApproval(id, decision, by string) (model.Approval, error) {
	if decision != "approved" && decision != "denied" {
		return model.Approval{}, fmt.Errorf("decision must be approved or denied: %w", ErrConflict)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.data.Approvals[id]
	if !ok {
		return model.Approval{}, ErrNotFound
	}
	if a.Status != "pending" {
		return model.Approval{}, fmt.Errorf("approval already %s: %w", a.Status, ErrConflict)
	}
	a.Status = decision
	a.DecidedBy = by
	a.DecidedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		return model.Approval{}, err
	}
	return *a, nil
}

// ---------- Evidence ----------

func (s *Store) PutEvidence(pkg model.EvidencePackage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := pkg
	s.data.Evidence[pkg.SessionID] = &cp
	return s.saveLocked()
}

func (s *Store) GetEvidence(sessionID string) (model.EvidencePackage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.data.Evidence[sessionID]
	if !ok {
		return model.EvidencePackage{}, false
	}
	return *p, true
}

// ---------- Stats ----------

func (s *Store) Stats() model.Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := model.Stats{
		Agents:    len(s.data.Agents),
		ScanRuns:  len(s.data.ScanRuns),
		Findings:  len(s.data.Findings),
		Passports: len(s.data.Passports),
		Sessions:  len(s.data.Sessions),
		Events:    len(s.data.Events),
		Alerts:    len(s.data.Alerts),
		Approvals: len(s.data.Approvals),
	}
	for _, sess := range s.data.Sessions {
		if sess.Shadow {
			st.ShadowSessions++
		}
	}
	for _, a := range s.data.Alerts {
		if a.Status == "open" {
			st.OpenAlerts++
		}
	}
	for _, a := range s.data.Approvals {
		if a.Status == "pending" {
			st.PendingApprovals++
		}
	}
	return st
}
