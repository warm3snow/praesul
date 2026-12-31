// Package store provides the shared persistence layer for the Preflight
// Engine, the Runtime Engine and the Core control plane. It is backed by GORM
// and supports SQLite (development/tests, pure-Go driver) and PostgreSQL
// (production). An empty path opens an in-memory SQLite database.
package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"

	"github.com/warm3snow/praesul/pkg/model"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrConflict = errors.New("conflict")
)

// Options configures a Store connection.
type Options struct {
	// Driver is "sqlite" or "postgres". When empty it is inferred from DSN.
	Driver string
	// DSN is a SQLite path (empty means in-memory) or a PostgreSQL URL.
	DSN string
	// MaxOpenConns overrides the default connection pool size.
	MaxOpenConns int
}

// Store is the shared persistence layer for both engines and the control plane.
type Store struct {
	db *gorm.DB
}

// Open opens a store using explicit options.
func Open(opts Options) (*Store, error) {
	driver := strings.ToLower(strings.TrimSpace(opts.Driver))
	dsn := strings.TrimSpace(opts.DSN)
	if driver == "" {
		driver = inferDriver(dsn)
	}
	var dialector gorm.Dialector
	switch driver {
	case "sqlite", "sqlite3":
		if dsn == "" {
			dsn = ":memory:"
		} else if !strings.HasPrefix(dsn, "file:") {
			if dir := filepath.Dir(dsn); dir != "." && dir != "" {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					return nil, fmt.Errorf("create store dir: %w", err)
				}
			}
		}
		dialector = sqlite.Open(dsn)
	case "postgres", "postgresql":
		if dsn == "" {
			return nil, errors.New("postgres DSN is required")
		}
		dialector = postgres.Open(dsn)
	default:
		return nil, fmt.Errorf("unsupported store driver %q", driver)
	}

	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	db, err := gorm.Open(dialector, cfg)
	if err != nil {
		return nil, fmt.Errorf("open %s store: %w", driver, err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("store db handle: %w", err)
	}
	if driver == "postgres" || driver == "postgresql" {
		max := opts.MaxOpenConns
		if max <= 0 {
			max = 20
		}
		sqlDB.SetMaxOpenConns(max)
		sqlDB.SetMaxIdleConns(max / 2)
	} else {
		// SQLite serializes writers; a single connection avoids "database is
		// locked" and keeps in-memory databases consistent.
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
		if dsn != ":memory:" && !strings.Contains(dsn, "mode=memory") {
			_ = db.Exec("PRAGMA journal_mode=WAL").Error
			_ = db.Exec("PRAGMA busy_timeout=5000").Error
		}
	}

	s := &Store{db: db}
	if err := s.initSchema(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return s, nil
}

func inferDriver(dsn string) string {
	lower := strings.ToLower(dsn)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return "postgres"
	}
	return "sqlite"
}

// New opens a store. An empty path opens an in-memory SQLite database, a
// postgres:// DSN opens PostgreSQL and any other value is a SQLite file path.
func New(path string) (*Store, error) {
	return Open(Options{DSN: path})
}

func (s *Store) initSchema() error {
	if err := s.db.AutoMigrate(
		&model.Agent{},
		&model.AgentVersion{},
		&model.ScanRun{},
		&model.Finding{},
		&model.Passport{},
		&model.Session{},
		&model.Event{},
		&model.Alert{},
		&model.Approval{},
		&model.EvidencePackage{},
	); err != nil {
		return fmt.Errorf("initialize store schema: %w", err)
	}
	return nil
}

// Close releases the underlying database connections.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("store is not configured")
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// ---------- Agents ----------

func (s *Store) CreateAgent(a model.Agent) (model.Agent, error) {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = model.NewID("agent")
	}
	if a.Status == "" {
		a.Status = "registered"
	}
	a.CreatedAt = now
	a.UpdatedAt = now
	res := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&a)
	if res.Error != nil {
		return model.Agent{}, res.Error
	}
	if res.RowsAffected == 0 {
		return model.Agent{}, ErrExists
	}
	return a, nil
}

func (s *Store) GetAgent(id string) (model.Agent, bool) {
	var a model.Agent
	if err := s.db.First(&a, "id = ?", id).Error; err != nil {
		return model.Agent{}, false
	}
	return a, true
}

// FindAgentByName returns the first agent whose name matches (case-insensitive).
func (s *Store) FindAgentByName(name string) (model.Agent, bool) {
	var a model.Agent
	if err := s.db.Where("LOWER(name) = ?", strings.ToLower(name)).Order("created_at ASC").First(&a).Error; err != nil {
		return model.Agent{}, false
	}
	return a, true
}

func (s *Store) ListAgents() []model.Agent {
	out := []model.Agent{}
	_ = s.db.Order("created_at ASC").Find(&out).Error
	return out
}

// ---------- Agent versions ----------

func (s *Store) CreateVersion(v model.AgentVersion) (model.AgentVersion, error) {
	if _, ok := s.GetAgent(v.AgentID); !ok {
		return model.AgentVersion{}, fmt.Errorf("agent %q: %w", v.AgentID, ErrNotFound)
	}
	if v.Version == "" {
		return model.AgentVersion{}, errors.New("version is required")
	}
	if v.ID == "" {
		v.ID = v.AgentID + "@" + v.Version
	}
	v.CreatedAt = time.Now().UTC()
	res := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&v)
	if res.Error != nil {
		return model.AgentVersion{}, res.Error
	}
	if res.RowsAffected == 0 {
		return model.AgentVersion{}, ErrExists
	}
	return v, nil
}

func (s *Store) ListVersions(agentID string) []model.AgentVersion {
	out := []model.AgentVersion{}
	q := s.db.Model(&model.AgentVersion{})
	if agentID != "" {
		q = q.Where("agent_id = ?", agentID)
	}
	_ = q.Order("created_at DESC").Find(&out).Error
	return out
}

// ---------- Scan runs ----------

func (s *Store) PutScanRun(r model.ScanRun) error {
	if r.ID == "" {
		r.ID = model.NewID("scan")
	}
	return s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&r).Error
}

func (s *Store) GetScanRun(id string) (model.ScanRun, bool) {
	var r model.ScanRun
	if err := s.db.First(&r, "id = ?", id).Error; err != nil {
		return model.ScanRun{}, false
	}
	return r, true
}

func (s *Store) ListScanRuns(agentID string) []model.ScanRun {
	out := []model.ScanRun{}
	q := s.db.Model(&model.ScanRun{})
	if agentID != "" {
		q = q.Where("agent_id = ?", agentID)
	}
	_ = q.Order("started_at DESC").Find(&out).Error
	return out
}

// ---------- Findings ----------

func (s *Store) AddFindings(findings []model.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	now := time.Now().UTC()
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = model.NewID("finding")
		}
		if findings[i].Status == "" {
			findings[i].Status = "open"
		}
		if findings[i].CreatedAt.IsZero() {
			findings[i].CreatedAt = now
		}
	}
	return s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&findings).Error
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
	out := []model.Finding{}
	q := s.db.Model(&model.Finding{})
	if f.AgentID != "" {
		q = q.Where("agent_id = ?", f.AgentID)
	}
	if f.Source != "" {
		q = q.Where("source = ?", f.Source)
	}
	if f.Engine != "" {
		q = q.Where("engine = ?", f.Engine)
	}
	if f.ScanRunID != "" {
		q = q.Where("scan_run_id = ?", f.ScanRunID)
	}
	if f.SessionID != "" {
		q = q.Where("session_id = ?", f.SessionID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	_ = q.Order("created_at DESC").Order("id ASC").Find(&out).Error
	return out
}

// ---------- Passports ----------

func (s *Store) PutPassport(p model.Passport) (model.Passport, error) {
	if p.ID == "" {
		p.ID = model.NewID("passport")
	}
	if p.IssuedAt.IsZero() {
		p.IssuedAt = time.Now().UTC()
	}
	if err := s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&p).Error; err != nil {
		return model.Passport{}, err
	}
	return p, nil
}

// ListPassports returns passports newest first, optionally filtered by agent.
func (s *Store) ListPassports(agentID string) []model.Passport {
	out := []model.Passport{}
	q := s.db.Model(&model.Passport{})
	if agentID != "" {
		q = q.Where("agent_id = ?", agentID)
	}
	_ = q.Order("issued_at DESC").Find(&out).Error
	return out
}

// LatestPassport returns the newest passport for an agent, optionally scoped
// to a specific version.
func (s *Store) LatestPassport(agentID, agentVersion string) (model.Passport, bool) {
	var p model.Passport
	q := s.db.Model(&model.Passport{}).Where("agent_id = ?", agentID)
	if agentVersion != "" {
		q = q.Where("agent_version = ?", agentVersion)
	}
	if err := q.Order("issued_at DESC").First(&p).Error; err != nil {
		return model.Passport{}, false
	}
	return p, true
}

// ---------- Sessions ----------

func (s *Store) UpsertSession(sess model.Session) error {
	if sess.ID == "" {
		sess.ID = model.NewID("sess")
	}
	return s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&sess).Error
}

func (s *Store) GetSession(id string) (model.Session, bool) {
	var sess model.Session
	if err := s.db.First(&sess, "id = ?", id).Error; err != nil {
		return model.Session{}, false
	}
	return sess, true
}

type SessionFilter struct {
	AgentID    string
	ActiveOnly bool
	ShadowOnly bool
}

func (s *Store) ListSessions(f SessionFilter) []model.Session {
	out := []model.Session{}
	q := s.db.Model(&model.Session{})
	if f.AgentID != "" {
		q = q.Where("agent_id = ?", f.AgentID)
	}
	if f.ActiveOnly {
		q = q.Where("status = ?", "active")
	}
	if f.ShadowOnly {
		q = q.Where("shadow = ?", true)
	}
	_ = q.Order("started_at DESC").Find(&out).Error
	return out
}

// ---------- Events ----------

func (s *Store) AddEvents(events []model.Event) error {
	if len(events) == 0 {
		return nil
	}
	now := time.Now().UTC()
	for i := range events {
		if events[i].ID == "" {
			events[i].ID = model.NewID("evt")
		}
		if events[i].Timestamp.IsZero() {
			events[i].Timestamp = now
		}
	}
	return s.db.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(events, 200).Error
}

type EventFilter struct {
	SessionID string
	AgentID   string
	Limit     int
}

func (s *Store) ListEvents(f EventFilter) []model.Event {
	out := []model.Event{}
	q := s.db.Model(&model.Event{})
	if f.SessionID != "" {
		q = q.Where("session_id = ?", f.SessionID)
	}
	if f.AgentID != "" {
		q = q.Where("agent_id = ?", f.AgentID)
	}
	if f.Limit > 0 {
		q = q.Order("timestamp DESC").Order("id DESC").Limit(f.Limit)
		if err := q.Find(&out).Error; err != nil {
			return []model.Event{}
		}
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		return out
	}
	_ = q.Order("timestamp ASC").Order("id ASC").Find(&out).Error
	return out
}

// ---------- Alerts ----------

func (s *Store) AddAlert(a model.Alert) (model.Alert, error) {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = model.NewID("alert")
	}
	if a.Status == "" {
		a.Status = "open"
	}
	a.CreatedAt = now
	a.UpdatedAt = now
	if err := s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&a).Error; err != nil {
		return model.Alert{}, err
	}
	return a, nil
}

func (s *Store) GetAlert(id string) (model.Alert, bool) {
	var a model.Alert
	if err := s.db.First(&a, "id = ?", id).Error; err != nil {
		return model.Alert{}, false
	}
	return a, true
}

type AlertFilter struct {
	SessionID string
	AgentID   string
	Status    string
	Severity  string
}

func (s *Store) ListAlerts(f AlertFilter) []model.Alert {
	out := []model.Alert{}
	q := s.db.Model(&model.Alert{})
	if f.SessionID != "" {
		q = q.Where("session_id = ?", f.SessionID)
	}
	if f.AgentID != "" {
		q = q.Where("agent_id = ?", f.AgentID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Severity != "" {
		q = q.Where("severity = ?", f.Severity)
	}
	_ = q.Order("created_at DESC").Find(&out).Error
	return out
}

func (s *Store) SetAlertStatus(id, status string) (model.Alert, error) {
	res := s.db.Model(&model.Alert{}).Where("id = ?", id).Updates(map[string]any{
		"status": status, "updated_at": time.Now().UTC(),
	})
	if res.Error != nil {
		return model.Alert{}, res.Error
	}
	if res.RowsAffected == 0 {
		return model.Alert{}, ErrNotFound
	}
	a, ok := s.GetAlert(id)
	if !ok {
		return model.Alert{}, ErrNotFound
	}
	return a, nil
}

// ---------- Approvals ----------

func (s *Store) CreateApproval(a model.Approval) (model.Approval, error) {
	if a.ID == "" {
		a.ID = model.NewID("approval")
	}
	if a.Status == "" {
		a.Status = "pending"
	}
	if a.RequestedAt.IsZero() {
		a.RequestedAt = time.Now().UTC()
	}
	if err := s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&a).Error; err != nil {
		return model.Approval{}, err
	}
	return a, nil
}

func (s *Store) ListApprovals(status string) []model.Approval {
	out := []model.Approval{}
	q := s.db.Model(&model.Approval{})
	if status != "" {
		q = q.Where("status = ?", status)
	}
	_ = q.Order("requested_at DESC").Find(&out).Error
	return out
}

func (s *Store) DecideApproval(id, decision, by string) (model.Approval, error) {
	if decision != "approved" && decision != "denied" {
		return model.Approval{}, fmt.Errorf("decision must be approved or denied: %w", ErrConflict)
	}
	var out model.Approval
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.First(&out, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return err
		}
		if out.Status != "pending" {
			return fmt.Errorf("approval already %s: %w", out.Status, ErrConflict)
		}
		now := time.Now().UTC()
		res := tx.Model(&model.Approval{}).
			Where("id = ? AND status = ?", id, "pending").
			Updates(map[string]any{"status": decision, "decided_by": by, "decided_at": now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("approval already %s: %w", out.Status, ErrConflict)
		}
		out.Status = decision
		out.DecidedBy = by
		out.DecidedAt = now
		return nil
	})
	if err != nil {
		return model.Approval{}, err
	}
	return out, nil
}

// ---------- Evidence ----------

func (s *Store) PutEvidence(pkg model.EvidencePackage) error {
	return s.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&pkg).Error
}

func (s *Store) GetEvidence(sessionID string) (model.EvidencePackage, bool) {
	var p model.EvidencePackage
	if err := s.db.First(&p, "session_id = ?", sessionID).Error; err != nil {
		return model.EvidencePackage{}, false
	}
	return p, true
}

// ---------- Stats ----------

func count(q *gorm.DB) int {
	var n int64
	_ = q.Count(&n).Error
	return int(n)
}

func (s *Store) Stats() model.Stats {
	return model.Stats{
		Agents:           count(s.db.Model(&model.Agent{})),
		ScanRuns:         count(s.db.Model(&model.ScanRun{})),
		Findings:         count(s.db.Model(&model.Finding{})),
		Passports:        count(s.db.Model(&model.Passport{})),
		Sessions:         count(s.db.Model(&model.Session{})),
		Events:           count(s.db.Model(&model.Event{})),
		Alerts:           count(s.db.Model(&model.Alert{})),
		Approvals:        count(s.db.Model(&model.Approval{})),
		ShadowSessions:   count(s.db.Model(&model.Session{}).Where("shadow = ?", true)),
		OpenAlerts:       count(s.db.Model(&model.Alert{}).Where("status = ?", "open")),
		PendingApprovals: count(s.db.Model(&model.Approval{}).Where("status = ?", "pending")),
	}
}
