// Package model defines the unified data model shared by the Preflight Engine,
// the Runtime Engine and the Core control plane.
package model

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Severity is the normalized severity scale used by both engines.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

var severityOrder = map[Severity]int{
	SeverityCritical: 5,
	SeverityHigh:     4,
	SeverityMedium:   3,
	SeverityLow:      2,
	SeverityInfo:     1,
}

// Rank returns a numeric rank, critical=5 .. info=1.
func (s Severity) Rank() int {
	if r, ok := severityOrder[s]; ok {
		return r
	}
	return 0
}

// Valid reports whether the severity is part of the normalized scale.
func (s Severity) Valid() bool {
	_, ok := severityOrder[s]
	return ok
}

// ParseSeverity normalizes free-form input into a Severity.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "med", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// Verdict is the admission decision attached to an Agent Passport.
type Verdict string

const (
	VerdictPass        Verdict = "pass"
	VerdictConditional Verdict = "conditional"
	VerdictReject      Verdict = "reject"
)

// ScanKind identifies a Preflight Engine scanner module.
type ScanKind string

const (
	ScanKindAgent  ScanKind = "agent"
	ScanKindMCP    ScanKind = "mcp"
	ScanKindSkill  ScanKind = "skill"
	ScanKindModel  ScanKind = "model"
	ScanKindInfra  ScanKind = "infra"
	ScanKindBundle ScanKind = "bundle"
)

// ScanStatus is the lifecycle state of a Preflight scan run.
type ScanStatus string

const (
	ScanStatusQueued    ScanStatus = "queued"
	ScanStatusRunning   ScanStatus = "running"
	ScanStatusCompleted ScanStatus = "completed"
	ScanStatusFailed    ScanStatus = "failed"
)

// NewID returns a short, prefixed, collision-resistant identifier.
func NewID(prefix string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand is expected to be available; fall back to a timestamp.
		return prefix + "_" + strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000"), ".", "")
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// Agent is the logical agent registered in the control plane.
type Agent struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Team          string    `json:"team,omitempty"`
	Environment   string    `json:"environment,omitempty"`
	Framework     string    `json:"framework,omitempty"`
	ModelEndpoint string    `json:"model_endpoint,omitempty"`
	Description   string    `json:"description,omitempty"`
	Status        string    `json:"status"`
	Tags          []string  `json:"tags,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AgentVersion is an immutable version of an Agent.
type AgentVersion struct {
	ID         string    `json:"id"`
	AgentID    string    `json:"agent_id"`
	Version    string    `json:"version"`
	Entrypoint string    `json:"entrypoint,omitempty"`
	Model      string    `json:"model,omitempty"`
	Tools      []string  `json:"tools,omitempty"`
	MCPServers []string  `json:"mcp_servers,omitempty"`
	Skills     []string  `json:"skills,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// ScanRequest is the input to a Preflight Engine scan.
type ScanRequest struct {
	Kind         ScanKind          `json:"kind"`
	AgentID      string            `json:"agent_id,omitempty"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Target       string            `json:"target"`
	Options      map[string]string `json:"options,omitempty"`
}

// ScanSummary aggregates the findings of a scan run.
type ScanSummary struct {
	Total      int              `json:"total"`
	BySeverity map[Severity]int `json:"by_severity"`
	Verdict    Verdict          `json:"verdict,omitempty"`
	RiskScore  int              `json:"risk_score,omitempty"`
}

// ScanRun records one execution of a Preflight scanner.
type ScanRun struct {
	ID           string            `json:"id"`
	AgentID      string            `json:"agent_id,omitempty"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Kind         ScanKind          `json:"kind"`
	Target       string            `json:"target"`
	Options      map[string]string `json:"options,omitempty"`
	Status       ScanStatus        `json:"status"`
	Error        string            `json:"error,omitempty"`
	StartedAt    time.Time         `json:"started_at"`
	FinishedAt   time.Time         `json:"finished_at,omitempty"`
	Summary      ScanSummary       `json:"summary"`
}

// Finding is a normalized risk item produced by either engine.
type Finding struct {
	ID           string         `json:"id"`
	AgentID      string         `json:"agent_id,omitempty"`
	AgentVersion string         `json:"agent_version,omitempty"`
	ScanRunID    string         `json:"scan_run_id,omitempty"`
	SessionID    string         `json:"session_id,omitempty"`
	Source       string         `json:"source"` // preflight | runtime
	Engine       string         `json:"engine"` // agent | mcp | skill | model | infra | runtime
	RuleID       string         `json:"rule_id"`
	Title        string         `json:"title"`
	Description  string         `json:"description"`
	Severity     Severity       `json:"severity"`
	Category     string         `json:"category,omitempty"`
	Location     string         `json:"location,omitempty"`
	Evidence     map[string]any `json:"evidence,omitempty"`
	Remediation  string         `json:"remediation,omitempty"`
	Status       string         `json:"status"`
	CreatedAt    time.Time      `json:"created_at"`
}

// Passport is the tamper-evident admission record for an agent version.
type Passport struct {
	ID           string           `json:"id"`
	AgentID      string           `json:"agent_id"`
	AgentVersion string           `json:"agent_version,omitempty"`
	Verdict      Verdict          `json:"verdict"`
	RiskScore    int              `json:"risk_score"`
	Counts       map[Severity]int `json:"counts"`
	ScanRunIDs   []string         `json:"scan_run_ids,omitempty"`
	Digest       string           `json:"digest"`
	IssuedAt     time.Time        `json:"issued_at"`
}

// Session is a runtime execution session attributed to an agent process tree
// or LLM client.
type Session struct {
	ID             string    `json:"id"`
	AgentID        string    `json:"agent_id,omitempty"`
	AgentName      string    `json:"agent_name"`
	Host           string    `json:"host,omitempty"`
	User           string    `json:"user,omitempty"`
	RootPID        int       `json:"root_pid,omitempty"`
	RootCmd        string    `json:"root_cmd,omitempty"`
	Cgroup         string    `json:"cgroup,omitempty"`
	ModelEndpoints []string  `json:"model_endpoints,omitempty"`
	Shadow         bool      `json:"shadow"`
	Status         string    `json:"status"` // active | closed
	RiskScore      int       `json:"risk_score"`
	StartedAt      time.Time `json:"started_at"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	ClosedAt       time.Time `json:"closed_at,omitempty"`
}

// Event is a normalized runtime observation.
type Event struct {
	ID        string         `json:"id"`
	SessionID string         `json:"session_id,omitempty"`
	AgentID   string         `json:"agent_id,omitempty"`
	Host      string         `json:"host,omitempty"`
	Kind      string         `json:"kind"`
	Timestamp time.Time      `json:"timestamp"`
	PID       int            `json:"pid,omitempty"`
	PPID      int            `json:"ppid,omitempty"`
	RootPID   int            `json:"root_pid,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// Alert is a runtime detection raised by the Runtime Engine.
type Alert struct {
	ID          string         `json:"id"`
	SessionID   string         `json:"session_id,omitempty"`
	AgentID     string         `json:"agent_id,omitempty"`
	RuleID      string         `json:"rule_id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Severity    Severity       `json:"severity"`
	Category    string         `json:"category,omitempty"`
	Status      string         `json:"status"` // open | acknowledged | resolved
	Action      string         `json:"action,omitempty"`
	Evidence    map[string]any `json:"evidence,omitempty"`
	Remediation string         `json:"remediation,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// Approval is a human-in-the-loop decision request.
type Approval struct {
	ID          string    `json:"id"`
	SessionID   string    `json:"session_id,omitempty"`
	AlertID     string    `json:"alert_id,omitempty"`
	Action      string    `json:"action"`
	Target      string    `json:"target,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Status      string    `json:"status"` // pending | approved | denied
	RequestedAt time.Time `json:"requested_at"`
	DecidedAt   time.Time `json:"decided_at,omitempty"`
	DecidedBy   string    `json:"decided_by,omitempty"`
}

// EvidenceRecord is one link in a session's hash chain.
type EvidenceRecord struct {
	Index     int            `json:"index"`
	EventID   string         `json:"event_id,omitempty"`
	Kind      string         `json:"kind"`
	Timestamp time.Time      `json:"timestamp"`
	DataHash  string         `json:"data_hash"`
	PrevHash  string         `json:"prev_hash"`
	Hash      string         `json:"hash"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// EvidencePackage is the exportable evidence bundle for a session.
type EvidencePackage struct {
	SessionID   string           `json:"session_id"`
	AgentID     string           `json:"agent_id,omitempty"`
	Host        string           `json:"host,omitempty"`
	GeneratedAt time.Time        `json:"generated_at"`
	Records     []EvidenceRecord `json:"records"`
	RootHash    string           `json:"root_hash"`
}

// InventoryEntry summarizes runtime behavior for an agent or shadow process.
type InventoryEntry struct {
	Key            string    `json:"key"`
	AgentID        string    `json:"agent_id,omitempty"`
	AgentName      string    `json:"agent_name"`
	Host           string    `json:"host,omitempty"`
	Shadow         bool      `json:"shadow"`
	SessionIDs     []string  `json:"session_ids,omitempty"`
	Commands       []string  `json:"commands,omitempty"`
	Domains        []string  `json:"domains,omitempty"`
	Files          []string  `json:"files,omitempty"`
	ModelEndpoints []string  `json:"model_endpoints,omitempty"`
	Tools          []string  `json:"tools,omitempty"`
	RiskScore      int       `json:"risk_score"`
	LastSeenAt     time.Time `json:"last_seen_at"`
}

// Stats is a lightweight metrics snapshot exposed by the API.
type Stats struct {
	Agents           int `json:"agents"`
	ScanRuns         int `json:"scan_runs"`
	Findings         int `json:"findings"`
	Passports        int `json:"passports"`
	Sessions         int `json:"sessions"`
	ShadowSessions   int `json:"shadow_sessions"`
	Events           int `json:"events"`
	Alerts           int `json:"alerts"`
	OpenAlerts       int `json:"open_alerts"`
	Approvals        int `json:"approvals"`
	PendingApprovals int `json:"pending_approvals"`
}

// SeverityCounts counts findings by severity.
func SeverityCounts(findings []Finding) map[Severity]int {
	counts := map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     0,
		SeverityMedium:   0,
		SeverityLow:      0,
		SeverityInfo:     0,
	}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

// CanonicalJSON renders v as deterministic JSON (map keys are sorted by
// encoding/json) for hashing.
func CanonicalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
