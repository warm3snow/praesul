// Package attribution maps runtime events to agent sessions. It matches agent
// process signatures, inherits sessions across process trees and binds
// sessions to registered agents (or marks them as shadow agents).
package attribution

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

// Signature identifies an agent process by command-line or executable patterns.
type Signature struct {
	Name      string   `yaml:"name" json:"name"`
	Framework string   `yaml:"framework,omitempty" json:"framework,omitempty"`
	Patterns  []string `yaml:"patterns" json:"patterns"`
}

// DefaultSignatures covers common coding and autonomous agents. Matching is a
// case-insensitive substring match against the command line or executable name.
func DefaultSignatures() []Signature {
	return []Signature{
		{Name: "claude-code", Framework: "anthropic", Patterns: []string{"claude-code", "/claude ", "claude "}},
		{Name: "codex", Framework: "openai", Patterns: []string{"codex"}},
		{Name: "cursor-agent", Framework: "cursor", Patterns: []string{"cursor-agent"}},
		{Name: "gemini-cli", Framework: "google", Patterns: []string{"gemini-cli", "gemini "}},
		{Name: "opencode", Framework: "opencode", Patterns: []string{"opencode"}},
		{Name: "aider", Framework: "aider", Patterns: []string{"aider"}},
		{Name: "goose", Framework: "block", Patterns: []string{"goose"}},
		{Name: "langchain", Framework: "langchain", Patterns: []string{"langchain"}},
		{Name: "autogen", Framework: "autogen", Patterns: []string{"autogen"}},
		{Name: "crewai", Framework: "crewai", Patterns: []string{"crewai"}},
		{Name: "openai-agents", Framework: "openai", Patterns: []string{"openai-agents", "agents.run"}},
	}
}

// Observation is the attribution outcome for one event.
type Observation struct {
	Session    model.Session
	Attributed bool
	New        bool
	Closed     bool
}

type sessionState struct {
	session model.Session
}

// Tracker maintains the in-memory pid -> session mapping.
type Tracker struct {
	mu          sync.Mutex
	sigs        []Signature
	lookupAgent func(name string) (agentID string, ok bool)
	sessions    map[string]*sessionState
	byPID       map[int]string
	ppid        map[int]int
	named       map[string]string
	sessionTTL  time.Duration
}

// NewTracker creates a tracker. lookupAgent resolves an agent name to a
// registered agent ID; nil means every discovered agent is a shadow agent.
func NewTracker(sigs []Signature, lookupAgent func(name string) (string, bool)) *Tracker {
	if sigs == nil {
		sigs = DefaultSignatures()
	}
	return &Tracker{
		sigs:        sigs,
		lookupAgent: lookupAgent,
		sessions:    map[string]*sessionState{},
		byPID:       map[int]string{},
		ppid:        map[int]int{},
		named:       map[string]string{},
	}
}

// SetSessionTTL configures how long an active session may stay idle before
// CloseStale closes it. A non-positive duration disables stale reaping.
func (t *Tracker) SetSessionTTL(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessionTTL = d
}

// CloseStale closes active sessions that have not been seen within the TTL
// and returns the closed sessions. This recovers sessions whose process exit
// event was lost.
func (t *Tracker) CloseStale(now time.Time) []model.Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessionTTL <= 0 {
		return nil
	}
	var closed []model.Session
	for id, st := range t.sessions {
		if st.session.Status != "active" {
			continue
		}
		last := st.session.LastSeenAt
		if last.IsZero() {
			last = st.session.StartedAt
		}
		if now.Sub(last) < t.sessionTTL {
			continue
		}
		st.session.Status = "closed"
		st.session.ClosedAt = now
		closed = append(closed, st.session)
		for pid, sid := range t.byPID {
			if sid == id {
				delete(t.byPID, pid)
			}
		}
		for key, sid := range t.named {
			if sid == id {
				delete(t.named, key)
			}
		}
	}
	return closed
}

// Observe attributes an event and updates session lifecycle state.
func (t *Tracker) Observe(ev *model.Event) Observation {
	t.mu.Lock()
	defer t.mu.Unlock()

	switch ev.Kind {
	case "proc.exec", "proc.start":
		return t.observeExec(ev)
	case "proc.exit":
		return t.observeExit(ev)
	default:
		sid := ev.SessionID
		if sid != "" {
			if st, ok := t.sessions[sid]; ok {
				st.session.LastSeenAt = ev.Timestamp
				return Observation{Session: st.session, Attributed: true}
			}
		}
		if s, ok := ev.Data["session_id"].(string); ok && s != "" {
			if st, ok := t.sessions[s]; ok {
				st.session.LastSeenAt = ev.Timestamp
				return Observation{Session: st.session, Attributed: true}
			}
		}
		if ev.Kind == "llm.request" || ev.Kind == "llm.response" {
			if agent, _ := ev.Data["agent"].(string); agent != "" {
				return t.ensureNamedLocked(ev.Host, agent, ev.Timestamp)
			}
			if ev.PID == 0 {
				return t.ensureNamedLocked(ev.Host, "llm-client", ev.Timestamp)
			}
		}
		if sid, ok := t.lookupPIDLocked(ev.PID); ok {
			st := t.sessions[sid]
			st.session.LastSeenAt = ev.Timestamp
			return Observation{Session: st.session, Attributed: true}
		}
		return Observation{}
	}
}

func (t *Tracker) ensureNamedLocked(host, agentName string, ts time.Time) Observation {
	if agentName == "" {
		agentName = "llm-client"
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	key := host + "|" + agentName
	if sid, ok := t.named[key]; ok {
		if st, ok := t.sessions[sid]; ok && st.session.Status == "active" {
			st.session.LastSeenAt = ts
			return Observation{Session: st.session, Attributed: true}
		}
	}
	agentID, shadow := t.resolveAgent(agentName)
	sess := model.Session{
		ID:         model.NewID("sess"),
		AgentID:    agentID,
		AgentName:  agentName,
		Host:       host,
		Shadow:     shadow,
		Status:     "active",
		StartedAt:  ts,
		LastSeenAt: ts,
	}
	t.sessions[sess.ID] = &sessionState{session: sess}
	t.named[key] = sess.ID
	return Observation{Session: sess, Attributed: true, New: true}
}

func (t *Tracker) observeExec(ev *model.Event) Observation {
	cmdline, _ := ev.Data["cmdline"].(string)
	exe, _ := ev.Data["exe"].(string)
	pid := ev.PID
	if pid <= 0 {
		return Observation{}
	}
	ppid := ev.PPID
	if p, ok := ev.Data["ppid"].(float64); ok && p > 0 {
		ppid = int(p)
	}
	if ppid > 0 {
		t.ppid[pid] = ppid
	}
	// Already attributed (for example duplicate exec event).
	if sid, ok := t.byPID[pid]; ok {
		if st, ok := t.sessions[sid]; ok {
			st.session.LastSeenAt = ev.Timestamp
			return Observation{Session: st.session, Attributed: true}
		}
	}
	// Inherit from parent process session.
	if ppid > 0 {
		if sid, ok := t.lookupPIDLocked(ppid); ok {
			t.byPID[pid] = sid
			st := t.sessions[sid]
			st.session.LastSeenAt = ev.Timestamp
			return Observation{Session: st.session, Attributed: true}
		}
	}
	// Match agent signatures.
	if sig, ok := t.matchSignature(cmdline, exe); ok {
		agentID, shadow := t.resolveAgent(sig.Name)
		now := ev.Timestamp
		if now.IsZero() {
			now = time.Now().UTC()
		}
		sess := model.Session{
			ID:         model.NewID("sess"),
			AgentID:    agentID,
			AgentName:  sig.Name,
			Host:       ev.Host,
			RootPID:    pid,
			RootCmd:    cmdline,
			Shadow:     shadow,
			Status:     "active",
			StartedAt:  now,
			LastSeenAt: now,
		}
		if v, ok := ev.Data["user"].(string); ok {
			sess.User = v
		}
		if v, ok := ev.Data["cgroup"].(string); ok {
			sess.Cgroup = v
		}
		t.sessions[sess.ID] = &sessionState{session: sess}
		t.byPID[pid] = sess.ID
		return Observation{Session: sess, Attributed: true, New: true}
	}
	return Observation{}
}

func (t *Tracker) observeExit(ev *model.Event) Observation {
	pid := ev.PID
	if pid <= 0 {
		return Observation{}
	}
	sid, ok := t.byPID[pid]
	if !ok {
		return Observation{}
	}
	st, ok := t.sessions[sid]
	if !ok {
		return Observation{}
	}
	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if st.session.RootPID == pid {
		st.session.Status = "closed"
		st.session.ClosedAt = now
		delete(t.byPID, pid)
		return Observation{Session: st.session, Attributed: true, Closed: true}
	}
	delete(t.byPID, pid)
	return Observation{Session: st.session, Attributed: true}
}

// AddRisk increments a session's risk score (capped at 100) and returns it.
func (t *Tracker) AddRisk(sessionID string, delta int) (model.Session, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return model.Session{}, false
	}
	st.session.RiskScore += delta
	if st.session.RiskScore > 100 {
		st.session.RiskScore = 100
	}
	return st.session, true
}

func (t *Tracker) lookupPIDLocked(pid int) (string, bool) {
	cur := pid
	for i := 0; i < 16 && cur > 0; i++ {
		if sid, ok := t.byPID[cur]; ok {
			return sid, true
		}
		parent, ok := t.ppid[cur]
		if !ok || parent == cur {
			break
		}
		cur = parent
	}
	return "", false
}

func (t *Tracker) matchSignature(cmdline, exe string) (Signature, bool) {
	haystack := strings.ToLower(cmdline + " " + filepath.Base(exe))
	for _, sig := range t.sigs {
		for _, p := range sig.Patterns {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" && strings.Contains(haystack, p) {
				return sig, true
			}
		}
	}
	return Signature{}, false
}

func (t *Tracker) resolveAgent(name string) (string, bool) {
	if t.lookupAgent != nil {
		if id, ok := t.lookupAgent(name); ok && id != "" {
			return id, false
		}
	}
	return "", true
}
