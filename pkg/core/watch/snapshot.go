// Package watch provides interactive terminal dashboards for the Preflight
// Engine and Runtime Engine. It reads persisted state directly from the store
// and refreshes until the user quits.
package watch

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/runtime/inventory"
	"github.com/warm3snow/praesul/pkg/store"
)

// Count is a named counter used by dashboard panels.
type Count struct {
	Name  string
	Count int
}

// PreflightSnapshot is the dashboard view of Preflight Engine state.
type PreflightSnapshot struct {
	GeneratedAt time.Time
	Stats       model.Stats
	Agents      []model.Agent
	Runs        []model.ScanRun
	Findings    []model.Finding
	Passports   []model.Passport

	RunsByStatus       map[model.ScanStatus]int
	RunsByKind         map[model.ScanKind]int
	RunFindings        map[string]int
	FindingsBySeverity map[model.Severity]int
	FindingsByEngine   map[string]int
	FindingsByStatus   map[string]int
	TopRules           []Count
	PassportsByVerdict map[model.Verdict]int
	AgentNames         map[string]string
}

// RuntimeSnapshot is the dashboard view of Runtime Engine state.
type RuntimeSnapshot struct {
	GeneratedAt time.Time
	Stats       model.Stats
	Sessions    []model.Session
	Alerts      []model.Alert
	Approvals   []model.Approval
	Inventory   []model.InventoryEntry

	EventsTotal       int
	EventsSampled     int
	EventsByKind      []Count
	TopCommands       []Count
	TopPaths          []Count
	TopDomains        []Count
	TopTools          []Count
	AlertsBySeverity  map[model.Severity]int
	AlertsByStatus    map[string]int
	AlertsByRule      []Count
	ActiveSessions    int
	ShadowSessions    int
	PendingApprovals  int
	TopRiskSessions   []model.Session
	EventsSampleLimit int
}

// LoadPreflight reads and aggregates Preflight Engine data from the store.
func LoadPreflight(ctx context.Context, st *store.Store) (PreflightSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return PreflightSnapshot{}, err
	}
	snap := PreflightSnapshot{
		GeneratedAt:        time.Now().UTC(),
		Stats:              st.Stats(),
		Agents:             st.ListAgents(),
		Runs:               st.ListScanRuns(""),
		Findings:           st.ListFindings(store.FindingFilter{}),
		Passports:          st.ListPassports(""),
		RunsByStatus:       map[model.ScanStatus]int{},
		RunsByKind:         map[model.ScanKind]int{},
		RunFindings:        map[string]int{},
		FindingsBySeverity: map[model.Severity]int{},
		FindingsByEngine:   map[string]int{},
		FindingsByStatus:   map[string]int{},
		PassportsByVerdict: map[model.Verdict]int{},
		AgentNames:         map[string]string{},
	}
	for _, a := range snap.Agents {
		snap.AgentNames[a.ID] = a.Name
	}
	for _, r := range snap.Runs {
		snap.RunsByStatus[r.Status]++
		snap.RunsByKind[r.Kind]++
	}
	ruleCounts := map[string]int{}
	for _, f := range snap.Findings {
		snap.FindingsBySeverity[f.Severity]++
		if f.Engine != "" {
			snap.FindingsByEngine[f.Engine]++
		}
		if f.Status != "" {
			snap.FindingsByStatus[f.Status]++
		}
		if f.ScanRunID != "" {
			snap.RunFindings[f.ScanRunID]++
		}
		if f.RuleID != "" {
			ruleCounts[f.RuleID]++
		}
	}
	snap.TopRules = topCounts(ruleCounts, 10)
	for _, p := range snap.Passports {
		snap.PassportsByVerdict[p.Verdict]++
	}
	return snap, nil
}

// LoadRuntime reads and aggregates Runtime Engine data from the store. Events
// are sampled from the most recent EventsSampleLimit records for analysis.
func LoadRuntime(ctx context.Context, st *store.Store) (RuntimeSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return RuntimeSnapshot{}, err
	}
	const eventSampleLimit = 2000
	stats := st.Stats()
	sessions := st.ListSessions(store.SessionFilter{})
	alerts := st.ListAlerts(store.AlertFilter{})
	approvals := st.ListApprovals("")
	events := st.ListEvents(store.EventFilter{Limit: eventSampleLimit})
	entries := inventory.Analyze(sessions, events)

	snap := RuntimeSnapshot{
		GeneratedAt:       time.Now().UTC(),
		Stats:             stats,
		Sessions:          sessions,
		Alerts:            alerts,
		Approvals:         approvals,
		Inventory:         entries,
		EventsTotal:       stats.Events,
		EventsSampled:     len(events),
		AlertsBySeverity:  map[model.Severity]int{},
		AlertsByStatus:    map[string]int{},
		EventsSampleLimit: eventSampleLimit,
	}
	for _, s := range sessions {
		if s.Status == "active" {
			snap.ActiveSessions++
		}
		if s.Shadow {
			snap.ShadowSessions++
		}
	}
	topRisk := append([]model.Session(nil), sessions...)
	sort.SliceStable(topRisk, func(i, j int) bool {
		if topRisk[i].RiskScore != topRisk[j].RiskScore {
			return topRisk[i].RiskScore > topRisk[j].RiskScore
		}
		return topRisk[i].LastSeenAt.After(topRisk[j].LastSeenAt)
	})
	snap.TopRiskSessions = topRisk

	kindCounts := map[string]int{}
	cmdCounts := map[string]int{}
	pathCounts := map[string]int{}
	domainCounts := map[string]int{}
	for _, ev := range events {
		kindCounts[ev.Kind]++
		switch {
		case ev.Kind == "proc.exec":
			if v := stringValue(ev.Data["cmdline"]); v != "" {
				cmdCounts[v]++
			}
		case strings.HasPrefix(ev.Kind, "file."):
			if v := stringValue(ev.Data["path"]); v != "" {
				pathCounts[v]++
			}
		case ev.Kind == "net.connect" || ev.Kind == "dns.query":
			v := stringValue(ev.Data["domain"])
			if v == "" {
				v = stringValue(ev.Data["remote"])
			}
			if v == "" {
				v = stringValue(ev.Data["host"])
			}
			if v != "" {
				domainCounts[v]++
			}
		}
	}
	snap.EventsByKind = topCounts(kindCounts, 0)
	snap.TopCommands = topCounts(cmdCounts, 10)
	snap.TopPaths = topCounts(pathCounts, 10)
	snap.TopDomains = topCounts(domainCounts, 10)

	toolCounts := map[string]int{}
	for _, e := range entries {
		for _, tool := range e.Tools {
			toolCounts[tool]++
		}
	}
	snap.TopTools = topCounts(toolCounts, 10)

	alertRuleCounts := map[string]int{}
	for _, a := range alerts {
		snap.AlertsBySeverity[a.Severity]++
		if a.Status != "" {
			snap.AlertsByStatus[a.Status]++
		}
		if a.RuleID != "" {
			alertRuleCounts[a.RuleID]++
		}
	}
	snap.AlertsByRule = topCounts(alertRuleCounts, 10)
	for _, a := range approvals {
		if a.Status == "pending" {
			snap.PendingApprovals++
		}
	}
	return snap, nil
}

func stringValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []byte:
		return strings.TrimSpace(string(x))
	default:
		return ""
	}
}

func topCounts(m map[string]int, limit int) []Count {
	out := make([]Count, 0, len(m))
	for name, n := range m {
		if n <= 0 {
			continue
		}
		out = append(out, Count{Name: name, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
