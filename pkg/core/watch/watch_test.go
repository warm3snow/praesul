package watch

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/store"
)

func seedPreflight(t *testing.T) (*store.Store, string) {
	t.Helper()
	st, err := store.New("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	agent, err := st.CreateAgent(model.Agent{Name: "alpha-bot", Team: "sec"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.PutScanRun(model.ScanRun{
		ID: "scan_1", AgentID: agent.ID, AgentVersion: "1.0.0", Kind: model.ScanKindMCP,
		Target: "/tmp/mcp.json", Status: model.ScanStatusCompleted, StartedAt: now,
		Summary: model.ScanSummary{Total: 2, Verdict: model.VerdictConditional, RiskScore: 30},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutScanRun(model.ScanRun{
		ID: "scan_2", Kind: model.ScanKindSkill, Target: "/tmp/skill",
		Status: model.ScanStatusFailed, Error: "boom", StartedAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFindings([]model.Finding{
		{ID: "f1", AgentID: agent.ID, ScanRunID: "scan_1", Source: "preflight", Engine: "mcp", RuleID: "PF-MCP-001", Title: "Dangerous launcher", Severity: model.SeverityHigh, Status: "open"},
		{ID: "f2", AgentID: agent.ID, ScanRunID: "scan_1", Source: "preflight", Engine: "mcp", RuleID: "PF-MCP-001", Title: "Dangerous launcher", Severity: model.SeverityMedium, Status: "open"},
		{ID: "f3", AgentID: agent.ID, ScanRunID: "scan_2", Source: "preflight", Engine: "skill", RuleID: "PF-SKILL-001", Title: "Hidden instruction", Severity: model.SeverityCritical, Status: "open"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutPassport(model.Passport{ID: "p1", AgentID: agent.ID, AgentVersion: "1.0.0", Verdict: model.VerdictConditional, RiskScore: 30, IssuedAt: now}); err != nil {
		t.Fatal(err)
	}
	return st, agent.ID
}

func TestPreflightSnapshotAndRender(t *testing.T) {
	st, agentID := seedPreflight(t)
	snap, err := LoadPreflight(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if snap.RunsByStatus[model.ScanStatusCompleted] != 1 || snap.RunsByStatus[model.ScanStatusFailed] != 1 {
		t.Fatalf("unexpected runs by status: %+v", snap.RunsByStatus)
	}
	if snap.RunsByKind[model.ScanKindMCP] != 1 || snap.RunsByKind[model.ScanKindSkill] != 1 {
		t.Fatalf("unexpected runs by kind: %+v", snap.RunsByKind)
	}
	if snap.FindingsBySeverity[model.SeverityHigh] != 1 || snap.FindingsBySeverity[model.SeverityCritical] != 1 {
		t.Fatalf("unexpected findings by severity: %+v", snap.FindingsBySeverity)
	}
	if snap.FindingsByEngine["mcp"] != 2 || snap.FindingsByEngine["skill"] != 1 {
		t.Fatalf("unexpected findings by engine: %+v", snap.FindingsByEngine)
	}
	if len(snap.TopRules) == 0 || snap.TopRules[0].Name != "PF-MCP-001" || snap.TopRules[0].Count != 2 {
		t.Fatalf("unexpected top rules: %+v", snap.TopRules)
	}
	if snap.RunFindings["scan_1"] != 2 || snap.PassportsByVerdict[model.VerdictConditional] != 1 {
		t.Fatalf("unexpected aggregates: runs=%+v passports=%+v", snap.RunFindings, snap.PassportsByVerdict)
	}
	if snap.AgentNames[agentID] != "alpha-bot" {
		t.Fatalf("agent name missing: %+v", snap.AgentNames)
	}
	for tab := 0; tab < 4; tab++ {
		out := RenderPreflight(snap, 120, 35, tab, time.Second, true)
		if !strings.Contains(out, "Preflight Engine") {
			t.Fatalf("tab %d missing title: %s", tab, out)
		}
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("tab %d contains ANSI codes in no-color mode", tab)
		}
	}
	overview := RenderPreflight(snap, 120, 35, 0, time.Second, true)
	if !strings.Contains(overview, "alpha-bot") && !strings.Contains(overview, "PF-MCP-001") {
		t.Fatalf("overview missing analysis: %s", overview)
	}
	scans := RenderPreflight(snap, 120, 35, 1, time.Second, true)
	if !strings.Contains(scans, "scan_1") || !strings.Contains(scans, "conditional") {
		t.Fatalf("scans tab missing data: %s", scans)
	}
	findings := RenderPreflight(snap, 120, 35, 2, time.Second, true)
	if !strings.Contains(findings, "PF-MCP-001") || !strings.Contains(findings, "Dangerous launcher") {
		t.Fatalf("findings tab missing data: %s", findings)
	}
	passports := RenderPreflight(snap, 120, 35, 3, time.Second, true)
	if !strings.Contains(passports, "alpha-bot") || !strings.Contains(passports, "conditional") {
		t.Fatalf("passports tab missing data: %s", passports)
	}
	// Small terminal must not panic or exceed width.
	small := RenderPreflight(snap, 60, 12, 0, time.Second, true)
	for _, line := range strings.Split(small, "\n") {
		if visibleLen(line) > 60 {
			t.Fatalf("line exceeds width: %q (%d)", line, visibleLen(line))
		}
	}
}

func seedRuntime(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	if err := st.UpsertSession(model.Session{
		ID: "sess_1", AgentName: "claude-code", Host: "host-1", Status: "active",
		RootPID: 100, RiskScore: 40, StartedAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSession(model.Session{
		ID: "sess_2", AgentName: "shadow-agent", Host: "host-1", Status: "active",
		Shadow: true, RootPID: 200, RiskScore: 80, StartedAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	events := []model.Event{
		{ID: "e1", SessionID: "sess_1", Kind: "proc.exec", Timestamp: now, PID: 100, Data: map[string]any{"cmdline": "ls -la /tmp"}},
		{ID: "e2", SessionID: "sess_1", Kind: "file.open", Timestamp: now.Add(time.Second), PID: 100, Data: map[string]any{"path": "/home/dev/.ssh/id_rsa"}},
		{ID: "e3", SessionID: "sess_2", Kind: "net.connect", Timestamp: now.Add(2 * time.Second), PID: 200, Data: map[string]any{"domain": "api.example.com", "remote": "api.example.com:443"}},
		{ID: "e4", SessionID: "sess_2", Kind: "llm.request", Timestamp: now.Add(3 * time.Second), PID: 200, Data: map[string]any{"model": "gpt-4o", "tool_names": "shell,http"}},
	}
	if err := st.AddEvents(events); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAlert(model.Alert{
		ID: "a1", SessionID: "sess_2", RuleID: "RT-FILE-001", Title: "Credential access",
		Severity: model.SeverityHigh, Status: "open", Action: "alert",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateApproval(model.Approval{ID: "ap1", SessionID: "sess_2", Action: "review", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestRuntimeSnapshotAndRender(t *testing.T) {
	st := seedRuntime(t)
	snap, err := LoadRuntime(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ActiveSessions != 2 || snap.ShadowSessions != 1 {
		t.Fatalf("unexpected session counts: active=%d shadow=%d", snap.ActiveSessions, snap.ShadowSessions)
	}
	if snap.EventsTotal != 4 || snap.EventsSampled != 4 {
		t.Fatalf("unexpected event counts: total=%d sampled=%d", snap.EventsTotal, snap.EventsSampled)
	}
	if snap.PendingApprovals != 1 || snap.AlertsBySeverity[model.SeverityHigh] != 1 {
		t.Fatalf("unexpected alert/approval aggregates: %+v %+v", snap.AlertsBySeverity, snap.PendingApprovals)
	}
	if len(snap.TopCommands) == 0 || snap.TopCommands[0].Name != "ls -la /tmp" {
		t.Fatalf("unexpected top commands: %+v", snap.TopCommands)
	}
	if len(snap.TopPaths) == 0 || snap.TopPaths[0].Name != "/home/dev/.ssh/id_rsa" {
		t.Fatalf("unexpected top paths: %+v", snap.TopPaths)
	}
	if len(snap.TopDomains) == 0 || snap.TopDomains[0].Name != "api.example.com" {
		t.Fatalf("unexpected top domains: %+v", snap.TopDomains)
	}
	if len(snap.TopTools) != 2 {
		t.Fatalf("unexpected top tools: %+v", snap.TopTools)
	}
	if len(snap.TopRiskSessions) == 0 || snap.TopRiskSessions[0].ID != "sess_2" {
		t.Fatalf("unexpected top risk sessions: %+v", snap.TopRiskSessions)
	}
	for tab := 0; tab < 5; tab++ {
		out := RenderRuntime(snap, 120, 35, tab, time.Second, true)
		if !strings.Contains(out, "Runtime Engine") {
			t.Fatalf("tab %d missing title: %s", tab, out)
		}
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("tab %d contains ANSI codes in no-color mode", tab)
		}
	}
	if out := RenderRuntime(snap, 120, 35, 1, time.Second, true); !strings.Contains(out, "shadow-agent") {
		t.Fatalf("sessions tab missing data: %s", out)
	}
	if out := RenderRuntime(snap, 120, 35, 2, time.Second, true); !strings.Contains(out, "RT-FILE-001") {
		t.Fatalf("alerts tab missing data: %s", out)
	}
	if out := RenderRuntime(snap, 120, 35, 3, time.Second, true); !strings.Contains(out, "Top commands") || !strings.Contains(out, "ls -la /tmp") {
		t.Fatalf("activity tab missing data: %s", out)
	}
	if out := RenderRuntime(snap, 120, 35, 4, time.Second, true); !strings.Contains(out, "Inventory") || !strings.Contains(out, "shadow-agent") {
		t.Fatalf("inventory tab missing data: %s", out)
	}
	small := RenderRuntime(snap, 60, 12, 0, time.Second, true)
	for _, line := range strings.Split(small, "\n") {
		if visibleLen(line) > 60 {
			t.Fatalf("line exceeds width: %q (%d)", line, visibleLen(line))
		}
	}
}

func TestWatchOnceOutput(t *testing.T) {
	st, _ := seedPreflight(t)
	var out bytes.Buffer
	if err := RunPreflight(context.Background(), st, Options{Once: true, Out: &out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Preflight Engine") || strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("unexpected once output: %q", out.String())
	}
	rst := seedRuntime(t)
	out.Reset()
	if err := RunRuntime(context.Background(), rst, Options{Once: true, Out: &out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Runtime Engine") || strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("unexpected runtime once output: %q", out.String())
	}
}
