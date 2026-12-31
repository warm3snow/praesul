package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestAgentVersionAndPassport(t *testing.T) {
	st, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := st.CreateAgent(model.Agent{Name: "support-bot", Team: "ai"})
	if err != nil {
		t.Fatal(err)
	}
	if agent.ID == "" || agent.Status != "registered" {
		t.Fatalf("unexpected agent: %+v", agent)
	}
	if _, ok := st.FindAgentByName("SUPPORT-BOT"); !ok {
		t.Fatal("expected case-insensitive name lookup")
	}
	v, err := st.CreateVersion(model.AgentVersion{AgentID: agent.ID, Version: "1.0.0", Tools: []string{"shell"}})
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != agent.ID+"@1.0.0" {
		t.Fatalf("unexpected version id: %s", v.ID)
	}
	if _, err := st.CreateVersion(model.AgentVersion{AgentID: agent.ID, Version: "1.0.0"}); err != ErrExists {
		t.Fatalf("expected ErrExists, got %v", err)
	}
	p, err := st.PutPassport(model.Passport{AgentID: agent.ID, AgentVersion: "1.0.0", Verdict: model.VerdictPass, RiskScore: 0})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := st.LatestPassport(agent.ID, "1.0.0")
	if !ok || got.ID != p.ID {
		t.Fatalf("passport not found: %+v", got)
	}
}

func TestFindingsAlertsApprovals(t *testing.T) {
	st, _ := New("")
	if err := st.AddFindings([]model.Finding{
		{AgentID: "a1", Source: "preflight", Engine: "mcp", RuleID: "R1", Severity: model.SeverityHigh, Title: "x"},
		{AgentID: "a1", Source: "runtime", Engine: "runtime", RuleID: "R2", Severity: model.SeverityCritical, Title: "y"},
	}); err != nil {
		t.Fatal(err)
	}
	if got := st.ListFindings(FindingFilter{AgentID: "a1", Source: "preflight"}); len(got) != 1 {
		t.Fatalf("expected 1 preflight finding, got %d", len(got))
	}
	alert, err := st.AddAlert(model.Alert{AgentID: "a1", RuleID: "RT-1", Severity: model.SeverityHigh, Title: "alert"})
	if err != nil {
		t.Fatal(err)
	}
	if alert.Status != "open" {
		t.Fatalf("expected open alert, got %s", alert.Status)
	}
	if _, err := st.SetAlertStatus(alert.ID, "acknowledged"); err != nil {
		t.Fatal(err)
	}
	if got := st.ListAlerts(AlertFilter{Status: "acknowledged"}); len(got) != 1 {
		t.Fatalf("expected 1 ack alert, got %d", len(got))
	}

	ap, err := st.CreateApproval(model.Approval{Action: "block", Target: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DecideApproval(ap.ID, "approved", "analyst"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DecideApproval(ap.ID, "denied", "analyst"); err == nil {
		t.Fatal("expected conflict when deciding twice")
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "praesul.db")
	st, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := st.CreateAgent(model.Agent{Name: "ops-agent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSession(model.Session{ID: "sess_1", AgentID: agent.ID, AgentName: "ops-agent", Status: "active", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddEvents([]model.Event{{ID: "evt_1", SessionID: "sess_1", Kind: "proc.exec", Data: map[string]any{"cmdline": "ls"}}}); err != nil {
		t.Fatal(err)
	}

	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.GetAgent(agent.ID); !ok {
		t.Fatal("agent lost after reopen")
	}
	if _, ok := reopened.GetSession("sess_1"); !ok {
		t.Fatal("session lost after reopen")
	}
	if got := reopened.ListEvents(EventFilter{SessionID: "sess_1"}); len(got) != 1 {
		t.Fatalf("expected 1 event, got %d", len(got))
	}
	st2 := reopened.Stats()
	if st2.Agents != 1 || st2.Sessions != 1 || st2.Events != 1 {
		t.Fatalf("unexpected stats: %+v", st2)
	}
}

func TestEvidenceAndSessionFilters(t *testing.T) {
	st, _ := New("")
	_ = st.UpsertSession(model.Session{ID: "s1", AgentName: "shadow-agent", Shadow: true, Status: "active"})
	_ = st.UpsertSession(model.Session{ID: "s2", AgentName: "known", Status: "active"})
	if got := st.ListSessions(SessionFilter{ShadowOnly: true}); len(got) != 1 || got[0].ID != "s1" {
		t.Fatalf("unexpected shadow sessions: %+v", got)
	}
	if err := st.PutEvidence(model.EvidencePackage{SessionID: "s1", RootHash: "abc"}); err != nil {
		t.Fatal(err)
	}
	if pkg, ok := st.GetEvidence("s1"); !ok || pkg.RootHash != "abc" {
		t.Fatalf("evidence not found: %+v", pkg)
	}
}

func TestEventsIdempotentAndLimit(t *testing.T) {
	st, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC()
	events := []model.Event{
		{ID: "e1", SessionID: "s1", Kind: "proc.exec", Timestamp: base},
		{ID: "e2", SessionID: "s1", Kind: "proc.exec", Timestamp: base.Add(time.Second)},
		{ID: "e3", SessionID: "s1", Kind: "proc.exec", Timestamp: base.Add(2 * time.Second)},
	}
	if err := st.AddEvents(events); err != nil {
		t.Fatal(err)
	}
	// Re-ingesting the same event IDs must be idempotent.
	if err := st.AddEvents(events[:2]); err != nil {
		t.Fatal(err)
	}
	if got := st.ListEvents(EventFilter{SessionID: "s1"}); len(got) != 3 {
		t.Fatalf("expected 3 unique events, got %d", len(got))
	}
	got := st.ListEvents(EventFilter{SessionID: "s1", Limit: 2})
	if len(got) != 2 || got[0].ID != "e2" || got[1].ID != "e3" {
		t.Fatalf("expected last 2 events in ascending order, got %+v", got)
	}
	if st.Stats().Events != 3 {
		t.Fatalf("unexpected stats: %+v", st.Stats())
	}
}

func TestPostgresOptional(t *testing.T) {
	dsn := os.Getenv("PRAESUL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set PRAESUL_TEST_POSTGRES_DSN to run the PostgreSQL store test")
	}
	st, err := New(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := st.CreateAgent(model.Agent{Name: "pg-agent-" + model.NewID("x")})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetAgent(a.ID); !ok {
		t.Fatal("agent not found in postgres")
	}
	if err := st.AddEvents([]model.Event{{ID: model.NewID("evt"), SessionID: "s", Kind: "proc.exec", Data: map[string]any{"k": "v"}}}); err != nil {
		t.Fatal(err)
	}
}
