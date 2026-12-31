package inventory

import (
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestAnalyzeInventory(t *testing.T) {
	now := time.Now().UTC()
	sessions := []model.Session{
		{ID: "s1", AgentID: "agent-1", AgentName: "coding-agent", Host: "h1", Status: "active", RiskScore: 20, StartedAt: now, LastSeenAt: now},
		{ID: "s2", AgentName: "rogue-agent", Host: "h1", Shadow: true, Status: "active", RiskScore: 50, StartedAt: now, LastSeenAt: now},
	}
	events := []model.Event{
		{ID: "e1", SessionID: "s1", Kind: "proc.exec", Timestamp: now, Data: map[string]any{"cmdline": "curl https://api.openai.com/v1/chat/completions"}},
		{ID: "e2", SessionID: "s1", Kind: "file.open", Timestamp: now, Data: map[string]any{"path": "/workspace/a.py"}},
		{ID: "e3", SessionID: "s1", Kind: "llm.request", Timestamp: now, Data: map[string]any{"model": "gpt-4o", "tool_names": "shell,read_file"}},
		{ID: "e4", SessionID: "s2", Kind: "net.connect", Timestamp: now, Data: map[string]any{"domain": "evil.example"}},
		{ID: "e5", SessionID: "s2", Kind: "llm.response", Timestamp: now, Data: map[string]any{"tool_calls": `[{"name":"run_shell","arguments":"ls"}]`}},
	}
	entries := Analyze(sessions, events)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %+v", entries)
	}
	if !entries[0].Shadow || entries[0].AgentName != "rogue-agent" {
		t.Fatalf("shadow entry should sort first: %+v", entries[0])
	}
	if len(entries[0].Domains) != 1 || entries[0].Domains[0] != "evil.example" {
		t.Fatalf("unexpected shadow domains: %+v", entries[0])
	}
	if len(entries[0].Tools) != 1 || entries[0].Tools[0] != "run_shell" {
		t.Fatalf("unexpected shadow tools: %+v", entries[0])
	}
	if entries[1].AgentID != "agent-1" || len(entries[1].ModelEndpoints) != 1 || entries[1].ModelEndpoints[0] != "gpt-4o" {
		t.Fatalf("unexpected registered entry: %+v", entries[1])
	}
	if len(entries[1].Commands) != 1 || len(entries[1].Files) != 1 || len(entries[1].Tools) != 2 {
		t.Fatalf("unexpected registered entry details: %+v", entries[1])
	}
}
