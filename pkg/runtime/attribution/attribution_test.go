package attribution

import (
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

func execEvent(pid, ppid int, cmdline string, ts time.Time) model.Event {
	return model.Event{
		ID: model.NewID("evt"), Host: "host-1", Kind: "proc.exec", Timestamp: ts,
		PID: pid, PPID: ppid,
		Data: map[string]any{"cmdline": cmdline, "exe": "/usr/bin/" + cmdline, "user": "dev"},
	}
}

func TestTrackerProcessTreeAndLifecycle(t *testing.T) {
	tr := NewTracker(nil, func(name string) (string, bool) {
		if name == "claude-code" {
			return "agent-1", true
		}
		return "", false
	})
	now := time.Now().UTC()
	// Agent root process.
	ev := execEvent(100, 1, "claude-code run task", now)
	obs := tr.Observe(&ev)
	if !obs.Attributed || !obs.New || obs.Session.Shadow || obs.Session.AgentID != "agent-1" {
		t.Fatalf("unexpected root observation: %+v", obs)
	}
	sid := obs.Session.ID

	// Child shell inherits the session.
	child := execEvent(101, 100, "bash -c ls", now.Add(time.Second))
	obs = tr.Observe(&child)
	if !obs.Attributed || obs.New || obs.Session.ID != sid {
		t.Fatalf("child should inherit session: %+v", obs)
	}
	// Grandchild inherits through its parent, then a file event attributes via pid.
	grandchild := execEvent(102, 101, "python script.py", now.Add(1500*time.Millisecond))
	if obs := tr.Observe(&grandchild); !obs.Attributed || obs.Session.ID != sid {
		t.Fatalf("grandchild should inherit session: %+v", obs)
	}
	file := model.Event{
		ID: model.NewID("evt"), Host: "host-1", Kind: "file.open", Timestamp: now.Add(2 * time.Second),
		PID: 102, Data: map[string]any{"path": "/home/dev/.ssh/id_rsa"},
	}
	obs = tr.Observe(&file)
	if !obs.Attributed || obs.Session.ID != sid {
		t.Fatalf("grandchild event should attribute: %+v", obs)
	}
	// Unrelated process is not attributed.
	other := execEvent(200, 1, "nginx", now)
	if obs := tr.Observe(&other); obs.Attributed {
		t.Fatalf("unrelated process must not attribute: %+v", obs)
	}
	// Root exit closes the session.
	exit := model.Event{ID: model.NewID("evt"), Host: "host-1", Kind: "proc.exit", Timestamp: now.Add(3 * time.Second), PID: 100}
	obs = tr.Observe(&exit)
	if !obs.Closed || obs.Session.Status != "closed" || obs.Session.ID != sid {
		t.Fatalf("root exit should close session: %+v", obs)
	}
}

func TestTrackerShadowAndNamedSessions(t *testing.T) {
	tr := NewTracker(nil, nil)
	now := time.Now().UTC()
	// Unregistered agent is a shadow agent.
	ev := execEvent(300, 1, "codex exec", now)
	obs := tr.Observe(&ev)
	if !obs.Attributed || !obs.New || !obs.Session.Shadow || obs.Session.AgentID != "" {
		t.Fatalf("expected shadow session, got %+v", obs)
	}

	// Named LLM proxy sessions are deduplicated.
	req := model.Event{
		ID: model.NewID("evt"), Host: "host-1", Kind: "llm.request", Timestamp: now,
		Data: map[string]any{"agent": "my-bot", "model": "gpt-4o"},
	}
	obs1 := tr.Observe(&req)
	req2 := model.Event{
		ID: model.NewID("evt"), Host: "host-1", Kind: "llm.response", Timestamp: now.Add(time.Second),
		Data: map[string]any{"agent": "my-bot", "model": "gpt-4o"},
	}
	obs2 := tr.Observe(&req2)
	if !obs1.New || !obs1.Session.Shadow {
		t.Fatalf("expected new shadow named session: %+v", obs1)
	}
	if obs2.Session.ID != obs1.Session.ID {
		t.Fatalf("named session not reused: %s vs %s", obs1.Session.ID, obs2.Session.ID)
	}
	// Risk score is capped.
	for i := 0; i < 10; i++ {
		tr.AddRisk(obs1.Session.ID, 30)
	}
	sess, _ := tr.AddRisk(obs1.Session.ID, 1)
	if sess.RiskScore != 100 {
		t.Fatalf("expected risk capped at 100, got %d", sess.RiskScore)
	}
}
