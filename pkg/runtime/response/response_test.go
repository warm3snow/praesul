package response

import (
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestObserveFirstPolicy(t *testing.T) {
	m := NewManager(DefaultPolicy())
	if d := m.Decide(model.Alert{Severity: model.SeverityHigh}); d.Action != ActionAlert || d.Blocked || d.NeedsApproval {
		t.Fatalf("unexpected decision for high: %+v", d)
	}
	d := m.Decide(model.Alert{Severity: model.SeverityCritical})
	if d.Action != ActionRequireApproval || !d.NeedsApproval {
		t.Fatalf("critical alert should require approval, got %+v", d)
	}
}

func TestEnforcePolicyBlocks(t *testing.T) {
	p := DefaultPolicy()
	p.Mode = "enforce"
	p.BlockSeverities = []string{"high", "critical"}
	m := NewManager(p)
	d := m.Decide(model.Alert{Severity: model.SeverityHigh})
	if d.Action != ActionBlock || !d.Blocked {
		t.Fatalf("expected block, got %+v", d)
	}
}
