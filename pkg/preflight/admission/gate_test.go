package admission

import (
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestDefaultPolicyVerdicts(t *testing.T) {
	p := DefaultPolicy()
	if got := p.Evaluate(nil); got.Verdict != model.VerdictPass || got.RiskScore != 0 {
		t.Fatalf("expected pass for empty findings, got %+v", got)
	}
	med := []model.Finding{{Severity: model.SeverityMedium}}
	if got := p.Evaluate(med); got.Verdict != model.VerdictPass || got.RiskScore != 8 {
		t.Fatalf("expected pass with score 8, got %+v", got)
	}
	high := []model.Finding{{Severity: model.SeverityHigh}}
	if got := p.Evaluate(high); got.Verdict != model.VerdictConditional || got.RiskScore != 20 {
		t.Fatalf("expected conditional, got %+v", got)
	}
	crit := []model.Finding{{Severity: model.SeverityCritical}}
	if got := p.Evaluate(crit); got.Verdict != model.VerdictReject || got.RiskScore != 50 {
		t.Fatalf("expected reject, got %+v", got)
	}
	// Score is capped at 100.
	many := []model.Finding{{Severity: model.SeverityCritical}, {Severity: model.SeverityCritical}, {Severity: model.SeverityCritical}}
	if got := p.Evaluate(many); got.RiskScore != 100 {
		t.Fatalf("expected capped score 100, got %d", got.RiskScore)
	}
}

func TestRiskScoreTriggersConditional(t *testing.T) {
	p := DefaultPolicy()
	p.MaxRiskScore = 10
	findings := []model.Finding{{Severity: model.SeverityMedium}, {Severity: model.SeverityMedium}}
	got := p.Evaluate(findings)
	if got.Verdict != model.VerdictConditional {
		t.Fatalf("expected conditional due to score threshold, got %+v", got)
	}
}
