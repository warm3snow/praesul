// Package admission implements the Preflight admission gate: it turns a set
// of findings into a risk score and a pass / conditional / reject verdict.
package admission

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/warm3snow/praesul/pkg/model"
)

// Policy configures how findings are converted into an admission verdict.
type Policy struct {
	Version       string         `yaml:"version" json:"version"`
	RejectOn      []string       `yaml:"reject_on" json:"reject_on"`
	ConditionalOn []string       `yaml:"conditional_on" json:"conditional_on"`
	MaxRiskScore  int            `yaml:"max_risk_score" json:"max_risk_score"`
	Weights       map[string]int `yaml:"weights" json:"weights"`
}

// DefaultPolicy rejects on critical findings, requires review on high findings,
// and computes a capped 0-100 risk score from severity weights.
func DefaultPolicy() Policy {
	return Policy{
		Version:       "v1",
		RejectOn:      []string{"critical"},
		ConditionalOn: []string{"high"},
		MaxRiskScore:  40,
		Weights: map[string]int{
			"critical": 50,
			"high":     20,
			"medium":   8,
			"low":      3,
			"info":     1,
		},
	}
}

// LoadPolicy reads a YAML admission policy and fills defaults for omitted fields.
func LoadPolicy(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read admission policy: %w", err)
	}
	p := DefaultPolicy()
	if err := yaml.Unmarshal(b, &p); err != nil {
		return Policy{}, fmt.Errorf("parse admission policy: %w", err)
	}
	if p.Version == "" {
		p.Version = "v1"
	}
	if p.Weights == nil {
		p.Weights = DefaultPolicy().Weights
	}
	return p, nil
}

// Decision is the admission outcome for a set of findings.
type Decision struct {
	Verdict   model.Verdict          `json:"verdict"`
	RiskScore int                    `json:"risk_score"`
	Counts    map[model.Severity]int `json:"counts"`
	Reasons   []string               `json:"reasons,omitempty"`
}

func (p Policy) weight(s model.Severity) int {
	if w, ok := p.Weights[string(s)]; ok {
		return w
	}
	switch s {
	case model.SeverityCritical:
		return 50
	case model.SeverityHigh:
		return 20
	case model.SeverityMedium:
		return 8
	case model.SeverityLow:
		return 3
	default:
		return 1
	}
}

func (p Policy) contains(list []string, s model.Severity) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), string(s)) {
			return true
		}
	}
	return false
}

// Evaluate computes counts, a capped risk score and the admission verdict.
func (p Policy) Evaluate(findings []model.Finding) Decision {
	counts := model.SeverityCounts(findings)
	score := 0
	reasons := []string{}
	verdict := model.VerdictPass

	// Evaluate severities from most to least severe so reasons are deterministic.
	severities := []model.Severity{
		model.SeverityCritical, model.SeverityHigh, model.SeverityMedium,
		model.SeverityLow, model.SeverityInfo,
	}
	for _, sev := range severities {
		n := counts[sev]
		if n == 0 {
			continue
		}
		score += n * p.weight(sev)
		if p.contains(p.RejectOn, sev) {
			verdict = model.VerdictReject
			reasons = append(reasons, fmt.Sprintf("%d %s finding(s) trigger reject policy", n, sev))
		} else if p.contains(p.ConditionalOn, sev) && verdict != model.VerdictReject {
			verdict = model.VerdictConditional
			reasons = append(reasons, fmt.Sprintf("%d %s finding(s) require review", n, sev))
		}
	}
	if score > 100 {
		score = 100
	}
	if p.MaxRiskScore > 0 && score > p.MaxRiskScore && verdict == model.VerdictPass {
		verdict = model.VerdictConditional
		reasons = append(reasons, fmt.Sprintf("risk score %d exceeds threshold %d", score, p.MaxRiskScore))
	}
	if len(findings) == 0 {
		reasons = append(reasons, "no findings")
	}
	sort.Strings(reasons)
	return Decision{Verdict: verdict, RiskScore: score, Counts: counts, Reasons: reasons}
}
