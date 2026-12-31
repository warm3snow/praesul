// Package response decides what to do with a runtime alert: alert only,
// request human approval (HITL) or block. The default policy is observe-first.
package response

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/warm3snow/praesul/pkg/model"
)

// Action values returned by Decide.
const (
	ActionAlert           = "alert"
	ActionRequireApproval = "require_approval"
	ActionBlock           = "block"
)

// Policy configures runtime response behavior.
type Policy struct {
	Mode            string   `yaml:"mode" json:"mode"` // observe | enforce
	HitlSeverities  []string `yaml:"hitl_severities" json:"hitl_severities"`
	BlockSeverities []string `yaml:"block_severities" json:"block_severities"`
}

// DefaultPolicy is observe-first: high-impact alerts are recorded, critical
// alerts open a human approval request, nothing is blocked automatically.
func DefaultPolicy() Policy {
	return Policy{
		Mode:            "observe",
		HitlSeverities:  []string{"critical"},
		BlockSeverities: []string{},
	}
}

// LoadPolicy reads a YAML policy and fills defaults for omitted fields.
func LoadPolicy(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read response policy: %w", err)
	}
	p := DefaultPolicy()
	if err := yaml.Unmarshal(b, &p); err != nil {
		return Policy{}, fmt.Errorf("parse response policy: %w", err)
	}
	if p.Mode == "" {
		p.Mode = "observe"
	}
	if p.Mode != "observe" && p.Mode != "enforce" {
		return Policy{}, fmt.Errorf("response policy mode must be observe or enforce, got %q", p.Mode)
	}
	return p, nil
}

// Decision is the response outcome for an alert.
type Decision struct {
	Action        string `json:"action"`
	NeedsApproval bool   `json:"needs_approval"`
	Blocked       bool   `json:"blocked"`
}

// Manager applies the response policy to alerts.
type Manager struct {
	policy Policy
}

// NewManager creates a response manager.
func NewManager(p Policy) *Manager {
	if p.Mode == "" {
		p.Mode = "observe"
	}
	return &Manager{policy: p}
}

// Policy returns the active policy.
func (m *Manager) Policy() Policy { return m.policy }

// Decide maps an alert severity to a response action.
func (m *Manager) Decide(alert model.Alert) Decision {
	sev := string(alert.Severity)
	if m.policy.Mode == "enforce" && containsFold(m.policy.BlockSeverities, sev) {
		return Decision{Action: ActionBlock, Blocked: true}
	}
	if containsFold(m.policy.HitlSeverities, sev) {
		return Decision{Action: ActionRequireApproval, NeedsApproval: true}
	}
	return Decision{Action: ActionAlert}
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), v) {
			return true
		}
	}
	return false
}
