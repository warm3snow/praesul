//go:build !unix

package response

import (
	"context"
	"errors"

	"github.com/warm3snow/praesul/pkg/model"
)

// Enforcer performs a concrete response action for a blocked alert.
type Enforcer interface {
	Enforce(ctx context.Context, alert model.Alert, ev model.Event) (string, error)
}

// ProcessEnforcer is unsupported on this platform.
type ProcessEnforcer struct{ Mode string }

// NewProcessEnforcer validates the mode.
func NewProcessEnforcer(mode string) (*ProcessEnforcer, error) {
	if mode != "freeze" && mode != "kill" {
		return nil, errors.New("enforce process mode must be freeze or kill")
	}
	return &ProcessEnforcer{Mode: mode}, nil
}

// Enforce returns an unsupported error.
func (e *ProcessEnforcer) Enforce(ctx context.Context, alert model.Alert, ev model.Event) (string, error) {
	return "", errors.New("process enforcement is not supported on this platform")
}
