//go:build unix

package response

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/warm3snow/praesul/pkg/model"
)

// Enforcer performs a concrete response action for a blocked alert.
type Enforcer interface {
	Enforce(ctx context.Context, alert model.Alert, ev model.Event) (string, error)
}

// ProcessEnforcer freezes (SIGSTOP) or kills (SIGKILL) the attributed agent
// process. It is opt-in and should only be enabled with an enforce policy.
type ProcessEnforcer struct {
	Mode string // freeze | kill
}

// NewProcessEnforcer validates the mode and returns an enforcer.
func NewProcessEnforcer(mode string) (*ProcessEnforcer, error) {
	if mode != "freeze" && mode != "kill" {
		return nil, fmt.Errorf("enforce process mode must be freeze or kill, got %q", mode)
	}
	return &ProcessEnforcer{Mode: mode}, nil
}

// Enforce signals the event's root PID (falling back to PID).
func (e *ProcessEnforcer) Enforce(ctx context.Context, alert model.Alert, ev model.Event) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	pid := ev.RootPID
	if pid <= 0 {
		pid = ev.PID
	}
	if pid <= 1 {
		return "", errors.New("refusing to signal pid <= 1")
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return "", fmt.Errorf("find process %d: %w", pid, err)
	}
	sig := syscall.SIGSTOP
	verb := "frozen"
	if e.Mode == "kill" {
		sig = syscall.SIGKILL
		verb = "killed"
	}
	if err := p.Signal(sig); err != nil {
		return "", fmt.Errorf("signal process %d: %w", pid, err)
	}
	return fmt.Sprintf("process %d %s (%s)", pid, verb, sig), nil
}
