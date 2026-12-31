//go:build !linux

package collector

import (
	"context"
	"errors"
)

// EBPFCollector is only implemented on Linux.
type EBPFCollector struct {
	Host string
}

// NewEBPFCollector returns an error on non-Linux platforms.
func NewEBPFCollector() (*EBPFCollector, error) {
	return nil, errors.New("eBPF collector is only supported on Linux; use the process collector instead")
}

func (c *EBPFCollector) Name() string { return "ebpf" }

func (c *EBPFCollector) Start(ctx context.Context, emit EventFunc) error {
	return errors.New("eBPF collector is only supported on Linux")
}
