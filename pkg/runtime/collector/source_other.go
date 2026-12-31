//go:build !linux && !darwin

package collector

import "errors"

// DefaultSource returns an unsupported source on platforms without a process
// table reader; use an external collector or the ingest API instead.
func DefaultSource() ProcessSource { return unsupportedSource{} }

type unsupportedSource struct{}

func (unsupportedSource) Snapshot() ([]ProcessInfo, error) {
	return nil, errors.New("process collector is not supported on this platform")
}
