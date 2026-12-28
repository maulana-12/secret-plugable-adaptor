//go:build !linux

package capacity

import (
	"context"
	"errors"
)

// ErrProcUnsupported indicates OS procfs stats are unavailable on this platform without a custom Provider.
var ErrProcUnsupported = errors.New("capacity: procfs stats unsupported on non-linux platform")

// ProcProvider fails closed on non-Linux platforms unless replaced with a custom Provider.
type ProcProvider struct {
	MeminfoPath string
	LoadavgPath string
	NumCPUFunc  func() int
}

// Stats returns ErrProcUnsupported on non-Linux platforms.
func (p ProcProvider) Stats(ctx context.Context) (Stats, error) {
	if err := ctx.Err(); err != nil {
		return Stats{}, err
	}
	return Stats{}, ErrProcUnsupported
}

// MemlockLimitBytes returns ErrProcUnsupported on non-Linux platforms.
func MemlockLimitBytes() (limit uint64, unlimited bool, err error) {
	return 0, false, ErrProcUnsupported
}
