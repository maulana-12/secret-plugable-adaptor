package locked

import (
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
)

// Sentinel errors returned by the memory mode gate.
var (
	// ErrBestEffortDarwinUnsupported is returned when best-effort darwin mode
	// is requested on any platform other than darwin. Fail-closed: production
	// hardening semantics never change on other operating systems.
	ErrBestEffortDarwinUnsupported = errors.New("locked: best-effort darwin mode requires darwin")

	// ErrModeAfterAllocation is returned when the memory mode is changed after
	// the first Buffer allocation. The mode is process-wide and immutable once
	// locked memory exists.
	ErrModeAfterAllocation = errors.New("locked: memory mode cannot change after buffer allocation")
)

var (
	// bestEffort flips the shared allocation gates in buffer.go from
	// fail-closed to tolerate-and-continue (darwin testing only).
	bestEffort atomic.Bool

	// allocated records that at least one Buffer has been allocated, after
	// which the memory mode can no longer change.
	allocated atomic.Bool
)

// SetBestEffortDarwinOnly switches locked-memory allocation to best-effort
// semantics for darwin testing: mlock, guard mprotect, and MADV_DONTDUMP
// failures are tolerated so secrets can be handled on macOS where these are
// unavailable or restricted. Secrets are then not protected from swap or core
// dumps. Calls on non-darwin platforms fail closed, and the mode must be set
// before the first Buffer allocation; repeat calls are idempotent once the
// mode is active, while enabling it after an allocation is rejected. Explicit
// configuration only — callers own how the setting is sourced.
func SetBestEffortDarwinOnly() error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("%w: got %s", ErrBestEffortDarwinUnsupported, runtime.GOOS)
	}
	if bestEffort.Load() {
		return nil
	}
	if allocated.Load() {
		return ErrModeAfterAllocation
	}
	bestEffort.Store(true)
	return nil
}

// BestEffortEnabled reports whether best-effort darwin memory semantics are
// active for subsequent Buffer allocations.
func BestEffortEnabled() bool {
	return bestEffort.Load()
}
