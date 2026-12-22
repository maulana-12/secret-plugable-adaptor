//go:build darwin

package locked

import (
	"errors"
	"testing"
)

func TestSetBestEffortDarwinOnly_AfterAllocationRejected(t *testing.T) {
	prevBestEffort := bestEffort.Load()
	prevAllocated := allocated.Load()
	t.Cleanup(func() {
		bestEffort.Store(prevBestEffort)
		allocated.Store(prevAllocated)
	})

	allocated.Store(false)
	if err := SetBestEffortDarwinOnly(); err != nil {
		t.Fatalf("enable before allocation: %v", err)
	}
	if err := SetBestEffortDarwinOnly(); err != nil {
		t.Fatalf("repeat enable must be idempotent: %v", err)
	}
	allocated.Store(true)
	if err := SetBestEffortDarwinOnly(); err != nil {
		t.Fatalf("repeat enable after allocation must stay idempotent: %v", err)
	}

	// Enabling for the first time after an allocation must fail closed.
	bestEffort.Store(false)
	if err := SetBestEffortDarwinOnly(); !errors.Is(err, ErrModeAfterAllocation) {
		t.Fatalf("want ErrModeAfterAllocation, got %v", err)
	}
	if BestEffortEnabled() {
		t.Fatal("mode must stay disabled after rejection")
	}
}
