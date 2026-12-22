package locked

import (
	"errors"
	"runtime"
	"testing"
)

func TestSetBestEffortDarwinOnly_PlatformGate(t *testing.T) {
	prevBestEffort := bestEffort.Load()
	prevAllocated := allocated.Load()
	t.Cleanup(func() {
		bestEffort.Store(prevBestEffort)
		allocated.Store(prevAllocated)
	})
	allocated.Store(false)

	err := SetBestEffortDarwinOnly()
	if runtime.GOOS == "darwin" {
		if err != nil {
			t.Fatalf("enable on darwin: %v", err)
		}
		if !BestEffortEnabled() {
			t.Fatal("best-effort must be active after enable")
		}
		return
	}
	if !errors.Is(err, ErrBestEffortDarwinUnsupported) {
		t.Fatalf("want ErrBestEffortDarwinUnsupported on %s, got %v", runtime.GOOS, err)
	}
	if BestEffortEnabled() {
		t.Fatal("best-effort must stay disabled after rejection")
	}
}

func TestBuffer_BestEffortToleratesMlockFailure(t *testing.T) {
	prevHook := mlockHook
	prevBestEffort := bestEffort.Load()
	prevAllocated := allocated.Load()
	t.Cleanup(func() {
		mlockHook = prevHook
		bestEffort.Store(prevBestEffort)
		allocated.Store(prevAllocated)
	})

	mlockHook = func([]byte) error { return errors.New("hook: mlock rejected") }
	bestEffort.Store(true)

	b, err := New(64)
	if err != nil {
		t.Fatalf("best-effort New must tolerate mlock failure: %v", err)
	}
	if b.lockedRegion {
		t.Fatal("buffer must report unlocked region after tolerated mlock failure")
	}
	if err := b.Destroy(); err != nil {
		t.Fatalf("best-effort Destroy must skip unlock: %v", err)
	}
}
