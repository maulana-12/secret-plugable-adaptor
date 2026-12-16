package locked

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"
)

func TestBuffer_NewRevealAndDestroy(t *testing.T) {
	secret := []byte("top-secret-api-key-material")
	orig := bytes.Clone(secret)

	buf, err := NewFromBytes(secret)
	if err != nil {
		t.Fatalf("NewFromBytes: %v", err)
	}
	// Source slice must be wiped to zero on construction.
	for i, b := range secret {
		if b != 0x00 {
			t.Fatalf("caller slice[%d] = %#x, want 0x00", i, b)
		}
	}
	if buf.Len() != len(orig) {
		t.Fatalf("Len() = %d, want %d", buf.Len(), len(orig))
	}
	if buf.IsDestroyed() {
		t.Fatal("new buffer reported IsDestroyed() == true")
	}

	var inspectedPreUnmap bool
	prevHook := wipeHook
	t.Cleanup(func() { wipeHook = prevHook })
	wipeHook = func(region []byte) {
		inspectedPreUnmap = true
		for i, b := range region {
			if b != 0x00 {
				t.Errorf("wipeHook saw region[%d] = %#x, want 0x00", i, b)
			}
		}
	}

	err = buf.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, orig) {
			t.Fatalf("Reveal got %q, want %q", raw, orig)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}

	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !inspectedPreUnmap {
		t.Fatal("wipeHook was not called prior to munmap")
	}
	if !buf.IsDestroyed() || buf.Len() != 0 {
		t.Fatalf("after Destroy: IsDestroyed=%v Len=%d", buf.IsDestroyed(), buf.Len())
	}
	// Idempotent second Destroy must succeed.
	if err := buf.Destroy(); err != nil {
		t.Fatalf("second Destroy: %v", err)
	}
	// Fail-closed access after Destroy.
	if err := buf.Reveal(func([]byte) error { return nil }); !errors.Is(err, ErrBufferDestroyed) {
		t.Fatalf("Reveal after Destroy = %v, want ErrBufferDestroyed", err)
	}
}

func TestBuffer_ZeroSizeAndInvalidSize(t *testing.T) {
	if _, err := New(-1); !errors.Is(err, ErrInvalidSize) {
		t.Fatalf("New(-1) = %v, want ErrInvalidSize", err)
	}

	buf, err := New(0)
	if err != nil {
		t.Fatalf("New(0): %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if buf.Len() != 0 {
		t.Fatalf("New(0).Len() = %d, want 0", buf.Len())
	}
	if err := buf.Reveal(func(raw []byte) error {
		if len(raw) != 0 {
			t.Fatalf("New(0) Reveal len = %d, want 0", len(raw))
		}
		return nil
	}); err != nil {
		t.Fatalf("New(0).Reveal: %v", err)
	}
}

func TestBuffer_FailClosedOnMlockFailure(t *testing.T) {
	prevHook := mlockHook
	t.Cleanup(func() { mlockHook = prevHook })

	simulatedErr := errors.New("ENOMEM: RLIMIT_MEMLOCK exceeded")
	mlockHook = func([]byte) error {
		return simulatedErr
	}

	buf, err := New(64)
	if err == nil {
		_ = buf.Destroy()
		t.Fatal("expected New to fail closed when mlock fails, got nil error")
	}
	if buf != nil {
		t.Fatalf("expected nil Buffer on mlock failure, got %+v", buf)
	}
	if !errors.Is(err, ErrMlockFailed) {
		t.Fatalf("error = %v, want errors.Is(_, ErrMlockFailed)", err)
	}
}

func TestBuffer_DetectsCanaryCorruptionOnDestroy(t *testing.T) {
	buf, err := New(32)
	if err != nil {
		t.Fatalf("New(32): %v", err)
	}

	// Corrupt 1 byte of the front canary just before the payload slice.
	err = buf.Reveal(func(raw []byte) error {
		frontCanaryByte := (*byte)(unsafe.Add(unsafe.Pointer(&raw[0]), -1))
		*frontCanaryByte ^= 0x80
		return nil
	})
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}

	destroyErr := buf.Destroy()
	if !errors.Is(destroyErr, ErrCanaryCorrupted) {
		t.Fatalf("Destroy() error = %v, want ErrCanaryCorrupted", destroyErr)
	}
	if !buf.IsDestroyed() {
		t.Fatal("buffer must still be wiped and unmapped even when canary fails")
	}
}

func TestBuffer_FinalizerSafetyNet(t *testing.T) {
	var wiped atomic.Bool
	done := make(chan struct{})
	prevHook := wipeHook
	t.Cleanup(func() { wipeHook = prevHook })
	wipeHook = func(region []byte) {
		for _, b := range region {
			if b != 0x00 {
				return
			}
		}
		if wiped.CompareAndSwap(false, true) {
			close(done)
		}
	}

	func() {
		b, err := NewFromBytes([]byte("forgotten-buffer-cleaned-by-finalizer"))
		if err != nil {
			t.Fatalf("NewFromBytes: %v", err)
		}
		runtime.KeepAlive(b)
	}()

	for i := 0; i < 10 && !wiped.Load(); i++ {
		runtime.GC()
		runtime.Gosched()
	}
	if !wiped.Load() {
		t.Fatal("expected runtime.SetFinalizer safety net to wipe abandoned Buffer")
	}
	<-done
}

// TestBuffer_GuardPageSIGSEGV is an opt-in subprocess test verifying that
// out-of-bounds reads into the PROT_NONE guard page immediately trigger SIGSEGV.
// Run with: LOCKED_TEST_GUARD_PAGE=1 go test -v -run TestBuffer_GuardPageSIGSEGV ./internal/locked
func TestBuffer_GuardPageSIGSEGV(t *testing.T) {
	if os.Getenv("LOCKED_TEST_GUARD_PAGE") != "1" {
		t.Skip("opt-in guard-page SIGSEGV test; set LOCKED_TEST_GUARD_PAGE=1 to run")
	}

	if os.Getenv("LOCKED_TEST_GUARD_PAGE_CHILD") == "1" {
		buf, err := New(32)
		if err != nil {
			os.Exit(2)
		}
		_ = buf.Reveal(func(raw []byte) error {
			// raw starts at dataRegion + canarySize (16 bytes past the front guard page).
			// Subtracting (canarySize + 1) reaches the last byte of the PROT_NONE front guard page.
			guardByte := (*byte)(unsafe.Add(unsafe.Pointer(&raw[0]), -(canarySize + 1)))
			_ = *guardByte
			return nil
		})
		os.Exit(3)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestBuffer_GuardPageSIGSEGV$")
	cmd.Env = append(os.Environ(), "LOCKED_TEST_GUARD_PAGE=1", "LOCKED_TEST_GUARD_PAGE_CHILD=1")
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected subprocess touching PROT_NONE guard page to crash with SIGSEGV, exited 0")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exec.ExitError, got %T: %v", err, err)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		t.Fatalf("unexpected WaitStatus type %T", exitErr.Sys())
	}
	if !status.Signaled() || status.Signal() != syscall.SIGSEGV {
		t.Fatalf("subprocess terminated with %v (signal=%v), want SIGSEGV", status, status.Signal())
	}
}
