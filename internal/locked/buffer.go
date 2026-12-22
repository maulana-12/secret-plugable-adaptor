package locked

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
)

// Sentinel errors returned by locked Buffer allocation, access, and teardown.
var (
	// ErrBufferDestroyed is returned when a Buffer is accessed after Destroy/Wipe.
	ErrBufferDestroyed = errors.New("locked: buffer already destroyed")

	// ErrMlockFailed is returned when anonymous mmap, mlock, guard mprotect,
	// or MADV_DONTDUMP cannot be guaranteed. Fail-closed: never falls back to
	// heap. The only exception is the explicit best-effort darwin testing mode
	// (SetBestEffortDarwinOnly), which tolerates mlock/madvise/guard failures
	// on darwin so the library can run there for testing.
	ErrMlockFailed = errors.New("locked: mlock failed")

	// ErrInvalidSize is returned when New is called with a negative byte size.
	ErrInvalidSize = errors.New("locked: invalid buffer size")

	// ErrNilCallback is returned when Reveal is called with a nil function.
	ErrNilCallback = errors.New("locked: nil reveal callback")
)

// mlockHook overrides OS mlock during tests to verify fail-closed behavior
// when RLIMIT_MEMLOCK or CAP_IPC_LOCK rejects memory locking.
var mlockHook func(region []byte) error

func lockDataRegion(region []byte) error {
	if mlockHook != nil {
		return mlockHook(region)
	}
	return sysMlock(region)
}

// Buffer holds secret bytes in anonymous mmap'd, mlock'd pages outside the Go
// garbage-collected heap, flanked by PROT_NONE guard pages and random edge
// canaries. It intentionally exposes no String, GoString, Bytes, or Marshal
// methods.
type Buffer struct {
	mu          sync.RWMutex
	raw         []byte
	data        []byte
	size        int
	frontCanary []byte
	rearCanary  []byte
	destroyed   bool
	// lockedRegion records whether sysMlock succeeded for this buffer. In
	// best-effort darwin mode a tolerated mlock failure leaves it false, so
	// Destroy skips the unlock instead of reporting a spurious error.
	lockedRegion bool
}

// New allocates size bytes inside mlock'd RAM guarded by PROT_NONE pages before
// and after the data region, MADV_DONTDUMP, and edge canaries. Fails closed
// with ErrMlockFailed if memory cannot be locked.
func New(size int) (*Buffer, error) {
	if size < 0 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidSize, size)
	}

	pageSize := os.Getpagesize()
	if pageSize <= 0 {
		pageSize = 4096
	}

	innerSize := canarySize + size + canarySize
	dataPages := (innerSize + pageSize - 1) / pageSize
	dataRegionLen := dataPages * pageSize
	totalLen := pageSize + dataRegionLen + pageSize

	raw, err := sysMmap(totalLen)
	if err != nil {
		return nil, fmt.Errorf("%w: mmap: %w", ErrMlockFailed, err)
	}

	frontGuard := raw[:pageSize]
	dataRegion := raw[pageSize : pageSize+dataRegionLen]
	rearGuard := raw[pageSize+dataRegionLen:]

	// Best-effort darwin testing mode tolerates mlock, guard mprotect, and
	// MADV_DONTDUMP failures (unavailable or restricted on macOS); allocation
	// itself (mmap/munmap) must still succeed. Default mode stays fail-closed.
	lockedRegion := true
	if err := lockDataRegion(dataRegion); err != nil {
		if !BestEffortEnabled() {
			_ = sysMunmap(raw)
			return nil, fmt.Errorf("%w: %w", ErrMlockFailed, err)
		}
		lockedRegion = false
	}

	if err := sysProtectNone(frontGuard); err != nil {
		if !BestEffortEnabled() {
			_ = sysMunlock(dataRegion)
			_ = sysMunmap(raw)
			return nil, fmt.Errorf("%w: front guard mprotect: %w", ErrMlockFailed, err)
		}
	}

	if err := sysProtectNone(rearGuard); err != nil {
		if !BestEffortEnabled() {
			_ = sysMunlock(dataRegion)
			_ = sysMunmap(raw)
			return nil, fmt.Errorf("%w: rear guard mprotect: %w", ErrMlockFailed, err)
		}
	}

	if err := sysDontDump(dataRegion); err != nil {
		if !BestEffortEnabled() {
			_ = sysMunlock(dataRegion)
			_ = sysMunmap(raw)
			return nil, fmt.Errorf("%w: madvise MADV_DONTDUMP: %w", ErrMlockFailed, err)
		}
	}

	frontCanary := newCanary()
	rearCanary := newCanary()
	copy(dataRegion[:canarySize], frontCanary)
	copy(dataRegion[canarySize+size:canarySize+size+canarySize], rearCanary)

	b := &Buffer{
		raw:          raw,
		data:         dataRegion,
		size:         size,
		frontCanary:  frontCanary,
		rearCanary:   rearCanary,
		lockedRegion: lockedRegion,
	}
	runtime.SetFinalizer(b, (*Buffer).finalize)
	allocated.Store(true)
	return b, nil
}

// NewFromBytes copies src into a newly allocated locked Buffer and wipes src
// unconditionally so caller plaintext does not linger on the heap.
func NewFromBytes(src []byte) (*Buffer, error) {
	defer wipe(src)

	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.data[canarySize:canarySize+len(src)], src)
	return b, nil
}

// Len returns the byte length of the secret payload, or 0 if destroyed.
func (b *Buffer) Len() int {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.destroyed {
		return 0
	}
	return b.size
}

// IsDestroyed reports whether the buffer has been wiped and unmapped.
func (b *Buffer) IsDestroyed() bool {
	if b == nil {
		return true
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.destroyed
}

// Reveal grants scoped read/write access to the locked payload slice without
// copying it onto the Go heap. Callers must not retain the slice after fn returns.
func (b *Buffer) Reveal(fn func(raw []byte) error) error {
	if b == nil {
		return ErrBufferDestroyed
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.destroyed {
		return ErrBufferDestroyed
	}
	if fn == nil {
		return ErrNilCallback
	}
	return fn(b.data[canarySize : canarySize+b.size])
}

// Wipe verifies edge canaries, overwrites the locked region with multi-pass
// anti-optimization patterns, unlocks, and unmaps the pages.
func (b *Buffer) Wipe() error {
	return b.Destroy()
}

// Destroy verifies edge canaries, scrubs the locked region via purge, unlocks,
// and unmaps the region back to the OS. Safe to call multiple times.
func (b *Buffer) Destroy() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.destroyed {
		return nil
	}
	runtime.SetFinalizer(b, nil)

	frontEdge := b.data[:canarySize]
	rearEdge := b.data[canarySize+b.size : canarySize+b.size+canarySize]
	canaryErr := errors.Join(
		verifyCanary(frontEdge, b.frontCanary),
		verifyCanary(rearEdge, b.rearCanary),
	)

	purge(b.data)
	wipe(b.frontCanary)
	wipe(b.rearCanary)

	var unlockErr error
	if b.lockedRegion {
		unlockErr = sysMunlock(b.data)
	}
	unmapErr := sysMunmap(b.raw)

	b.destroyed = true
	b.raw = nil
	b.data = nil
	b.frontCanary = nil
	b.rearCanary = nil
	b.size = 0

	return errors.Join(canaryErr, unlockErr, unmapErr)
}

func (b *Buffer) finalize() {
	_ = b.Destroy()
}
