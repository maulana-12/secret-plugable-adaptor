package secret

import (
	"errors"
	"fmt"

	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// Buffer holds sensitive material in anonymous mmap'd, mlock'd RAM outside the
// Go garbage-collected heap, flanked by PROT_NONE guard pages and edge canaries.
//
// Plaintext is accessible exclusively through scoped Reveal callbacks. Buffer
// intentionally defines no String, GoString, Bytes, or Marshal methods so
// secret material cannot accidentally escape into logs, formatting, or heap
// copies.
type Buffer struct {
	inner *locked.Buffer
}

// NewBuffer copies b into a newly allocated locked memory region and
// unconditionally wipes b so caller plaintext does not linger on the heap.
// Fails closed with ErrMlockFailed if memory locking cannot be guaranteed.
func NewBuffer(b []byte) (*Buffer, error) {
	lb, err := locked.NewFromBytes(b)
	if err != nil {
		if errors.Is(err, locked.ErrMlockFailed) {
			return nil, fmt.Errorf("%w: %w", ErrMlockFailed, err)
		}
		return nil, err
	}
	return &Buffer{inner: lb}, nil
}

func newLockedBuffer(size int) (*Buffer, error) {
	lb, err := locked.New(size)
	if err != nil {
		if errors.Is(err, locked.ErrMlockFailed) {
			return nil, fmt.Errorf("%w: %w", ErrMlockFailed, err)
		}
		return nil, err
	}
	return &Buffer{inner: lb}, nil
}

func wrapLockedBuffer(lb *locked.Buffer) *Buffer {
	if lb == nil {
		return nil
	}
	return &Buffer{inner: lb}
}

func (b *Buffer) unwrapLocked() *locked.Buffer {
	if b == nil {
		return nil
	}
	return b.inner
}

// Reveal grants scoped read/write access to the locked payload slice without
// copying it onto the Go heap. Callers must not retain raw after fn returns.
// fn must not call Destroy (or any other write-locking method) on the same
// buffer: Reveal holds the read lock and Destroy would deadlock. Returns
// ErrBufferDestroyed if the buffer is nil or has already been destroyed.
func (b *Buffer) Reveal(fn func(raw []byte) error) error {
	if b == nil || b.inner == nil {
		return ErrBufferDestroyed
	}
	if err := b.inner.Reveal(fn); err != nil {
		if errors.Is(err, locked.ErrBufferDestroyed) {
			return ErrBufferDestroyed
		}
		return err
	}
	return nil
}

// Len returns the byte length of the locked payload, or 0 if nil/destroyed.
func (b *Buffer) Len() int {
	if b == nil || b.inner == nil {
		return 0
	}
	return b.inner.Len()
}

// IsDestroyed reports whether the buffer has been wiped and unmapped.
func (b *Buffer) IsDestroyed() bool {
	if b == nil || b.inner == nil {
		return true
	}
	return b.inner.IsDestroyed()
}

// Destroy verifies edge canaries, overwrites the locked region with multi-pass
// anti-optimization patterns, unlocks, and unmaps the pages. Safe to call
// multiple times.
func (b *Buffer) Destroy() error {
	if b == nil || b.inner == nil {
		return nil
	}
	return b.inner.Destroy()
}
