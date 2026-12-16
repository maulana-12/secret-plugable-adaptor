// Package locked isolates secret material in RAM that cannot be swapped
// or core-dumped: mmap'd, mlock'd regions guarded by PROT_NONE pages and
// edge canaries, wiped explicitly before release. Fail-closed: when the
// platform cannot guarantee locked memory, allocation fails with an
// error — there is no silent heap fallback.
package locked

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
)

// canarySize is the number of guard bytes placed at each edge of a
// locked data region.
const canarySize = 16

// ErrCanaryCorrupted is returned when an edge canary no longer matches
// the value generated at allocation time: neighbouring memory was
// written out of bounds.
var ErrCanaryCorrupted = errors.New("locked: canary verification failed")

// wipeHook, when set, receives a region right after it was wiped and
// before the caller releases the memory back to the OS. Tests install it
// to assert a region is fully zeroed prior to munmap.
var wipeHook func(region []byte)

// wipe overwrites b with multiple passes (0xFF, 0x55, 0xAA, 0x00) to
// defeat dead-store elimination, leaving the region fully zeroed.
//
//go:noinline
func wipe(b []byte) {
	for _, pattern := range [...]byte{0xFF, 0x55, 0xAA, 0x00} {
		for i := range b {
			b[i] = pattern
		}
	}
}

// purge wipes b and then, when installed, hands the wiped region to the
// test hook before the caller releases the memory. This is the only
// entry point Destroy paths should use.
func purge(b []byte) {
	wipe(b)
	if wipeHook != nil {
		wipeHook(b)
	}
}

// newCanary returns canarySize fresh random bytes. crypto/rand crashes
// the process on irrecoverable failure; there is no safe fallback,
// matching the fail-closed posture of this package.
func newCanary() []byte {
	c := make([]byte, canarySize)
	if _, err := rand.Read(c); err != nil {
		panic("locked: crypto/rand unavailable: " + err.Error())
	}
	return c
}

// verifyCanary compares one data edge against the canary generated at
// allocation time in constant time. Any mismatch is reported as
// ErrCanaryCorrupted.
func verifyCanary(edge, canary []byte) error {
	if len(edge) != len(canary) || subtle.ConstantTimeCompare(edge, canary) != 1 {
		return ErrCanaryCorrupted
	}
	return nil
}
