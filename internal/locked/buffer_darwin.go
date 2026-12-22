//go:build darwin

package locked

import (
	"fmt"
	"syscall"
)

func sysMmap(length int) ([]byte, error) {
	// darwin exposes MAP_ANON; the MAP_ANONYMOUS spelling does not exist there.
	return syscall.Mmap(
		-1,
		0,
		length,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON,
	)
}

func sysMlock(region []byte) error {
	return syscall.Mlock(region)
}

func sysMunlock(region []byte) error {
	return syscall.Munlock(region)
}

func sysProtectNone(region []byte) error {
	return syscall.Mprotect(region, syscall.PROT_NONE)
}

// sysDontDump has no darwin equivalent: macOS does not implement
// MADV_DONTDUMP (core-dump exclusion is managed via ulimit -c instead).
// Hardened mode must therefore still fail closed on darwin; only the explicit
// best-effort darwin testing mode tolerates the missing hardening.
func sysDontDump([]byte) error {
	if BestEffortEnabled() {
		return nil
	}
	return fmt.Errorf("%w: madvise MADV_DONTDUMP unsupported on darwin", ErrMlockFailed)
}

func sysMunmap(region []byte) error {
	return syscall.Munmap(region)
}
