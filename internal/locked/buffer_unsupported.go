//go:build !linux && !darwin

package locked

import (
	"fmt"
	"runtime"
)

func unsupportedErr(op string) error {
	return fmt.Errorf("%w: %s unsupported on %s", ErrMlockFailed, op, runtime.GOOS)
}

func sysMmap(int) ([]byte, error) {
	return nil, unsupportedErr("mmap")
}

func sysMlock([]byte) error {
	return unsupportedErr("mlock")
}

func sysMunlock([]byte) error {
	return unsupportedErr("munlock")
}

func sysProtectNone([]byte) error {
	return unsupportedErr("mprotect")
}

func sysDontDump([]byte) error {
	return unsupportedErr("madvise")
}

func sysMunmap([]byte) error {
	return unsupportedErr("munmap")
}
