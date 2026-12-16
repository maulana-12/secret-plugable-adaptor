//go:build linux

package locked

import "syscall"

// madvDontDump is Linux MADV_DONTDUMP (0x10), excluding locked secret pages
// from core dumps even if core file generation is enabled.
const madvDontDump = 0x10

func sysMmap(length int) ([]byte, error) {
	return syscall.Mmap(
		-1,
		0,
		length,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS,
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

func sysDontDump(region []byte) error {
	return syscall.Madvise(region, madvDontDump)
}

func sysMunmap(region []byte) error {
	return syscall.Munmap(region)
}
