//go:build linux

package capacity

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// ProcProvider reads memory and load statistics from Linux procfs files.
type ProcProvider struct {
	MeminfoPath string
	LoadavgPath string
	NumCPUFunc  func() int
}

// Stats reads MemAvailable from MeminfoPath and 1-minute loadavg from LoadavgPath.
func (p ProcProvider) Stats(ctx context.Context) (Stats, error) {
	if err := ctx.Err(); err != nil {
		return Stats{}, err
	}

	memPath := p.MeminfoPath
	if memPath == "" {
		memPath = defaultMeminfoPath
	}
	loadPath := p.LoadavgPath
	if loadPath == "" {
		loadPath = defaultLoadavgPath
	}

	memAvail, err := readMeminfoFile(memPath)
	if err != nil {
		return Stats{}, err
	}
	if err := ctx.Err(); err != nil {
		return Stats{}, err
	}

	load1m, err := readLoadavgFile(loadPath)
	if err != nil {
		return Stats{}, err
	}

	numCPU := 0
	if p.NumCPUFunc != nil {
		numCPU = p.NumCPUFunc()
	}
	if numCPU <= 0 {
		numCPU = runtime.NumCPU()
	}

	return Stats{
		MemAvailableBytes: memAvail,
		LoadAvg1m:         load1m,
		NumCPU:            numCPU,
	}, nil
}

func readMeminfoFile(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("capacity: open meminfo %s: %w", path, err)
	}
	defer f.Close()
	return ParseMeminfo(f)
}

func readLoadavgFile(path string) (float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("capacity: open loadavg %s: %w", path, err)
	}
	defer f.Close()
	return ParseLoadavg(f)
}

func rlimitMemlockResource() int {
	switch runtime.GOARCH {
	case "mips", "mipsle", "mips64", "mips64le":
		return 9
	default:
		return 8 // RLIMIT_MEMLOCK on Linux x86_64/arm64/386/riscv64/arm
	}
}

// MemlockLimitBytes queries RLIMIT_MEMLOCK for diagnostics (e.g. CLI doctor).
func MemlockLimitBytes() (limit uint64, unlimited bool, err error) {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(rlimitMemlockResource(), &rlim); err != nil {
		return 0, false, fmt.Errorf("capacity: getrlimit RLIMIT_MEMLOCK: %w", err)
	}
	if rlim.Cur == ^uint64(0) {
		return 0, true, nil
	}
	return rlim.Cur, false, nil
}
