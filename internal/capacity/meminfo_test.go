package capacity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseMeminfo(t *testing.T) {
	sample := `MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8388608 kB
Buffers:          512000 kB
`
	got, err := ParseMeminfo(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseMeminfo unexpected error: %v", err)
	}
	want := uint64(8388608) * 1024 // 8 GiB
	if got != want {
		t.Fatalf("ParseMeminfo got %d, want %d", got, want)
	}

	if _, err := ParseMeminfo(strings.NewReader("MemFree: 1024 kB\n")); !errors.Is(err, ErrMemAvailableMissing) {
		t.Fatalf("expected ErrMemAvailableMissing, got %v", err)
	}

	if _, err := ParseMeminfo(strings.NewReader("MemAvailable: notanumber kB\n")); err == nil {
		t.Fatal("expected parse error for non-numeric MemAvailable")
	}
}

func TestParseLoadavg(t *testing.T) {
	got, err := ParseLoadavg(strings.NewReader("2.75 1.90 1.42 3/612 98765\n"))
	if err != nil {
		t.Fatalf("ParseLoadavg unexpected error: %v", err)
	}
	if got != 2.75 {
		t.Fatalf("ParseLoadavg got %v, want 2.75", got)
	}

	for _, bad := range []string{"", "NaN 0.1 0.1", "-1.0 0.1 0.1", "abc 0.1 0.1"} {
		if _, err := ParseLoadavg(strings.NewReader(bad)); err == nil {
			t.Fatalf("expected error for loadavg %q, got nil", bad)
		}
	}
}

func TestProcProviderFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ProcProvider reads procfs files on linux")
	}
	dir := t.TempDir()
	memFile := filepath.Join(dir, "meminfo")
	loadFile := filepath.Join(dir, "loadavg")

	if err := os.WriteFile(memFile, []byte("MemAvailable: 1048576 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(loadFile, []byte("3.40 2.10 1.05 2/400 1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	prov := ProcProvider{
		MeminfoPath: memFile,
		LoadavgPath: loadFile,
		NumCPUFunc:  func() int { return 4 },
	}
	stats, err := prov.Stats(context.Background())
	if err != nil {
		t.Fatalf("ProcProvider.Stats failed: %v", err)
	}
	if stats.MemAvailableBytes != 1048576*1024 {
		t.Fatalf("MemAvailableBytes = %d, want %d", stats.MemAvailableBytes, 1048576*1024)
	}
	if stats.LoadAvg1m != 3.40 {
		t.Fatalf("LoadAvg1m = %v, want 3.40", stats.LoadAvg1m)
	}
	if stats.NumCPU != 4 {
		t.Fatalf("NumCPU = %d, want 4", stats.NumCPU)
	}
}

func TestMonitorCeilingAndTTLCache(t *testing.T) {
	var calls atomic.Int32
	memAvail := uint64(1000 * 1024 * 1024) // 1000 MiB -> 75% = 750 MiB
	load1m := 1.0

	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)

	mon, err := NewMonitor(MonitorConfig{
		MaxLockedBytes: 800 * 1024 * 1024, // 800 MiB config cap
		Provider: FuncProvider(func(ctx context.Context) (Stats, error) {
			calls.Add(1)
			mu.Lock()
			defer mu.Unlock()
			return Stats{
				MemAvailableBytes: memAvail,
				LoadAvg1m:         load1m,
				NumCPU:            4,
			}, nil
		}),
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewMonitor failed: %v", err)
	}

	ctx := context.Background()
	// First read: 0.75 * 1000 MiB = 750 MiB < 800 MiB config cap => 750 MiB
	ceil, err := mon.Ceiling(ctx)
	if err != nil {
		t.Fatalf("Ceiling failed: %v", err)
	}
	if want := uint64(750 * 1024 * 1024); ceil != want {
		t.Fatalf("Ceiling = %d, want %d", ceil, want)
	}
	if calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1", calls.Load())
	}

	// Simulate RAM drop within 5s TTL window -> still returns cached snapshot
	mu.Lock()
	memAvail = 200 * 1024 * 1024 // 75% = 150 MiB
	now = now.Add(4 * time.Second)
	mu.Unlock()

	ceilCached, err := mon.Ceiling(ctx)
	if err != nil {
		t.Fatalf("cached Ceiling failed: %v", err)
	}
	if ceilCached != uint64(750*1024*1024) {
		t.Fatalf("expected cached ceiling 750 MiB, got %d", ceilCached)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected cached hit with 1 call, got %d", calls.Load())
	}

	// Advance past 5s TTL -> refreshes to 150 MiB (low-RAM scenario)
	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()

	ceilLowRAM, err := mon.Ceiling(ctx)
	if err != nil {
		t.Fatalf("post-TTL Ceiling failed: %v", err)
	}
	if want := uint64(150 * 1024 * 1024); ceilLowRAM != want {
		t.Fatalf("low-RAM Ceiling = %d, want %d", ceilLowRAM, want)
	}
	if calls.Load() != 2 {
		t.Fatalf("provider calls = %d, want 2", calls.Load())
	}

	// When MemAvailable is large (2 GiB -> 75% = 1.5 GiB), config cap (800 MiB) wins
	mu.Lock()
	memAvail = 2048 * 1024 * 1024
	mu.Unlock()
	mon.Invalidate()

	ceilCapped, err := mon.Ceiling(ctx)
	if err != nil {
		t.Fatalf("capped Ceiling failed: %v", err)
	}
	if want := uint64(800 * 1024 * 1024); ceilCapped != want {
		t.Fatalf("config-capped Ceiling = %d, want %d", ceilCapped, want)
	}
}

func TestMonitorHighCPUAndFailClosed(t *testing.T) {
	load1m := 3.5 // threshold 0.85 * 4 CPUs = 3.40 -> high CPU
	failStats := false

	mon, err := NewMonitor(MonitorConfig{
		DisableCache: true,
		Provider: FuncProvider(func(ctx context.Context) (Stats, error) {
			if failStats {
				return Stats{}, errors.New("proc unavailable")
			}
			return Stats{
				MemAvailableBytes: 512 * 1024 * 1024,
				LoadAvg1m:         load1m,
				NumCPU:            4,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewMonitor failed: %v", err)
	}

	ctx := context.Background()
	high, err := mon.IsHighCPULoad(ctx)
	if err != nil {
		t.Fatalf("IsHighCPULoad failed: %v", err)
	}
	if !high {
		t.Fatal("expected HighCPULoad=true when 3.5 > 0.85*4")
	}

	load1m = 3.39
	high, err = mon.IsHighCPULoad(ctx)
	if err != nil {
		t.Fatalf("IsHighCPULoad failed: %v", err)
	}
	if high {
		t.Fatal("expected HighCPULoad=false when 3.39 <= 0.85*4")
	}

	// Fail-closed when stats provider errors
	failStats = true
	if _, err := mon.Ceiling(ctx); err == nil {
		t.Fatal("expected fail-closed error when provider fails")
	}
}
