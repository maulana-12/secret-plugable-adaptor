package capacity

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultMemAvailableRatio caps locked RAM usage at 75% of MemAvailable.
	DefaultMemAvailableRatio = 0.75
	// DefaultCacheTTL is the cache duration for /proc/meminfo and /proc/loadavg snapshots.
	DefaultCacheTTL = 5 * time.Second
	// DefaultHighCPUThreshold pauses background queues when 1-minute loadavg exceeds threshold * NumCPU.
	DefaultHighCPUThreshold = 0.85

	defaultMeminfoPath = "/proc/meminfo"
	defaultLoadavgPath = "/proc/loadavg"
)

var (
	// ErrMemAvailableMissing indicates /proc/meminfo did not contain a MemAvailable entry.
	ErrMemAvailableMissing = errors.New("capacity: MemAvailable missing from meminfo")
	// ErrInvalidConfig indicates an invalid capacity monitor configuration.
	ErrInvalidConfig = errors.New("capacity: invalid monitor configuration")
)

// Stats holds a point-in-time snapshot of system memory availability and CPU load.
type Stats struct {
	MemAvailableBytes uint64
	LoadAvg1m         float64
	NumCPU            int
}

// Provider supplies system memory and CPU load statistics.
// Custom providers can be injected in tests to simulate low-RAM or high-CPU states.
type Provider interface {
	Stats(ctx context.Context) (Stats, error)
}

// FuncProvider adapts a function to the Provider interface.
type FuncProvider func(ctx context.Context) (Stats, error)

// Stats implements Provider.
func (f FuncProvider) Stats(ctx context.Context) (Stats, error) {
	return f(ctx)
}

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

// ParseMeminfo parses MemAvailable in bytes from a Linux /proc/meminfo stream.
func ParseMeminfo(r io.Reader) (uint64, error) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("capacity: malformed MemAvailable line %q", line)
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("capacity: parse MemAvailable value %q: %w", fields[1], err)
		}
		unit := "kB"
		if len(fields) >= 3 {
			unit = fields[2]
		}
		mult, err := unitMultiplier(unit)
		if err != nil {
			return 0, err
		}
		if val > math.MaxUint64/mult {
			return 0, fmt.Errorf("capacity: MemAvailable overflow (%d %s)", val, unit)
		}
		return val * mult, nil
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("capacity: scan meminfo: %w", err)
	}
	return 0, ErrMemAvailableMissing
}

func unitMultiplier(unit string) (uint64, error) {
	switch strings.ToLower(unit) {
	case "b":
		return 1, nil
	case "kb":
		return 1024, nil
	case "mb":
		return 1024 * 1024, nil
	case "gb":
		return 1024 * 1024 * 1024, nil
	default:
		return 0, fmt.Errorf("capacity: unsupported meminfo unit %q", unit)
	}
}

// ParseLoadavg parses the 1-minute load average from a Linux /proc/loadavg stream.
func ParseLoadavg(r io.Reader) (float64, error) {
	data, err := io.ReadAll(io.LimitReader(r, 512))
	if err != nil {
		return 0, fmt.Errorf("capacity: read loadavg: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("capacity: empty loadavg")
	}
	load1m, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(load1m) || math.IsInf(load1m, 0) || load1m < 0 {
		return 0, fmt.Errorf("capacity: invalid 1m loadavg %q", fields[0])
	}
	return load1m, nil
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

// Snapshot represents an evaluated capacity and CPU load measurement.
type Snapshot struct {
	Stats             Stats
	CeilingBytes      uint64
	DynamicLimitBytes uint64
	ConfigCapBytes    uint64
	HighCPULoad       bool
	SampledAt         time.Time
}

// MonitorConfig configures dynamic locked-RAM ceiling and CPU load evaluation.
type MonitorConfig struct {
	// MaxLockedBytes is the configured hard cap in bytes; 0 means uncapped (bounded only by MemRatio * MemAvailable).
	MaxLockedBytes uint64
	// MemRatio is the maximum fraction of MemAvailable allowed for locked RAM (default 0.75).
	MemRatio float64
	// CacheTTL controls how long system stats are cached (default 5s unless DisableCache is true).
	CacheTTL time.Duration
	// DisableCache disables snapshot caching so every query reads fresh stats.
	DisableCache bool
	// HighCPUThreshold marks HighCPULoad when LoadAvg1m > HighCPUThreshold * NumCPU (default 0.85).
	HighCPUThreshold float64
	// Provider overrides the default OS stats reader (useful for tests).
	Provider Provider
	// Now overrides the clock used for TTL caching (defaults to time.Now).
	Now func() time.Time
}

// Monitor computes min(configCap, 0.75 * MemAvailable) and high-CPU status with TTL caching.
type Monitor struct {
	maxLockedBytes   uint64
	memRatio         float64
	cacheTTL         time.Duration
	disableCache     bool
	highCPUThreshold float64
	provider         Provider
	now              func() time.Time

	mu     sync.Mutex
	cached Snapshot
	valid  bool
}

// NewMonitor validates cfg and constructs a Monitor.
func NewMonitor(cfg MonitorConfig) (*Monitor, error) {
	ratio := cfg.MemRatio
	if ratio == 0 {
		ratio = DefaultMemAvailableRatio
	}
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1.0 {
		return nil, fmt.Errorf("%w: mem ratio %.4f must be in (0, 1]", ErrInvalidConfig, ratio)
	}

	cpuThresh := cfg.HighCPUThreshold
	if cpuThresh == 0 {
		cpuThresh = DefaultHighCPUThreshold
	}
	if math.IsNaN(cpuThresh) || math.IsInf(cpuThresh, 0) || cpuThresh < 0 {
		return nil, fmt.Errorf("%w: high CPU threshold %.4f must be >= 0", ErrInvalidConfig, cpuThresh)
	}

	ttl := cfg.CacheTTL
	if !cfg.DisableCache && ttl <= 0 {
		ttl = DefaultCacheTTL
	}

	prov := cfg.Provider
	if prov == nil {
		prov = ProcProvider{}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Monitor{
		maxLockedBytes:   cfg.MaxLockedBytes,
		memRatio:         ratio,
		cacheTTL:         ttl,
		disableCache:     cfg.DisableCache,
		highCPUThreshold: cpuThresh,
		provider:         prov,
		now:              nowFn,
	}, nil
}

// Snapshot returns a cached or freshly sampled capacity & CPU load evaluation.
// Fails closed by returning an error if sampling fails after cache expiry.
func (m *Monitor) Snapshot(ctx context.Context) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	if !m.disableCache && m.valid && now.Sub(m.cached.SampledAt) < m.cacheTTL {
		return m.cached, nil
	}

	stats, err := m.provider.Stats(ctx)
	if err != nil {
		m.valid = false
		return Snapshot{}, err
	}

	dynLimit := scaleBytes(stats.MemAvailableBytes, m.memRatio)
	ceiling := dynLimit
	if m.maxLockedBytes > 0 && m.maxLockedBytes < ceiling {
		ceiling = m.maxLockedBytes
	}

	numCPU := stats.NumCPU
	if numCPU <= 0 {
		numCPU = runtime.NumCPU()
	}
	highCPU := stats.LoadAvg1m > m.highCPUThreshold*float64(numCPU)

	snap := Snapshot{
		Stats:             stats,
		CeilingBytes:      ceiling,
		DynamicLimitBytes: dynLimit,
		ConfigCapBytes:    m.maxLockedBytes,
		HighCPULoad:       highCPU,
		SampledAt:         now,
	}
	m.cached = snap
	m.valid = true
	return snap, nil
}

// Ceiling returns the effective locked-RAM ceiling in bytes: min(configCap, ratio * MemAvailable).
func (m *Monitor) Ceiling(ctx context.Context) (uint64, error) {
	snap, err := m.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	return snap.CeilingBytes, nil
}

// IsHighCPULoad reports whether 1-minute load average exceeds HighCPUThreshold * NumCPU.
func (m *Monitor) IsHighCPULoad(ctx context.Context) (bool, error) {
	snap, err := m.Snapshot(ctx)
	if err != nil {
		return false, err
	}
	return snap.HighCPULoad, nil
}

// Invalidate clears the cached snapshot so the next call forces a fresh read.
func (m *Monitor) Invalidate() {
	m.mu.Lock()
	m.valid = false
	m.cached = Snapshot{}
	m.mu.Unlock()
}

func scaleBytes(avail uint64, ratio float64) uint64 {
	if ratio == DefaultMemAvailableRatio {
		// Exact integer math for 3/4 without float64 precision loss on large RAM.
		q := avail / 4
		r := avail % 4
		return q*3 + (r*3)/4
	}
	if ratio >= 1.0 {
		return avail
	}
	if ratio <= 0 {
		return 0
	}
	return uint64(float64(avail) * ratio)
}
