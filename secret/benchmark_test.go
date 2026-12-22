package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

const (
	nfrExecuteCacheHitP50Max   = 1 * time.Millisecond
	nfrExecuteCacheHitP99Max   = 10 * time.Millisecond
	nfrExecuteCacheMissSlack   = 50 * time.Millisecond
	nfrThroughput4WorkersMin   = 5000.0
	nfrStartupMax              = 300 * time.Millisecond
	nfrExecuteCacheHitMaxAlloc = 96.0
)

func skipNFRTimingUnderRace(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("skipping timing NFR target under -race instrumentation (measured on non-race builds)")
	}
}

type benchVault struct {
	name  string
	rtt   time.Duration
	blobs map[string][]byte
	calls atomic.Int64
}

func (v *benchVault) Name() string { return v.name }
func (v *benchVault) Get(ctx context.Context, ref Ref) ([]byte, error) {
	v.calls.Add(1)
	if v.rtt > 0 {
		timer := time.NewTimer(v.rtt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	blob, ok := v.blobs[ref.Key]
	if !ok {
		return nil, fmt.Errorf("benchVault: missing key %q", ref.Key)
	}
	return blob, nil
}
func (v *benchVault) Put(_ context.Context, _ Ref, _ *Buffer) error            { return nil }
func (v *benchVault) Rotate(_ context.Context, _ Ref, _ *Buffer) (string, error) { return "v1", nil }

type trivialOp struct {
	name string
	ref  Ref
	done []byte
}

func (o *trivialOp) Name() string            { return o.name }
func (o *trivialOp) Ref() Ref                { return o.ref }
func (o *trivialOp) SecretSpec() SecretSpec  { return SecretSpec{EntropyBits: 256, Format: SecretFormatRaw} }
func (o *trivialOp) Lifecycle() LifecyclePolicy {
	return LifecyclePolicy{MaxKeep: 1, TTL: 0, GraceTTL: 0}
}
func (o *trivialOp) Run(_ context.Context, plain *Buffer, _ []byte) ([]byte, error) {
	if err := plain.Reveal(func(raw []byte) error {
		if len(raw) == 0 {
			return errors.New("empty secret")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return o.done, nil
}

type benchFixture struct {
	hub      *Hub
	provider *StaticKeyProvider
	vault    *benchVault
	runner   OpRunner
	ref      Ref
}

func (f *benchFixture) close() {
	if f.hub != nil {
		_ = f.hub.Close()
	}
	if f.provider != nil {
		_ = f.provider.Close()
	}
}

func newBenchFixture(tb testing.TB, rtt time.Duration, hubOpts ...Option) *benchFixture {
	tb.Helper()
	master := make([]byte, EnvelopeKeySize)
	for i := range master {
		master[i] = byte(i + 1)
	}
	ref := Ref{Adaptor: "bench", Key: "prod/api-token"}

	masterBuf, err := locked.NewFromBytes(bytes.Clone(master))
	if err != nil {
		tb.Skipf("locked memory unavailable: %v", err)
	}
	plainBuf, err := locked.NewFromBytes([]byte("bench-secret-material-32bytes!!!"))
	if err != nil {
		_ = masterBuf.Destroy()
		tb.Skipf("locked memory unavailable: %v", err)
	}
	blob, err := envelope.Seal(plainBuf, ref.Key, testKeyID, masterBuf)
	_ = plainBuf.Destroy()
	_ = masterBuf.Destroy()
	if err != nil {
		tb.Fatalf("envelope.Seal: %v", err)
	}

	provider, err := NewStaticKeyProvider(testKeyID, master)
	if err != nil {
		if errors.Is(err, ErrMlockFailed) {
			tb.Skipf("locked memory unavailable: %v", err)
		}
		tb.Fatalf("NewStaticKeyProvider: %v", err)
	}

	hub, err := New(append([]Option{WithKeyProvider(provider)}, hubOpts...)...)
	if err != nil {
		_ = provider.Close()
		tb.Fatalf("secret.New: %v", err)
	}
	vault := &benchVault{name: "bench", rtt: rtt, blobs: map[string][]byte{ref.Key: blob}}
	_ = hub.Register(vault)
	_ = hub.SetDefault("bench")
	runner, err := hub.RegisterOp(&trivialOp{name: "trivial", ref: ref, done: []byte("ok")})
	if err != nil {
		_ = hub.Close()
		_ = provider.Close()
		tb.Fatalf("hub.RegisterOp: %v", err)
	}
	return &benchFixture{hub: hub, provider: provider, vault: vault, runner: runner, ref: ref}
}

func quantileDuration(samples []time.Duration, q float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	idx := int(float64(len(sorted)-1) * q)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func reportLatencyMetrics(b *testing.B, samples []time.Duration) {
	b.Helper()
	if len(samples) == 0 {
		return
	}
	b.ReportMetric(float64(quantileDuration(samples, 0.50).Nanoseconds())/1e3, "p50-us")
	b.ReportMetric(float64(quantileDuration(samples, 0.99).Nanoseconds())/1e3, "p99-us")
}

func BenchmarkExecuteCacheHit(b *testing.B) {
	fx := newBenchFixture(b, 0)
	defer fx.close()
	ctx, in := context.Background(), []byte("req")
	_ = fx.runner.Exec(NewOpCall(ctx, in))

	samples := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		call := NewOpCall(ctx, in)
		start := time.Now()
		err := fx.runner.Exec(call)
		samples = append(samples, time.Since(start))
		if err != nil {
			b.Fatalf("Exec: %v", err)
		}
	}
	b.StopTimer()
	reportLatencyMetrics(b, samples)
}

func BenchmarkExecuteCacheMiss(b *testing.B) {
	fx := newBenchFixture(b, 0, WithCache(0, 0))
	defer fx.close()
	ctx, in := context.Background(), []byte("req")

	samples := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		call := NewOpCall(ctx, in)
		start := time.Now()
		err := fx.runner.Exec(call)
		samples = append(samples, time.Since(start))
		if err != nil {
			b.Fatalf("Exec miss: %v", err)
		}
	}
	b.StopTimer()
	reportLatencyMetrics(b, samples)
}

func BenchmarkThroughput4Workers(b *testing.B) {
	fx := newBenchFixture(b, 0)
	defer fx.close()
	ctx, in := context.Background(), []byte("req")
	_ = fx.runner.Exec(NewOpCall(ctx, in))

	const workers = 4
	var idx, errCount atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for int(idx.Add(1)) <= b.N {
				if err := fx.runner.Exec(NewOpCall(ctx, in)); err != nil {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	b.StopTimer()
	if errCount.Load() > 0 {
		b.Fatalf("4-worker Exec saw %d errors", errCount.Load())
	}
	if elapsed > 0 {
		b.ReportMetric(float64(b.N)/elapsed.Seconds(), "ops/s")
	}
}

func BenchmarkHubStartup(b *testing.B) {
	master := make([]byte, EnvelopeKeySize)
	for i := range master {
		master[i] = byte(i + 1)
	}
	provider, err := NewStaticKeyProvider(testKeyID, master)
	if err != nil {
		if errors.Is(err, ErrMlockFailed) {
			b.Skipf("locked memory unavailable: %v", err)
		}
		b.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	vault := &benchVault{name: "bench", blobs: map[string][]byte{}}
	op := &trivialOp{name: "trivial", ref: Ref{Adaptor: "bench", Key: "prod/api-token"}, done: []byte("ok")}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		h, err := New(WithKeyProvider(provider))
		if err != nil {
			b.Fatalf("New: %v", err)
		}
		_ = h.Register(vault)
		_ = h.SetDefault("bench")
		if _, err := h.RegisterOp(op); err != nil {
			_ = h.Close()
			b.Fatalf("RegisterOp: %v", err)
		}
		_ = h.Close()
	}
}

func TestNFRExecuteCacheHitLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR latency test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	fx := newBenchFixture(t, 0)
	defer fx.close()
	ctx, in := context.Background(), []byte("req")
	if err := fx.runner.Exec(NewOpCall(ctx, in)); err != nil {
		t.Fatalf("warmup Exec: %v", err)
	}

	const iterations = 500
	samples := make([]time.Duration, iterations)
	for i := range iterations {
		call := NewOpCall(ctx, in)
		start := time.Now()
		err := fx.runner.Exec(call)
		samples[i] = time.Since(start)
		if err != nil {
			t.Fatalf("Exec[%d]: %v", i, err)
		}
	}
	p50 := quantileDuration(samples, 0.50)
	p99 := quantileDuration(samples, 0.99)
	t.Logf("OpCall cache-hit latency (n=%d): p50=%v p99=%v", iterations, p50, p99)
	if p50 >= nfrExecuteCacheHitP50Max {
		t.Errorf("p50 = %v, want < %v", p50, nfrExecuteCacheHitP50Max)
	}
	if p99 >= nfrExecuteCacheHitP99Max {
		t.Errorf("p99 = %v, want < %v", p99, nfrExecuteCacheHitP99Max)
	}
}

func TestNFRExecuteCacheMissLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR cache-miss latency test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	const simulatedRTT = 2 * time.Millisecond
	fx := newBenchFixture(t, simulatedRTT, WithCache(0, 0))
	defer fx.close()
	ctx, in := context.Background(), []byte("req")

	const iterations = 50
	samples := make([]time.Duration, iterations)
	for i := range iterations {
		call := NewOpCall(ctx, in)
		start := time.Now()
		err := fx.runner.Exec(call)
		samples[i] = time.Since(start)
		if err != nil {
			t.Fatalf("Exec miss[%d]: %v", i, err)
		}
	}
	p99 := quantileDuration(samples, 0.99)
	budget := simulatedRTT + nfrExecuteCacheMissSlack
	if p99 > budget {
		t.Errorf("cache-miss p99 = %v, want <= %v", p99, budget)
	}
}

func TestNFRThroughput4Workers(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR 4-worker throughput test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	fx := newBenchFixture(t, 0)
	defer fx.close()
	ctx, in := context.Background(), []byte("req")
	_ = fx.runner.Exec(NewOpCall(ctx, in))

	const workers, opsPerWorker = 4, 1000
	var errCount atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	start := time.Now()
	for range workers {
		go func() {
			defer wg.Done()
			for range opsPerWorker {
				if err := fx.runner.Exec(NewOpCall(ctx, in)); err != nil {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	if errCount.Load() > 0 {
		t.Fatalf("saw %d errors", errCount.Load())
	}
	if opsPerSec := float64(workers*opsPerWorker) / elapsed.Seconds(); opsPerSec < nfrThroughput4WorkersMin {
		t.Errorf("throughput = %.0f ops/s, want >= %.0f", opsPerSec, nfrThroughput4WorkersMin)
	}
}

func TestNFRAllocationsPerRun(t *testing.T) {
	fx := newBenchFixture(t, 0)
	defer fx.close()
	ctx, in := context.Background(), []byte("req")
	_ = fx.runner.Exec(NewOpCall(ctx, in))

	var runErr error
	allocs := testing.AllocsPerRun(100, func() {
		if err := fx.runner.Exec(NewOpCall(ctx, in)); err != nil {
			runErr = err
		}
	})
	if runErr != nil {
		t.Fatalf("Exec during AllocsPerRun: %v", runErr)
	}
	t.Logf("OpCall cache-hit AllocsPerRun = %.1f (ceiling <= %.1f)", allocs, nfrExecuteCacheHitMaxAlloc)
	if allocs > nfrExecuteCacheHitMaxAlloc {
		t.Errorf("AllocsPerRun = %.1f, want <= %.1f", allocs, nfrExecuteCacheHitMaxAlloc)
	}
}

func TestNFRStartupLatency(t *testing.T) {
	skipNFRTimingUnderRace(t)
	master := make([]byte, EnvelopeKeySize)
	for i := range master {
		master[i] = byte(i + 1)
	}
	provider, err := NewStaticKeyProvider(testKeyID, master)
	if err != nil {
		if errors.Is(err, ErrMlockFailed) {
			t.Skipf("locked memory unavailable: %v", err)
		}
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	vault := &benchVault{name: "bench", blobs: map[string][]byte{}}
	op := &trivialOp{name: "trivial", ref: Ref{Adaptor: "bench", Key: "prod/api-token"}, done: []byte("ok")}

	start := time.Now()
	hub, err := New(WithKeyProvider(provider))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	_ = hub.Register(vault)
	_ = hub.SetDefault("bench")
	if _, err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= nfrStartupMax {
		t.Errorf("startup latency = %v, want < %v", elapsed, nfrStartupMax)
	}
}
