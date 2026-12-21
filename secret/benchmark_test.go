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

// NFR targets defined in PRD §10 (v1 non-functional benchmarks).
const (
	nfrExecuteCacheHitP50Max   = 1 * time.Millisecond
	nfrExecuteCacheHitP99Max   = 10 * time.Millisecond
	nfrExecuteCacheMissSlack   = 50 * time.Millisecond
	nfrGenericCryptoP50Max     = 500 * time.Microsecond
	nfrThroughput4WorkersMin   = 5000.0 // ops/s
	nfrStartupMax              = 300 * time.Millisecond
	nfrExecuteCacheHitMaxAlloc = 64.0
)

// skipNFRTimingUnderRace skips timing-sensitive NFR assertions when the race
// detector is active: race instrumentation multiplies latency/throughput
// overhead, while PRD §10 targets are measured on normal builds.
func skipNFRTimingUnderRace(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("skipping timing NFR target under -race instrumentation (measured on non-race builds)")
	}
}

// benchVault is an in-memory Adaptor with optional simulated backend RTT.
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

// trivialOp is a zero-allocation OpAdaptor representing minimal enclave work:
// it enters the scoped Reveal window without copying secret bytes to the heap
// and returns a pre-allocated finished marker slice.
type trivialOp struct {
	name string
	done []byte
}

func (o *trivialOp) Name() string { return o.name }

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
	ref      Ref
	blob     []byte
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

	opts := append([]Option{WithKeyProvider(provider)}, hubOpts...)
	hub, err := New(opts...)
	if err != nil {
		_ = provider.Close()
		tb.Fatalf("secret.New: %v", err)
	}

	vault := &benchVault{
		name:  "bench",
		rtt:   rtt,
		blobs: map[string][]byte{ref.Key: blob},
	}
	if err := hub.Register(vault); err != nil {
		_ = hub.Close()
		_ = provider.Close()
		tb.Fatalf("hub.Register: %v", err)
	}
	if err := hub.SetDefault("bench"); err != nil {
		_ = hub.Close()
		_ = provider.Close()
		tb.Fatalf("hub.SetDefault: %v", err)
	}
	if err := hub.RegisterOp(&trivialOp{name: "trivial", done: []byte("ok")}); err != nil {
		_ = hub.Close()
		_ = provider.Close()
		tb.Fatalf("hub.RegisterOp: %v", err)
	}

	return &benchFixture{
		hub:      hub,
		provider: provider,
		vault:    vault,
		ref:      ref,
		blob:     blob,
	}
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
	p50 := quantileDuration(samples, 0.50)
	p99 := quantileDuration(samples, 0.99)
	b.ReportMetric(float64(p50.Nanoseconds())/1e3, "p50-us")
	b.ReportMetric(float64(p99.Nanoseconds())/1e3, "p99-us")
}

// BenchmarkExecuteCacheHit measures steady-state Hub.Execute latency and heap
// allocations when the ciphertext envelope is served from the Hub cache.
func BenchmarkExecuteCacheHit(b *testing.B) {
	fx := newBenchFixture(b, 0)
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")

	// Warm up ciphertext cache.
	if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
		b.Fatalf("warmup Execute: %v", err)
	}

	samples := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		out, err := fx.hub.Execute(ctx, fx.ref, "trivial", in)
		elapsed := time.Since(start)
		if err != nil || len(out) != 2 {
			b.Fatalf("Execute: out=%q err=%v", out, err)
		}
		samples = append(samples, elapsed)
	}
	b.StopTimer()
	reportLatencyMetrics(b, samples)
}

// BenchmarkExecuteCacheMiss measures Hub.Execute latency on cache misses
// (cache disabled via WithCache(0, 0), forcing backend Get + envelope Open).
func BenchmarkExecuteCacheMiss(b *testing.B) {
	fx := newBenchFixture(b, 0, WithCache(0, 0))
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")

	samples := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		out, err := fx.hub.Execute(ctx, fx.ref, "trivial", in)
		elapsed := time.Since(start)
		if err != nil || len(out) != 2 {
			b.Fatalf("Execute miss: out=%q err=%v", out, err)
		}
		samples = append(samples, elapsed)
	}
	b.StopTimer()
	reportLatencyMetrics(b, samples)
}

// BenchmarkGenericCryptoOps measures built-in KMS-style generic crypto
// operations (Encrypt, Decrypt, Sign, HMAC, Verify) on a cached secret ref.
func BenchmarkGenericCryptoOps(b *testing.B) {
	fx := newBenchFixture(b, 0)
	defer fx.close()

	ctx := context.Background()
	payload := []byte("benchmark-message-payload-for-generic-crypto-ops")

	// Prime cache and precompute fixtures for Decrypt and Verify.
	sealedData, err := fx.hub.Encrypt(ctx, fx.ref, payload)
	if err != nil {
		b.Fatalf("prime Encrypt: %v", err)
	}
	macTag, err := fx.hub.Sign(ctx, fx.ref, payload)
	if err != nil {
		b.Fatalf("prime Sign: %v", err)
	}
	signedToken := append(slices.Clone(payload), macTag...)

	b.Run("Encrypt", func(b *testing.B) {
		samples := make([]time.Duration, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			ct, err := fx.hub.Encrypt(ctx, fx.ref, payload)
			elapsed := time.Since(start)
			if err != nil || len(ct) == 0 {
				b.Fatalf("Encrypt: %v", err)
			}
			samples = append(samples, elapsed)
		}
		b.StopTimer()
		reportLatencyMetrics(b, samples)
	})

	b.Run("Decrypt", func(b *testing.B) {
		samples := make([]time.Duration, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			pt, err := fx.hub.Decrypt(ctx, fx.ref, sealedData)
			elapsed := time.Since(start)
			if err != nil || !bytes.Equal(pt, payload) {
				b.Fatalf("Decrypt: %v", err)
			}
			samples = append(samples, elapsed)
		}
		b.StopTimer()
		reportLatencyMetrics(b, samples)
	})

	b.Run("Sign", func(b *testing.B) {
		samples := make([]time.Duration, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			sig, err := fx.hub.Sign(ctx, fx.ref, payload)
			elapsed := time.Since(start)
			if err != nil || len(sig) != macSize {
				b.Fatalf("Sign: %v", err)
			}
			samples = append(samples, elapsed)
		}
		b.StopTimer()
		reportLatencyMetrics(b, samples)
	})

	b.Run("HMAC", func(b *testing.B) {
		samples := make([]time.Duration, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			tag, err := fx.hub.HMAC(ctx, fx.ref, payload)
			elapsed := time.Since(start)
			if err != nil || len(tag) != macSize {
				b.Fatalf("HMAC: %v", err)
			}
			samples = append(samples, elapsed)
		}
		b.StopTimer()
		reportLatencyMetrics(b, samples)
	})

	b.Run("Verify", func(b *testing.B) {
		samples := make([]time.Duration, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			ok, err := fx.hub.Verify(ctx, fx.ref, signedToken)
			elapsed := time.Since(start)
			if err != nil || !ok {
				b.Fatalf("Verify: ok=%t err=%v", ok, err)
			}
			samples = append(samples, elapsed)
		}
		b.StopTimer()
		reportLatencyMetrics(b, samples)
	})
}

// BenchmarkThroughput4Workers measures aggregate Hub.Execute throughput across
// 4 concurrent worker goroutines against a warm ciphertext cache.
func BenchmarkThroughput4Workers(b *testing.B) {
	fx := newBenchFixture(b, 0)
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")
	if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
		b.Fatalf("warmup Execute: %v", err)
	}

	const workers = 4
	var idx atomic.Int64
	var errCount atomic.Int64

	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				n := idx.Add(1)
				if int(n) > b.N {
					return
				}
				if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	b.StopTimer()

	if errCount.Load() > 0 {
		b.Fatalf("4-worker Execute encountered %d errors", errCount.Load())
	}
	if elapsed > 0 {
		b.ReportMetric(float64(b.N)/elapsed.Seconds(), "ops/s")
	}
}

// BenchmarkHubStartup measures cold Hub construction and registration latency
// without network calls.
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
	op := &trivialOp{name: "trivial", done: []byte("ok")}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, err := New(WithKeyProvider(provider))
		if err != nil {
			b.Fatalf("New: %v", err)
		}
		if err := h.Register(vault); err != nil {
			_ = h.Close()
			b.Fatalf("Register: %v", err)
		}
		if err := h.SetDefault("bench"); err != nil {
			_ = h.Close()
			b.Fatalf("SetDefault: %v", err)
		}
		if err := h.RegisterOp(op); err != nil {
			_ = h.Close()
			b.Fatalf("RegisterOp: %v", err)
		}
		_ = h.Close()
	}
}

// TestNFRExecuteCacheHitLatency verifies PRD §10: Execute cache-hit overhead
// p50 < 1ms and p99 < 10ms.
func TestNFRExecuteCacheHitLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR latency test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	fx := newBenchFixture(t, 0)
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")
	if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
		t.Fatalf("warmup Execute: %v", err)
	}
	if got := fx.vault.calls.Load(); got != 1 {
		t.Fatalf("expected 1 vault call on warmup, got %d", got)
	}

	const iterations = 500
	samples := make([]time.Duration, iterations)
	for i := 0; i < iterations; i++ {
		start := time.Now()
		out, err := fx.hub.Execute(ctx, fx.ref, "trivial", in)
		samples[i] = time.Since(start)
		if err != nil || len(out) != 2 {
			t.Fatalf("Execute[%d]: out=%q err=%v", i, out, err)
		}
	}

	if got := fx.vault.calls.Load(); got != 1 {
		t.Fatalf("cache hit regressed to %d vault calls", got)
	}

	p50 := quantileDuration(samples, 0.50)
	p99 := quantileDuration(samples, 0.99)
	t.Logf("Execute cache-hit latency (n=%d): p50=%v p99=%v", iterations, p50, p99)

	if p50 >= nfrExecuteCacheHitP50Max {
		t.Errorf("Execute cache-hit p50 = %v, want < %v", p50, nfrExecuteCacheHitP50Max)
	}
	if p99 >= nfrExecuteCacheHitP99Max {
		t.Errorf("Execute cache-hit p99 = %v, want < %v", p99, nfrExecuteCacheHitP99Max)
	}
}

// TestNFRExecuteCacheMissLatency verifies PRD §10: Execute cache-miss latency
// p99 <= vault RTT + 50ms.
func TestNFRExecuteCacheMissLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR cache-miss latency test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	const simulatedRTT = 2 * time.Millisecond
	fx := newBenchFixture(t, simulatedRTT, WithCache(0, 0))
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")

	const iterations = 50
	samples := make([]time.Duration, iterations)
	for i := 0; i < iterations; i++ {
		start := time.Now()
		out, err := fx.hub.Execute(ctx, fx.ref, "trivial", in)
		samples[i] = time.Since(start)
		if err != nil || len(out) != 2 {
			t.Fatalf("Execute miss[%d]: out=%q err=%v", i, out, err)
		}
	}

	p50 := quantileDuration(samples, 0.50)
	p99 := quantileDuration(samples, 0.99)
	budget := simulatedRTT + nfrExecuteCacheMissSlack
	t.Logf("Execute cache-miss latency (rtt=%v, n=%d): p50=%v p99=%v budget=%v", simulatedRTT, iterations, p50, p99, budget)

	if p99 > budget {
		t.Errorf("Execute cache-miss p99 = %v, want <= %v (rtt %v + %v)", p99, budget, simulatedRTT, nfrExecuteCacheMissSlack)
	}
}

// TestNFRGenericCryptoOpsLatency verifies PRD §10: built-in generic crypto
// operations achieve p50 < 0.5ms.
func TestNFRGenericCryptoOpsLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR generic crypto latency test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	fx := newBenchFixture(t, 0)
	defer fx.close()

	ctx := context.Background()
	payload := []byte("generic-crypto-nfr-latency-payload")

	sealedData, err := fx.hub.Encrypt(ctx, fx.ref, payload)
	if err != nil {
		t.Fatalf("prime Encrypt: %v", err)
	}
	sig, err := fx.hub.Sign(ctx, fx.ref, payload)
	if err != nil {
		t.Fatalf("prime Sign: %v", err)
	}
	signedToken := append(slices.Clone(payload), sig...)

	const iterations = 400
	ops := []struct {
		name string
		fn   func() error
	}{
		{
			name: "Encrypt",
			fn: func() error {
				_, err := fx.hub.Encrypt(ctx, fx.ref, payload)
				return err
			},
		},
		{
			name: "Decrypt",
			fn: func() error {
				pt, err := fx.hub.Decrypt(ctx, fx.ref, sealedData)
				if err != nil {
					return err
				}
				if !bytes.Equal(pt, payload) {
					return errors.New("decrypt mismatch")
				}
				return nil
			},
		},
		{
			name: "Sign",
			fn: func() error {
				_, err := fx.hub.Sign(ctx, fx.ref, payload)
				return err
			},
		},
		{
			name: "HMAC",
			fn: func() error {
				_, err := fx.hub.HMAC(ctx, fx.ref, payload)
				return err
			},
		},
		{
			name: "Verify",
			fn: func() error {
				ok, err := fx.hub.Verify(ctx, fx.ref, signedToken)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("verify returned false")
				}
				return nil
			},
		},
	}

	for _, op := range ops {
		samples := make([]time.Duration, iterations)
		for i := 0; i < iterations; i++ {
			start := time.Now()
			if err := op.fn(); err != nil {
				t.Fatalf("%s[%d]: %v", op.name, i, err)
			}
			samples[i] = time.Since(start)
		}
		p50 := quantileDuration(samples, 0.50)
		p99 := quantileDuration(samples, 0.99)
		t.Logf("Generic %s latency (n=%d): p50=%v p99=%v", op.name, iterations, p50, p99)
		if p50 >= nfrGenericCryptoP50Max {
			t.Errorf("%s p50 = %v, want < %v", op.name, p50, nfrGenericCryptoP50Max)
		}
	}
}

// TestNFRThroughput4Workers verifies PRD §10: 4 concurrent workers achieve
// >= 5,000 op/s on trivial cached Execute operations.
func TestNFRThroughput4Workers(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping NFR 4-worker throughput test in -short mode")
	}
	skipNFRTimingUnderRace(t)

	fx := newBenchFixture(t, 0)
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")
	if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
		t.Fatalf("warmup Execute: %v", err)
	}

	const (
		workers       = 4
		opsPerWorker  = 1000
		totalExecuted = workers * opsPerWorker
	)

	var errCount atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)

	start := time.Now()
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < opsPerWorker; i++ {
				if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if errCount.Load() > 0 {
		t.Fatalf("4-worker throughput test saw %d errors", errCount.Load())
	}

	opsPerSec := float64(totalExecuted) / elapsed.Seconds()
	t.Logf("4-worker throughput: %d ops in %v = %.0f ops/s (target >= %.0f ops/s)", totalExecuted, elapsed, opsPerSec, nfrThroughput4WorkersMin)

	if opsPerSec < nfrThroughput4WorkersMin {
		t.Errorf("4-worker throughput = %.0f ops/s, want >= %.0f ops/s", opsPerSec, nfrThroughput4WorkersMin)
	}
}

// TestNFRAllocationsPerRun measures heap allocations per steady-state Execute
// cache hit via testing.AllocsPerRun, ensuring bounded metadata overhead and
// zero plaintext heap copies.
func TestNFRAllocationsPerRun(t *testing.T) {
	fx := newBenchFixture(t, 0)
	defer fx.close()

	ctx := context.Background()
	in := []byte("req")
	if _, err := fx.hub.Execute(ctx, fx.ref, "trivial", in); err != nil {
		t.Fatalf("warmup Execute: %v", err)
	}

	var runErr error
	allocs := testing.AllocsPerRun(100, func() {
		_, err := fx.hub.Execute(ctx, fx.ref, "trivial", in)
		if err != nil {
			runErr = err
		}
	})
	if runErr != nil {
		t.Fatalf("Execute during AllocsPerRun: %v", runErr)
	}

	t.Logf("Execute cache-hit AllocsPerRun = %.1f (ceiling <= %.1f)", allocs, nfrExecuteCacheHitMaxAlloc)
	if allocs > nfrExecuteCacheHitMaxAlloc {
		t.Errorf("Execute cache-hit AllocsPerRun = %.1f, want <= %.1f", allocs, nfrExecuteCacheHitMaxAlloc)
	}
}

// TestNFRStartupLatency verifies PRD §10: Hub initialization and registration
// complete in < 300ms without network calls.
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
	op := &trivialOp{name: "trivial", done: []byte("ok")}

	start := time.Now()
	hub, err := New(WithKeyProvider(provider))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("bench"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	elapsed := time.Since(start)

	t.Logf("Hub cold startup latency = %v (target < %v)", elapsed, nfrStartupMax)
	if elapsed >= nfrStartupMax {
		t.Errorf("Hub startup latency = %v, want < %v", elapsed, nfrStartupMax)
	}
}
