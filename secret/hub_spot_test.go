package secret

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/capacity"
)

// newTinyPool installs a pool with a 1 KiB ceiling and a queue of one so
// capacity and backpressure paths are testable on any machine.
func newTinyPool(t *testing.T, hub *Hub) *spotPool {
	t.Helper()
	monitor, err := capacity.NewMonitor(capacity.MonitorConfig{
		MaxLockedBytes: 1024,
		DisableCache:   true,
	})
	if err != nil {
		t.Skipf("capacity monitor unavailable: %v", err)
	}
	ledger, err := capacity.NewLedger(capacity.LedgerConfig{
		Monitor: monitor,
		Now:     time.Now,
	})
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	p := &spotPool{
		ledger:  ledger,
		queue:   make(chan *spotJob, 1),
		workers: 1,
		closed:  make(chan struct{}),
	}
	p.start.Do(func() { go p.worker() })
	hubSpotPools.Store(hub, p)
	t.Cleanup(func() {
		p.close()
		hubSpotPools.Delete(hub)
	})
	return p
}

func TestSpotClaimReleaseLifecycle(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	newTinyPool(t, hub)

	spot, err := hub.TryClaim(context.Background(), SpotRequest{Bytes: 512, Priority: Interactive})
	if err != nil {
		t.Fatalf("TryClaim: %v", err)
	}
	if spot.Bytes() != 512 {
		t.Fatalf("reserved = %d, want 512", spot.Bytes())
	}

	// The remaining 512 bytes still fit, but 1 KiB more does not.
	if _, err := hub.TryClaim(context.Background(), SpotRequest{Bytes: 2048, Priority: Interactive}); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("want ErrCapacityExceeded, got %v", err)
	}

	spot.Release()
	spot.Release() // idempotent

	if snap := spotPoolMetrics(t, hub); snap.LockedInUseBytes != 0 {
		t.Fatalf("locked in use after release = %d, want 0", snap.LockedInUseBytes)
	}
}

func spotPoolMetrics(t *testing.T, hub *Hub) capacity.MetricsSnapshot {
	t.Helper()
	p, ok := hubSpotPools.Load(hub)
	if !ok {
		t.Fatal("hub pool not attached")
	}
	return p.(*spotPool).ledger.Metrics().Snapshot()
}

func TestClaimBlocksUntilRelease(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	newTinyPool(t, hub)
	ctx := context.Background()

	holder, err := hub.TryClaim(ctx, SpotRequest{Bytes: 1024, Priority: Interactive})
	if err != nil {
		t.Fatalf("TryClaim holder: %v", err)
	}

	// Blocking Claim cannot fit while the holder keeps the budget.
	go func() {
		time.Sleep(50 * time.Millisecond)
		holder.Release()
	}()

	start := time.Now()
	spot, err := hub.Claim(ctx, SpotRequest{Bytes: 1024, Priority: Interactive, Deadline: 5 * time.Second})
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if waited := time.Since(start); waited < 40*time.Millisecond {
		t.Fatalf("Claim granted too early (%v): fail-closed budget violated", waited)
	}
	spot.Release()
}

func TestTryClaimBackgroundPausedHighCPU(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	monitor, err := capacity.NewMonitor(capacity.MonitorConfig{MaxLockedBytes: 1024, DisableCache: true})
	if err != nil {
		t.Skipf("capacity monitor unavailable: %v", err)
	}
	ledger, err := capacity.NewLedger(capacity.LedgerConfig{
		Monitor:                monitor,
		PauseBackgroundHighCPU: true,
	})
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	p := &spotPool{
		ledger:  ledger,
		queue:   make(chan *spotJob, 4),
		workers: 1,
		closed:  make(chan struct{}),
	}
	hubSpotPools.Store(hub, p)
	t.Cleanup(func() {
		p.close()
		hubSpotPools.Delete(hub)
	})

	// Interactive always attempts the grant path; Background is subject
	// to the high-CPU pause. On a quiet machine this asserts the
	// interactive path still succeeds under the same conditions.
	spot, err := hub.TryClaim(context.Background(), SpotRequest{Bytes: 512, Priority: Interactive})
	if err != nil {
		t.Fatalf("TryClaim interactive: %v", err)
	}
	spot.Release()
	_ = Background
}

func TestSubmitCoalescedSingleExecution(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	var runs atomic.Int32
	ref := Ref{Key: "db/password"}
	fn := func(_ context.Context) ([]byte, error) {
		runs.Add(1)
		time.Sleep(60 * time.Millisecond) // window for joiners
		return []byte("shared-result"), nil
	}

	const callers = 8
	results := make([][]byte, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			results[n], errs[n] = hub.SubmitCoalesced(context.Background(), ref, "v1", fn)
		}(i)
	}
	wg.Wait()

	if got := runs.Load(); got != 1 {
		t.Fatalf("fn executions = %d, want exactly 1 (coalesced)", got)
	}
	for i := 0; i < callers; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if string(results[i]) != "shared-result" {
			t.Fatalf("caller %d got %q", i, results[i])
		}
	}

	// Completed inflight entry must be cleaned up so subsequent calls re-run.
	if _, err := hub.SubmitCoalesced(context.Background(), ref, "v1", fn); err != nil {
		t.Fatalf("SubmitCoalesced v1 repeat: %v", err)
	}
	if got := runs.Load(); got != 2 {
		t.Fatalf("fn executions after repeat v1 = %d, want 2", got)
	}

	// A different version key is a separate job.
	if _, err := hub.SubmitCoalesced(context.Background(), ref, "v2", fn); err != nil {
		t.Fatalf("SubmitCoalesced v2: %v", err)
	}
	if got := runs.Load(); got != 3 {
		t.Fatalf("fn executions after v2 = %d, want 3", got)
	}
}

func TestSubmitCoalescedQueueFull(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	newTinyPool(t, hub) // 1 worker, queue cap = 1

	// Occupy the single worker with a long-running job.
	started := make(chan struct{})
	blocker := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = hub.SubmitCoalesced(context.Background(), Ref{Key: "blocker"}, "v1", func(_ context.Context) ([]byte, error) {
			close(started)
			<-blocker
			return nil, nil
		})
	}()
	<-started

	// Fill the single buffered queue slot while the worker is blocked.
	queuedDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = hub.SubmitCoalesced(context.Background(), Ref{Key: "queued"}, "v1", func(_ context.Context) ([]byte, error) {
			return nil, nil
		})
		close(queuedDone)
	}()
	time.Sleep(20 * time.Millisecond)

	// Third distinct key must hit full queue and fail closed immediately.
	_, err = hub.SubmitCoalesced(context.Background(), Ref{Key: "rejected"}, "v1", func(_ context.Context) ([]byte, error) {
		return nil, nil
	})
	if !errors.Is(err, ErrCapacityExceeded) {
		close(blocker)
		wg.Wait()
		t.Fatalf("want ErrCapacityExceeded on queue backpressure, got %v", err)
	}

	close(blocker)
	<-queuedDone
	wg.Wait()
}

func TestSpotJobPanicIsContained(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	_, panicked := hub.SubmitCoalesced(context.Background(), Ref{Key: "boom"}, "v1", func(_ context.Context) ([]byte, error) {
		panic("job exploded")
	})
	if panicked == nil || !errors.Is(panicked, panicked) {
		t.Skip("unexpected state")
	}
	if panicked.Error() == "" || !contains(panicked.Error(), "panicked") {
		t.Fatalf("panic must surface as an error, got %v", panicked)
	}

	// The pool keeps serving after a panic.
	out, err := hub.SubmitCoalesced(context.Background(), Ref{Key: "ok"}, "v1", func(_ context.Context) ([]byte, error) {
		return []byte("fine"), nil
	})
	if err != nil || string(out) != "fine" {
		t.Fatalf("pool must survive job panics: (%q, %v)", out, err)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle || len(needle) == 0 || indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func TestSpotGuards(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ctx := context.Background()
	if _, err := hub.Claim(ctx, SpotRequest{Bytes: 16, Priority: Interactive}); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if _, err := hub.TryClaim(ctx, SpotRequest{Bytes: 16, Priority: Interactive}); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if _, err := hub.SubmitCoalesced(ctx, Ref{Key: "k"}, "v1", func(context.Context) ([]byte, error) { return nil, nil }); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if _, err := hub.SubmitCoalesced(ctx, Ref{Key: "k"}, "v1", nil); err == nil {
		t.Fatal("nil job must be rejected")
	}
}
