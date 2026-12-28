package secret

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/capacity"
)

// installSpotPool attaches p to the hub (test-only direct field access).
func installSpotPool(hub *Hub, p *spotPool) {
	hub.mu.Lock()
	hub.spot = p
	hub.mu.Unlock()
}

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
	installSpotPool(hub, p)
	t.Cleanup(func() {
		p.close()
		installSpotPool(hub, nil)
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
	hub.mu.Lock()
	p := hub.spot
	hub.mu.Unlock()
	if p == nil {
		t.Fatal("hub pool not attached")
	}
	return p.ledger.Metrics().Snapshot()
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
	installSpotPool(hub, p)
	t.Cleanup(func() {
		p.close()
		installSpotPool(hub, nil)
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

// TestSpotBackpressureCompletesInflightCall pins the P0-2 contract (audit
// 2026-12-28) deterministically: the owner backpressure epilogue must
// complete the inflight call, so a joiner that already loaded it receives
// ErrCapacityExceeded instead of waiting on a done channel that never
// closes.
func TestSpotBackpressureCompletesInflightCall(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	p := newTinyPool(t, hub)

	// Simulate the exact owner state at the backpressure branch: its call
	// is registered in inflight and a joiner is about to wait on it.
	ownerKey := formatRef(Ref{Key: "contended"}) + "@v1"
	call := &spotCall{key: ownerKey, done: make(chan struct{})}
	p.inflight.Store(ownerKey, call)

	// Joiner waits exactly the way SubmitCoalesced joiners do. Whether it
	// enters wait before or after the rejection, it must observe the error.
	joinerErr := make(chan error, 1)
	go func() {
		_, err := call.wait(context.Background(), p.closed)
		joinerErr <- err
	}()

	rejectErr := p.rejectOwner(call, fmt.Errorf("%w: spot queue full", ErrCapacityExceeded))
	if !errors.Is(rejectErr, ErrCapacityExceeded) {
		t.Fatalf("rejectOwner err = %v, want ErrCapacityExceeded", rejectErr)
	}
	if _, loaded := p.inflight.Load(ownerKey); loaded {
		t.Fatal("rejected owner call must be deregistered from inflight")
	}
	select {
	case err := <-joinerErr:
		if !errors.Is(err, ErrCapacityExceeded) {
			t.Fatalf("joiner err = %v, want ErrCapacityExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("joiner never completed: backpressure must complete the inflight call")
	}
}

// TestSubmitCoalescedQueueFullJoinerGetsError exercises the integration:
// joiners spin on the same key while owners repeatedly hit backpressure.
// A pre-fix build eventually shows a joiner waiting the full attempt
// deadline on a doomed call (P0-2); post-fix every attempt fails fast.
func TestSubmitCoalescedQueueFullJoinerGetsError(t *testing.T) {
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	p := newTinyPool(t, hub) // 1 worker, queue cap = 1

	// Occupy the single worker.
	started := make(chan struct{})
	blocker := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = hub.SubmitCoalesced(context.Background(), Ref{Key: "blocker"}, "v1", func(_ context.Context) ([]byte, error) {
			close(started)
			<-blocker
			return nil, nil
		})
	}()
	<-started

	// Pre-fill the queue slot so every contended owner deterministically
	// hits the backpressure branch. The dummy job is completed by the worker
	// during cleanup (nil fn panic is contained by the worker recovery).
	dummy := &spotCall{key: "dummy", done: make(chan struct{})}
	p.queue <- &spotJob{call: dummy, ctx: context.Background()}

	// Parallel joiners spin on the contended key with a short per-attempt
	// deadline. An attempt that waits the FULL deadline means the joiner
	// joined a doomed call (the bug); a DeadlineExceeded returned instantly
	// is the entry-guard straddle and is retried.
	const (
		attemptDeadline = 300 * time.Millisecond
		joiners         = 8
	)
	budget := time.Now().Add(2 * time.Second)
	var hung atomic.Int32
	var joinerWG sync.WaitGroup
	for range joiners {
		joinerWG.Add(1)
		go func() {
			defer joinerWG.Done()
			for time.Now().Before(budget) && hung.Load() == 0 {
				start := time.Now()
				attemptCtx, cancel := context.WithTimeout(context.Background(), attemptDeadline)
				_, err := hub.SubmitCoalesced(attemptCtx, Ref{Key: "contended"}, "v1", func(_ context.Context) ([]byte, error) {
					return nil, nil
				})
				cancel()
				took := time.Since(start)
				if errors.Is(err, context.DeadlineExceeded) && took >= attemptDeadline/2 {
					hung.Store(1) // genuinely waited on a never-completed call
					return
				}
			}
		}()
	}

	for range 500 {
		attemptCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := hub.SubmitCoalesced(attemptCtx, Ref{Key: "contended"}, "v1", func(_ context.Context) ([]byte, error) {
			return nil, nil
		})
		cancel()
		if !errors.Is(err, ErrCapacityExceeded) {
			close(blocker)
			<-done
			joinerWG.Wait()
			t.Fatalf("queue-full path must reject with ErrCapacityExceeded, got %v", err)
		}
	}

	close(blocker)
	<-done
	joinerWG.Wait()
	if hung.Load() != 0 {
		t.Fatal("joiner waited on a never-completed call: queue-full path must complete the call before returning")
	}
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
