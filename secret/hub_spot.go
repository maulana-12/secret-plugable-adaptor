package secret

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/capacity"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// SpotRequest describes a locked-RAM capacity claim for one unit of
// enclave work (Open, Seal, KDF derivation).
type SpotRequest struct {
	// Bytes is the locked-RAM size the work will occupy.
	Bytes uint64
	// Priority selects the scheduling class.
	Priority SpotPriority
	// Deadline bounds the blocking Claim wait (0 = bound by ctx only).
	Deadline time.Duration
}

// SpotPriority classifies claims for scheduling and backpressure.
type SpotPriority int

const (
	// Interactive is latency-sensitive foreground work.
	Interactive SpotPriority = iota
	// Background is refresh/rewrap/KDF batch work; paused on high CPU.
	Background
)

// Spot is a granted locked-RAM reservation. Release is idempotent and
// defer/panic-safe; forgetting it leaks budget until process exit.
type Spot struct {
	lease *capacity.Lease
}

// Release returns the reserved bytes to the budget.
func (s *Spot) Release() {
	if s == nil || s.lease == nil {
		return
	}
	s.lease.Release()
}

// Bytes reports the reserved locked-RAM size.
func (s *Spot) Bytes() uint64 {
	if s == nil || s.lease == nil {
		return 0
	}
	return s.lease.Bytes()
}

// hubSpotPools attaches a lazily-created spot pool to each hub without
// touching the Hub struct.
var hubSpotPools sync.Map // *Hub -> *spotPool

// spotPool wraps the capacity admission ledger with the bounded worker
// pool (min(4, NumCPU)) and per-ref+version request coalescing.
type spotPool struct {
	ledger    *capacity.Ledger
	queue     chan *spotJob
	workers   int
	start     sync.Once
	closeOnce sync.Once
	closed    chan struct{}
	inflight  sync.Map // coalesce key -> *spotCall
}

type spotJob struct {
	call *spotCall
	ctx  context.Context
}

// spotCall is one coalesced execution: the first caller owns it, every
// joiner waits on done and receives the same out/err pair.
type spotCall struct {
	key  string
	fn   func(context.Context) ([]byte, error)
	done chan struct{}
	out  []byte
	err  error
}

func (c *spotCall) complete(out []byte, err error) {
	c.out = out
	c.err = err
	close(c.done)
}

func (c *spotCall) wait(ctx context.Context, poolClosed <-chan struct{}) ([]byte, error) {
	select {
	case <-c.done:
		return c.out, c.err
	default:
	}
	select {
	case <-c.done:
		return c.out, c.err
	case <-poolClosed:
		return nil, ErrHubClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *spotPool) close() {
	if p == nil || p.closed == nil {
		return
	}
	p.closeOnce.Do(func() {
		close(p.closed)
	})
}

// staticCapacityStats backs the spot admission monitor in best-effort darwin
// testing mode, where procfs MemAvailable/loadavg are unavailable.
func staticCapacityStats(ctx context.Context) (capacity.Stats, error) {
	if err := ctx.Err(); err != nil {
		return capacity.Stats{}, err
	}
	return capacity.Stats{
		MemAvailableBytes: capacity.DefaultFallbackMemAvailableBytes,
		NumCPU:            runtime.NumCPU(),
	}, nil
}

// spotPoolFor returns (and lazily builds) the hub's spot pool.
func (h *Hub) spotPoolFor() (*spotPool, error) {
	if existing, ok := hubSpotPools.Load(h); ok {
		pool := existing.(*spotPool)
		pool.start.Do(func() {
			for i := 0; i < pool.workers; i++ {
				go pool.worker()
			}
		})
		return pool, nil
	}
	monitorCfg := capacity.MonitorConfig{}
	if locked.BestEffortEnabled() {
		// Best-effort darwin testing mode: procfs MemAvailable does not exist
		// on macOS, so admission runs against a fixed ceiling instead of
		// failing closed on every claim.
		monitorCfg.Provider = capacity.FuncProvider(staticCapacityStats)
	}
	monitor, err := capacity.NewMonitor(monitorCfg)
	if err != nil {
		return nil, fmt.Errorf("secret: spot monitor: %w", err)
	}
	ledger, err := capacity.NewLedger(capacity.LedgerConfig{
		Monitor:                monitor,
		PauseBackgroundHighCPU: true,
	})
	if err != nil {
		return nil, fmt.Errorf("secret: spot ledger: %w", err)
	}
	workers := runtime.NumCPU()
	if workers > 4 {
		workers = 4
	}
	if workers < 1 {
		workers = 1
	}
	p := &spotPool{
		ledger:  ledger,
		queue:   make(chan *spotJob, capacity.DefaultMaxQueueDepth),
		workers: workers,
		closed:  make(chan struct{}),
	}
	actual, _ := hubSpotPools.LoadOrStore(h, p)
	pool := actual.(*spotPool)
	if h.isClosed() {
		h.closeSpotPool()
		return nil, ErrHubClosed
	}
	pool.start.Do(func() {
		for i := 0; i < pool.workers; i++ {
			go pool.worker()
		}
	})
	return pool, nil
}

// closeSpotPool tears down and detaches the hub's spot pool if present.
func (h *Hub) closeSpotPool() {
	if existing, ok := hubSpotPools.LoadAndDelete(h); ok {
		existing.(*spotPool).close()
	}
}

// worker drains the pool queue with panic isolation: a panicking job
// becomes an error for every joined caller, never a crash.
func (p *spotPool) worker() {
	for {
		select {
		case <-p.closed:
			return
		case job := <-p.queue:
			out, err := func() (out []byte, err error) {
				defer func() {
					if r := recover(); r != nil {
						out, err = nil, fmt.Errorf("secret: spot job panicked: %v", r)
					}
				}()
				return job.call.fn(job.ctx)
			}()
			p.inflight.Delete(job.call.key)
			job.call.complete(out, err)
		}
	}
}

// translateCapacityError maps internal capacity sentinels onto the
// public secret sentinel so callers can errors.Is without importing
// internal packages (sentinel ownership map in errors.go).
func translateCapacityError(err error) error {
	if errors.Is(err, capacity.ErrCapacityExceeded) {
		return fmt.Errorf("%w: %w", ErrCapacityExceeded, err)
	}
	return err
}

func mapSpotPriority(p SpotPriority) capacity.Priority {
	if p == Background {
		return capacity.PriorityBackground
	}
	return capacity.PriorityInteractive
}

// Claim reserves locked RAM, blocking in priority order (with
// anti-starvation aging) until a grant, the deadline, or ctx expiry.
// Capacity denials surface as errors.Is(err, ErrCapacityExceeded).
func (h *Hub) Claim(ctx context.Context, req SpotRequest) (*Spot, error) {
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	p, err := h.spotPoolFor()
	if err != nil {
		return nil, err
	}
	lease, err := p.ledger.Claim(ctx, capacity.ClaimRequest{
		Bytes:    req.Bytes,
		Priority: mapSpotPriority(req.Priority),
		Deadline: req.Deadline,
	})
	if err != nil {
		return nil, translateCapacityError(err)
	}
	return &Spot{lease: lease}, nil
}

// TryClaim is the fail-fast variant: it never queues. Capacity
// exhaustion, high-CPU background pauses, and earlier waiters surface
// as errors.Is(err, ErrCapacityExceeded).
func (h *Hub) TryClaim(ctx context.Context, req SpotRequest) (*Spot, error) {
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	p, err := h.spotPoolFor()
	if err != nil {
		return nil, err
	}
	lease, err := p.ledger.TryClaim(ctx, capacity.ClaimRequest{
		Bytes:    req.Bytes,
		Priority: mapSpotPriority(req.Priority),
		Deadline: req.Deadline,
	})
	if err != nil {
		return nil, translateCapacityError(err)
	}
	return &Spot{lease: lease}, nil
}

// SubmitCoalesced runs fn as a pool job, coalescing concurrent callers
// for the identical ref+version key into exactly one execution: the
// first caller enqueues, every joiner receives the same result. Queue
// backpressure fails closed with ErrCapacityExceeded.
func (h *Hub) SubmitCoalesced(ctx context.Context, ref Ref, version string, fn func(context.Context) ([]byte, error)) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	if fn == nil {
		return nil, fmt.Errorf("secret: nil coalesced job")
	}
	p, err := h.spotPoolFor()
	if err != nil {
		return nil, err
	}
	key := formatRef(ref) + "@" + version

	for {
		if existing, ok := p.inflight.Load(key); ok {
			return existing.(*spotCall).wait(ctx, p.closed)
		}
		call := &spotCall{key: key, fn: fn, done: make(chan struct{})}
		if _, loaded := p.inflight.LoadOrStore(key, call); loaded {
			continue // a concurrent caller won the slot; join them
		}
		select {
		case <-p.closed:
			p.inflight.Delete(key)
			return nil, ErrHubClosed
		case p.queue <- &spotJob{call: call, ctx: ctx}:
		default:
			p.inflight.Delete(key)
			return nil, fmt.Errorf("%w: spot queue full", ErrCapacityExceeded)
		}
		return call.wait(ctx, p.closed)
	}
}
