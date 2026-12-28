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

// newSpotPool builds the capacity admission ledger and the bounded worker
// pool (min(4, NumCPU)).
func newSpotPool() (*spotPool, error) {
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
	return &spotPool{
		ledger:  ledger,
		queue:   make(chan *spotJob, capacity.DefaultMaxQueueDepth),
		workers: workers,
		closed:  make(chan struct{}),
	}, nil
}

// spotPoolFor returns (and lazily builds) the hub's spot pool. The pool
// lives on the Hub itself so a hub abandoned without Close can still be
// garbage-collected together with its workers (audit 2026-12-28: a global
// registry keyed by *Hub retained such hubs and their goroutines forever).
func (h *Hub) spotPoolFor() (*spotPool, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, ErrHubClosed
	}
	if h.spot == nil {
		pool, err := newSpotPool()
		if err != nil {
			h.mu.Unlock()
			return nil, err
		}
		h.spot = pool
	}
	pool := h.spot
	h.mu.Unlock()

	pool.start.Do(func() {
		for i := 0; i < pool.workers; i++ {
			go pool.worker()
		}
	})
	return pool, nil
}

// closeSpotPool tears down the hub's spot pool if present.
func (h *Hub) closeSpotPool() {
	h.mu.Lock()
	pool := h.spot
	h.spot = nil
	h.mu.Unlock()
	if pool != nil {
		pool.close()
	}
}

// rejectOwner deregisters the owner's call and completes it with err so
// concurrent joiners that already loaded the call observe the same failure
// instead of waiting on a done channel that never closes (audit 2026-12-28
// P0-2). Returns err unchanged.
func (p *spotPool) rejectOwner(call *spotCall, err error) error {
	p.inflight.Delete(call.key)
	call.complete(nil, err)
	return err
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
					if recover() != nil {
						out, err = nil, errors.New("secret: spot job panicked")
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
// Grants and denials are recorded on the audit trail (AuditActionSpotClaim).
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
		h.RecordAudit(ctx, NewAuditEvent(AuditActionSpotClaim, Ref{}, "", AuditOutcomeFailure, err))
		return nil, translateCapacityError(err)
	}
	h.RecordAudit(ctx, NewAuditEvent(AuditActionSpotClaim, Ref{}, "", AuditOutcomeSuccess, nil))
	return &Spot{lease: lease}, nil
}

// TryClaim is the fail-fast variant: it never queues. Capacity
// exhaustion, high-CPU background pauses, and earlier waiters surface
// as errors.Is(err, ErrCapacityExceeded). Grants and denials are
// recorded on the audit trail (AuditActionSpotClaim).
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
		h.RecordAudit(ctx, NewAuditEvent(AuditActionSpotClaim, Ref{}, "", AuditOutcomeFailure, err))
		return nil, translateCapacityError(err)
	}
	h.RecordAudit(ctx, NewAuditEvent(AuditActionSpotClaim, Ref{}, "", AuditOutcomeSuccess, nil))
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
			// Deregister and complete the call so joiners that already
			// loaded it fail with ErrHubClosed instead of hanging.
			return nil, p.rejectOwner(call, ErrHubClosed)
		case p.queue <- &spotJob{call: call, ctx: ctx}:
		default:
			// Queue full: deregister and complete the call BEFORE returning
			// so concurrent joiners that already loaded it receive the same
			// backpressure error instead of hanging until their ctx expires
			// (audit 2026-12-28 P0-2: the joiner wait had no escape path on
			// this branch).
			return nil, p.rejectOwner(call, fmt.Errorf("%w: spot queue full", ErrCapacityExceeded))
		}
		return call.wait(ctx, p.closed)
	}
}
