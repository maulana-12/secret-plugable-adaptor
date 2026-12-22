package capacity

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxQueueDepth bounds pending capacity waiters before backpressure rejects new arrivals.
	DefaultMaxQueueDepth = 1024
	// DefaultAgingThreshold promotes long-waiting Background requests to Interactive priority to prevent starvation.
	DefaultAgingThreshold = 500 * time.Millisecond
	// defaultWaitSampleWindow is the sliding window size used to calculate p50/p99 wait latency metrics.
	defaultWaitSampleWindow = 256
	// DefaultFallbackMemAvailableBytes is the static MemAvailable value used by
	// the best-effort darwin testing fallback provider, which replaces procfs
	// stats unavailable on macOS. A nonzero ceiling keeps spot admission
	// functional during testing; production Linux never uses it.
	DefaultFallbackMemAvailableBytes uint64 = 64 << 20
)

var (
	// ErrInvalidClaim indicates an invalid capacity claim request (e.g., zero bytes).
	ErrInvalidClaim = errors.New("capacity: invalid claim request")
	// ErrCapacityExceeded indicates the locked-RAM budget is exhausted, the
	// queue is full, high CPU paused background work, or the wait expired.
	// The hub maps this onto secret.ErrCapacityExceeded at its boundary
	// (capacity never imports secret: layering is one-directional).
	ErrCapacityExceeded = errors.New("capacity: locked RAM capacity exceeded")
	// ErrQueueFull indicates the capacity wait queue has reached MaxQueueDepth.
	ErrQueueFull = errors.New("capacity: wait queue full")
	// ErrHighCPULoad indicates background work was deferred due to elevated host CPU load.
	ErrHighCPULoad = errors.New("capacity: background work paused due to high CPU load")
	// ErrLedgerClosed indicates the admission ledger has been closed.
	ErrLedgerClosed = errors.New("capacity: admission ledger closed")
)

// Priority classifies capacity claims for scheduling and backpressure.
type Priority int

const (
	// PriorityBackground is used for asynchronous refresh, rewrap, and background KDF work.
	PriorityBackground Priority = iota
	// PriorityInteractive is used for latency-sensitive foreground Execute and crypto operations.
	PriorityInteractive
)

func (p Priority) String() string {
	switch p {
	case PriorityInteractive:
		return "interactive"
	case PriorityBackground:
		return "background"
	default:
		return fmt.Sprintf("priority(%d)", int(p))
	}
}

// ClaimRequest describes a locked-RAM reservation request.
type ClaimRequest struct {
	Bytes    uint64
	Priority Priority
	Deadline time.Duration
}

// LedgerConfig configures the locked-RAM admission ledger and priority scheduler.
type LedgerConfig struct {
	Monitor                *Monitor
	MaxQueueDepth          int
	AgingThreshold         time.Duration
	PauseBackgroundHighCPU bool
	ExpvarName             string
	Now                    func() time.Time
}

// MetricsSnapshot provides a point-in-time read of ledger counters and wait quantiles.
type MetricsSnapshot struct {
	LockedInUseBytes       uint64
	CeilingBytes           uint64
	QueueDepthTotal        int64
	QueueDepthInteractive  int64
	QueueDepthBackground   int64
	GrantInteractive       int64
	GrantBackground        int64
	DenyInteractive        int64
	DenyBackground         int64
	AgedPromotions         int64
	WaitCountInteractive   int64
	WaitCountBackground    int64
	WaitTotalNsInteractive int64
	WaitTotalNsBackground  int64
	WaitP50Ns              int64
	WaitP99Ns              int64
}

// Metrics tracks stdlib expvar counters and wait latency percentiles for a Ledger.
type Metrics struct {
	root *expvar.Map

	lockedInUse      expvar.Int
	ceilingBytes     expvar.Int
	queueDepthTotal  expvar.Int
	queueDepthInter  expvar.Int
	queueDepthBg     expvar.Int
	grantInter       expvar.Int
	grantBg          expvar.Int
	denyInter        expvar.Int
	denyBg           expvar.Int
	agedPromotions   expvar.Int
	waitCountInter   expvar.Int
	waitCountBg      expvar.Int
	waitTotalNsInter expvar.Int
	waitTotalNsBg    expvar.Int
	waitP50Ns        expvar.Int
	waitP99Ns        expvar.Int

	samplesMu sync.Mutex
	samples   [defaultWaitSampleWindow]int64
	sampleIdx int
	sampleLen int
}

// NewMetrics constructs an isolated expvar metric set, optionally publishing it under expvarName.
func NewMetrics(expvarName string) *Metrics {
	m := &Metrics{
		root: new(expvar.Map).Init(),
	}
	m.root.Set("locked_in_use_bytes", &m.lockedInUse)
	m.root.Set("ceiling_bytes", &m.ceilingBytes)
	m.root.Set("queue_depth_total", &m.queueDepthTotal)
	m.root.Set("queue_depth_interactive", &m.queueDepthInter)
	m.root.Set("queue_depth_background", &m.queueDepthBg)
	m.root.Set("grant_interactive", &m.grantInter)
	m.root.Set("grant_background", &m.grantBg)
	m.root.Set("deny_interactive", &m.denyInter)
	m.root.Set("deny_background", &m.denyBg)
	m.root.Set("aged_promotions", &m.agedPromotions)
	m.root.Set("wait_count_interactive", &m.waitCountInter)
	m.root.Set("wait_count_background", &m.waitCountBg)
	m.root.Set("wait_ns_total_interactive", &m.waitTotalNsInter)
	m.root.Set("wait_ns_total_background", &m.waitTotalNsBg)
	m.root.Set("wait_p50_ns", &m.waitP50Ns)
	m.root.Set("wait_p99_ns", &m.waitP99Ns)

	if expvarName != "" {
		expvar.Publish(expvarName, m.root)
	}
	return m
}

// Var returns the underlying expvar.Map for inspection or custom publishing.
func (m *Metrics) Var() *expvar.Map {
	return m.root
}

// Snapshot returns a consistent copy of current metric values.
func (m *Metrics) Snapshot() MetricsSnapshot {
	return MetricsSnapshot{
		LockedInUseBytes:       uint64(max(0, m.lockedInUse.Value())),
		CeilingBytes:           uint64(max(0, m.ceilingBytes.Value())),
		QueueDepthTotal:        m.queueDepthTotal.Value(),
		QueueDepthInteractive:  m.queueDepthInter.Value(),
		QueueDepthBackground:   m.queueDepthBg.Value(),
		GrantInteractive:       m.grantInter.Value(),
		GrantBackground:        m.grantBg.Value(),
		DenyInteractive:        m.denyInter.Value(),
		DenyBackground:         m.denyBg.Value(),
		AgedPromotions:         m.agedPromotions.Value(),
		WaitCountInteractive:   m.waitCountInter.Value(),
		WaitCountBackground:    m.waitCountBg.Value(),
		WaitTotalNsInteractive: m.waitTotalNsInter.Value(),
		WaitTotalNsBackground:  m.waitTotalNsBg.Value(),
		WaitP50Ns:              m.waitP50Ns.Value(),
		WaitP99Ns:              m.waitP99Ns.Value(),
	}
}

func (m *Metrics) recordWait(prio Priority, d time.Duration) {
	ns := d.Nanoseconds()
	if ns < 0 {
		ns = 0
	}
	if prio == PriorityInteractive {
		m.waitCountInter.Add(1)
		m.waitTotalNsInter.Add(ns)
	} else {
		m.waitCountBg.Add(1)
		m.waitTotalNsBg.Add(ns)
	}

	m.samplesMu.Lock()
	m.samples[m.sampleIdx] = ns
	m.sampleIdx = (m.sampleIdx + 1) % defaultWaitSampleWindow
	if m.sampleLen < defaultWaitSampleWindow {
		m.sampleLen++
	}
	n := m.sampleLen
	buf := make([]int64, n)
	copy(buf, m.samples[:n])
	m.samplesMu.Unlock()

	slices.Sort(buf)
	p50 := buf[(n-1)*50/100]
	p99 := buf[(n-1)*99/100]
	m.waitP50Ns.Set(p50)
	m.waitP99Ns.Set(p99)
}

func (m *Metrics) recordGrant(prio Priority) {
	if prio == PriorityInteractive {
		m.grantInter.Add(1)
	} else {
		m.grantBg.Add(1)
	}
}

func (m *Metrics) recordDeny(prio Priority) {
	if prio == PriorityInteractive {
		m.denyInter.Add(1)
	} else {
		m.denyBg.Add(1)
	}
}

type waiter struct {
	id         uint64
	bytes      uint64
	priority   Priority
	enqueuedAt time.Time
	promoted   bool
	ready      chan struct{}
	granted    bool
}

// Ledger enforces the dynamic locked-RAM budget (locked_in_use + requested <= ceiling)
// with priority queuing, anti-starvation aging, and expvar telemetry.
type Ledger struct {
	monitor                *Monitor
	maxQueueDepth          int
	agingThreshold         time.Duration
	pauseBackgroundHighCPU bool
	now                    func() time.Time
	metrics                *Metrics

	mu          sync.Mutex
	lockedInUse uint64
	nextID      uint64
	interactive []*waiter
	background  []*waiter
	closed      bool
	wakeCh      chan struct{}
}

// NewLedger validates cfg and constructs a locked-RAM admission Ledger.
func NewLedger(cfg LedgerConfig) (*Ledger, error) {
	if cfg.Monitor == nil {
		return nil, fmt.Errorf("%w: monitor is required", ErrInvalidConfig)
	}
	maxQ := cfg.MaxQueueDepth
	if maxQ < 0 {
		return nil, fmt.Errorf("%w: max queue depth %d must be >= 0", ErrInvalidConfig, maxQ)
	}
	if maxQ == 0 {
		maxQ = DefaultMaxQueueDepth
	}
	aging := cfg.AgingThreshold
	if aging < 0 {
		return nil, fmt.Errorf("%w: aging threshold %s must be >= 0", ErrInvalidConfig, aging)
	}
	if aging == 0 {
		aging = DefaultAgingThreshold
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Ledger{
		monitor:                cfg.Monitor,
		maxQueueDepth:          maxQ,
		agingThreshold:         aging,
		pauseBackgroundHighCPU: cfg.PauseBackgroundHighCPU,
		now:                    nowFn,
		metrics:                NewMetrics(cfg.ExpvarName),
		wakeCh:                 make(chan struct{}, 1),
	}, nil
}

// Metrics returns the ledger's expvar telemetry collector.
func (l *Ledger) Metrics() *Metrics {
	return l.metrics
}

// LockedInUse returns the number of locked RAM bytes currently reserved by active leases.
func (l *Ledger) LockedInUse() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lockedInUse
}

// Lease represents an active locked-RAM budget reservation.
// Callers must invoke Release() when the locked buffer is wiped/destroyed.
type Lease struct {
	ledger   *Ledger
	bytes    uint64
	priority Priority
	released atomic.Bool
}

// Bytes returns the reserved locked-RAM byte count.
func (s *Lease) Bytes() uint64 {
	if s == nil {
		return 0
	}
	return s.bytes
}

// Priority returns the scheduling priority under which this lease was granted.
func (s *Lease) Priority() Priority {
	if s == nil {
		return PriorityBackground
	}
	return s.priority
}

// Release returns the reserved bytes to the ledger and wakes queued waiters.
// Release is idempotent and safe to call from defer during panics.
func (s *Lease) Release() {
	if s == nil || s.ledger == nil {
		return
	}
	if !s.released.CompareAndSwap(false, true) {
		return
	}
	s.ledger.release(s.bytes)
}

func (l *Ledger) release(n uint64) {
	l.mu.Lock()
	if l.lockedInUse >= n {
		l.lockedInUse -= n
	} else {
		l.lockedInUse = 0
	}
	l.metrics.lockedInUse.Set(int64(l.lockedInUse))
	l.mu.Unlock()

	l.signalSchedule()
}

// TryClaim attempts a non-blocking, fail-fast locked-RAM reservation.
// Returns ErrCapacityExceeded if budget is full, high CPU pauses background work,
// or earlier priority waiters are already queued.
func (l *Ledger) TryClaim(ctx context.Context, req ClaimRequest) (*Lease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Bytes == 0 {
		return nil, fmt.Errorf("%w: bytes must be > 0", ErrInvalidClaim)
	}
	prio := normalizePriority(req.Priority)

	snap, err := l.monitor.Snapshot(ctx)
	if err != nil {
		l.metrics.recordDeny(prio)
		return nil, fmt.Errorf("%w: %w", ErrCapacityExceeded, err)
	}
	l.metrics.ceilingBytes.Set(int64(snap.CeilingBytes))

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		l.metrics.recordDeny(prio)
		return nil, ErrLedgerClosed
	}

	if l.pauseBackgroundHighCPU && prio == PriorityBackground && snap.HighCPULoad {
		l.metrics.recordDeny(prio)
		return nil, fmt.Errorf("%w: %w", ErrCapacityExceeded, ErrHighCPULoad)
	}

	if !l.canBypassQueueLocked(prio, l.now()) {
		l.metrics.recordDeny(prio)
		return nil, fmt.Errorf("%w: higher-priority or earlier waiters queued", ErrCapacityExceeded)
	}

	if !fitsBudget(l.lockedInUse, req.Bytes, snap.CeilingBytes) {
		l.metrics.recordDeny(prio)
		return nil, fmt.Errorf("%w: requested %d bytes + in-use %d > ceiling %d",
			ErrCapacityExceeded, req.Bytes, l.lockedInUse, snap.CeilingBytes)
	}

	l.lockedInUse += req.Bytes
	l.metrics.lockedInUse.Set(int64(l.lockedInUse))
	l.metrics.recordGrant(prio)

	return &Lease{
		ledger:   l,
		bytes:    req.Bytes,
		priority: prio,
	}, nil
}

// Claim reserves locked RAM, blocking in priority order (with anti-starvation aging)
// until capacity becomes available or ctx/Deadline expires.
func (l *Ledger) Claim(ctx context.Context, req ClaimRequest) (*Lease, error) {
	if req.Bytes == 0 {
		return nil, fmt.Errorf("%w: bytes must be > 0", ErrInvalidClaim)
	}
	prio := normalizePriority(req.Priority)

	if req.Deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Deadline)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	snap, err := l.monitor.Snapshot(ctx)
	if err != nil {
		l.metrics.recordDeny(prio)
		return nil, fmt.Errorf("%w: %w", ErrCapacityExceeded, err)
	}
	l.metrics.ceilingBytes.Set(int64(snap.CeilingBytes))

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		l.metrics.recordDeny(prio)
		return nil, ErrLedgerClosed
	}

	now := l.now()
	bgPaused := l.pauseBackgroundHighCPU && prio == PriorityBackground && snap.HighCPULoad
	if !bgPaused && l.canBypassQueueLocked(prio, now) && fitsBudget(l.lockedInUse, req.Bytes, snap.CeilingBytes) {
		l.lockedInUse += req.Bytes
		l.metrics.lockedInUse.Set(int64(l.lockedInUse))
		l.metrics.recordGrant(prio)
		l.mu.Unlock()
		return &Lease{
			ledger:   l,
			bytes:    req.Bytes,
			priority: prio,
		}, nil
	}

	// Queue backpressure: background drops immediately when full; interactive rejects if hard cap reached.
	if len(l.interactive)+len(l.background) >= l.maxQueueDepth {
		l.mu.Unlock()
		l.metrics.recordDeny(prio)
		return nil, fmt.Errorf("%w: %w", ErrCapacityExceeded, ErrQueueFull)
	}

	l.nextID++
	w := &waiter{
		id:         l.nextID,
		bytes:      req.Bytes,
		priority:   prio,
		enqueuedAt: now,
		ready:      make(chan struct{}),
	}
	if prio == PriorityInteractive {
		l.interactive = append(l.interactive, w)
	} else {
		l.background = append(l.background, w)
	}
	l.updateQueueMetricsLocked()
	l.mu.Unlock()

	// Re-check immediately in case a lease was released while transitioning into the queue.
	l.Schedule(ctx)

	// Poll interval ensures TTL ceiling refreshes (5s) and aging promotions re-evaluate even without releases.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-w.ready:
			l.mu.Lock()
			granted := w.granted
			closed := l.closed
			l.mu.Unlock()

			if granted {
				waited := l.now().Sub(w.enqueuedAt)
				l.metrics.recordWait(prio, waited)
				l.metrics.recordGrant(prio)
				return &Lease{
					ledger:   l,
					bytes:    req.Bytes,
					priority: prio,
				}, nil
			}
			if closed {
				l.metrics.recordDeny(prio)
				return nil, ErrLedgerClosed
			}
		case <-ticker.C:
			l.Schedule(ctx)
		case <-l.wakeCh:
			l.Schedule(ctx)
		case <-ctx.Done():
			l.mu.Lock()
			if w.granted {
				l.mu.Unlock()
				waited := l.now().Sub(w.enqueuedAt)
				l.metrics.recordWait(prio, waited)
				l.metrics.recordGrant(prio)
				return &Lease{
					ledger:   l,
					bytes:    req.Bytes,
					priority: prio,
				}, nil
			}
			l.removeWaiterLocked(w)
			l.updateQueueMetricsLocked()
			l.mu.Unlock()

			l.metrics.recordDeny(prio)
			l.signalSchedule()
			return nil, fmt.Errorf("%w: %w", ErrCapacityExceeded, ctx.Err())
		}
	}
}

// Schedule evaluates queued waiters in priority order (including anti-starvation aging)
// and grants leases while locked_in_use + requested <= current ceiling.
func (l *Ledger) Schedule(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	snap, err := l.monitor.Snapshot(ctx)
	if err != nil {
		return
	}
	l.metrics.ceilingBytes.Set(int64(snap.CeilingBytes))

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return
	}
	now := l.now()
	l.promoteAgedLocked(now)

	for {
		w := l.peekNextWaiterLocked(snap.HighCPULoad)
		if w == nil {
			break
		}
		if !fitsBudget(l.lockedInUse, w.bytes, snap.CeilingBytes) {
			// Head-of-line cannot fit right now; preserve FIFO fairness within class.
			break
		}
		l.popWaiterLocked(w)
		l.lockedInUse += w.bytes
		w.granted = true
		close(w.ready)
	}

	l.metrics.lockedInUse.Set(int64(l.lockedInUse))
	l.updateQueueMetricsLocked()
}

// Close closes the ledger and unblocks any waiting Claim callers with ErrLedgerClosed.
func (l *Ledger) Close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	for _, w := range l.interactive {
		close(w.ready)
	}
	for _, w := range l.background {
		close(w.ready)
	}
	l.interactive = nil
	l.background = nil
	l.updateQueueMetricsLocked()
	l.mu.Unlock()
}

func (l *Ledger) signalSchedule() {
	select {
	case l.wakeCh <- struct{}{}:
	default:
	}
}

func (l *Ledger) canBypassQueueLocked(prio Priority, now time.Time) bool {
	l.promoteAgedLocked(now)
	if len(l.interactive) > 0 {
		return false
	}
	if prio == PriorityBackground && len(l.background) > 0 {
		return false
	}
	return true
}

func (l *Ledger) promoteAgedLocked(now time.Time) {
	if len(l.background) == 0 {
		return
	}
	remaining := l.background[:0]
	for _, w := range l.background {
		if now.Sub(w.enqueuedAt) >= l.agingThreshold {
			w.promoted = true
			l.interactive = append(l.interactive, w)
			l.metrics.agedPromotions.Add(1)
		} else {
			remaining = append(remaining, w)
		}
	}
	// Clear trailing pointers for GC safety.
	for i := len(remaining); i < len(l.background); i++ {
		l.background[i] = nil
	}
	l.background = remaining
}

func (l *Ledger) peekNextWaiterLocked(highCPU bool) *waiter {
	if len(l.interactive) > 0 {
		return l.interactive[0]
	}
	if len(l.background) > 0 {
		if l.pauseBackgroundHighCPU && highCPU {
			return nil
		}
		return l.background[0]
	}
	return nil
}

func (l *Ledger) popWaiterLocked(target *waiter) {
	if len(l.interactive) > 0 && l.interactive[0] == target {
		copy(l.interactive, l.interactive[1:])
		l.interactive[len(l.interactive)-1] = nil
		l.interactive = l.interactive[:len(l.interactive)-1]
		return
	}
	if len(l.background) > 0 && l.background[0] == target {
		copy(l.background, l.background[1:])
		l.background[len(l.background)-1] = nil
		l.background = l.background[:len(l.background)-1]
	}
}

func (l *Ledger) removeWaiterLocked(target *waiter) {
	for i, w := range l.interactive {
		if w == target {
			copy(l.interactive[i:], l.interactive[i+1:])
			l.interactive[len(l.interactive)-1] = nil
			l.interactive = l.interactive[:len(l.interactive)-1]
			return
		}
	}
	for i, w := range l.background {
		if w == target {
			copy(l.background[i:], l.background[i+1:])
			l.background[len(l.background)-1] = nil
			l.background = l.background[:len(l.background)-1]
			return
		}
	}
}

func (l *Ledger) updateQueueMetricsLocked() {
	inter := int64(len(l.interactive))
	bg := int64(len(l.background))
	l.metrics.queueDepthInter.Set(inter)
	l.metrics.queueDepthBg.Set(bg)
	l.metrics.queueDepthTotal.Set(inter + bg)
}

func normalizePriority(p Priority) Priority {
	if p >= PriorityInteractive {
		return PriorityInteractive
	}
	return PriorityBackground
}

func fitsBudget(inUse, requested, ceiling uint64) bool {
	if requested > ceiling {
		return false
	}
	return inUse <= ceiling-requested
}
