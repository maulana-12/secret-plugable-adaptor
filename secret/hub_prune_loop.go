package secret

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// maxTrackedRefs bounds the set of refs the Hub remembers for the background
// prune loop so a long-lived process with unbounded keys stays memory-bounded.
// Least-recently-observed refs are evicted first.
const maxTrackedRefs = 4096

// refTracker is a bounded LRU set of refs observed by the Hub (reads, writes,
// and explicit Prune). The background prune loop only touches refs recorded
// here because the Hub has no way to enumerate a backend's keys.
type refTracker struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[Ref]*list.Element
}

func newRefTracker(max int) *refTracker {
	if max < 1 {
		max = 1
	}
	return &refTracker{
		max:   max,
		order: list.New(),
		items: make(map[Ref]*list.Element, max),
	}
}

func (t *refTracker) add(ref Ref) {
	if t == nil || ref.Key == "" {
		return
	}
	ref.Version = ""
	t.mu.Lock()
	defer t.mu.Unlock()
	if elem, ok := t.items[ref]; ok {
		t.order.MoveToBack(elem)
		return
	}
	if t.order.Len() >= t.max {
		oldest := t.order.Front()
		if oldest != nil {
			t.order.Remove(oldest)
			delete(t.items, oldest.Value.(Ref))
		}
	}
	t.items[ref] = t.order.PushBack(ref)
}

func (t *refTracker) snapshot() []Ref {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Ref, 0, t.order.Len())
	for elem := t.order.Front(); elem != nil; elem = elem.Next() {
		out = append(out, elem.Value.(Ref))
	}
	return out
}

// trackRef records a ref the Hub serviced (read, write, or prune) so the
// background prune loop knows where retention applies. It is a no-op when no
// prune interval is configured.
func (h *Hub) trackRef(adaptorName, key string) {
	if h.knownRefs == nil || key == "" {
		return
	}
	h.knownRefs.add(Ref{Adaptor: adaptorName, Key: key})
}

// pruneLoop is the Hub-owned background ticker started by WithPruneInterval.
// Every tick it enforces the configured retention policy on the refs the Hub
// has observed. It exits when ctx is canceled by Close.
func (h *Hub) pruneLoop(ctx context.Context, interval time.Duration, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.runPrunePass(ctx)
		}
	}
}

// runPrunePass enforces retention once across all tracked refs. Each ref is
// evaluated against its owning module's LifecyclePolicy; refs without a
// registered module or VersionStore are skipped. The pass is best-effort:
// errors are retried on the next tick, but every failure is recorded on the
// audit trail so persistent enforcement outages are visible (per-version
// deletion failures are already audited by pruneVersions).
func (h *Hub) runPrunePass(ctx context.Context) {
	for _, ref := range h.knownRefs.snapshot() {
		if ctx.Err() != nil {
			return
		}
		if err := h.enforceRetention(ctx, ref, ref.Adaptor); err != nil {
			h.RecordAudit(ctx, NewAuditEvent(AuditActionPrune, ref, "", AuditOutcomeFailure, err))
			continue
		}
	}
}
