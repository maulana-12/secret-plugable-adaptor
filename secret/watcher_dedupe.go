package secret

import "sync"

// versionTracker remembers the last known backend version per logical
// ref (adaptor + key). It is the persistence layer for notification
// dedupe: Pub/Sub double-fires and stale polls must not re-fetch or
// re-fan-out when the version did not change.
type versionTracker struct {
	mu       sync.RWMutex
	versions map[cacheKey]string
}

func newVersionTracker() *versionTracker {
	return &versionTracker{versions: make(map[cacheKey]string)}
}

// observe records the ref's version and reports the previous one plus
// whether it changed. The first observation of a ref counts as a change
// with an empty old version. An empty newVersion cannot be compared and
// is always accepted (e.g. backends without version metadata).
func (t *versionTracker) observe(ref Ref, newVersion string) (oldVersion string, changed bool) {
	k := cacheKey{adaptor: ref.Adaptor, key: ref.Key}
	t.mu.Lock()
	defer t.mu.Unlock()
	old, had := t.versions[k]
	if newVersion == "" {
		return old, true
	}
	if had && old == newVersion {
		return old, false
	}
	t.versions[k] = newVersion
	return old, true
}

// current reports the tracked version for ref.
func (t *versionTracker) current(ref Ref) (string, bool) {
	k := cacheKey{adaptor: ref.Adaptor, key: ref.Key}
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.versions[k]
	return v, ok
}

// forget drops the tracked version for ref (cache invalidation, ref
// removal) so the next notification is treated as fresh.
func (t *versionTracker) forget(ref Ref) {
	k := cacheKey{adaptor: ref.Adaptor, key: ref.Key}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.versions, k)
}

// size reports how many refs are being tracked.
func (t *versionTracker) size() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.versions)
}

// eventDeduper gates rotation notifications through the version tracker:
// accept returns the previous version and whether the event should
// proceed to re-fetch and fan-out.
type eventDeduper struct {
	tracker *versionTracker
}

func newEventDeduper() *eventDeduper {
	return &eventDeduper{tracker: newVersionTracker()}
}

// accept is the dedupe gate: duplicate notifications for an unchanged
// version return changed=false and must be dropped by the watcher loop.
func (d *eventDeduper) accept(ref Ref, newVersion string) (oldVersion string, changed bool) {
	return d.tracker.observe(ref, newVersion)
}

// forget clears dedupe state for ref.
func (d *eventDeduper) forget(ref Ref) {
	d.tracker.forget(ref)
}
