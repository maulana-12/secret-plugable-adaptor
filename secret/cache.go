package secret

import (
	"bytes"
	"container/list"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// Default cache bounds when caching is enabled without explicit overrides.
const (
	DefaultCacheMaxEntries = 1024
	DefaultCacheTTL        = 5 * time.Minute
)

// ErrPlaintextCacheRejected is returned when an attempt is made to store a
// non-enveloped payload in the ciphertext cache without an explicit plaintext
// break-glass policy.
var ErrPlaintextCacheRejected = errors.New("secret: plaintext payload rejected by ciphertext cache")

type cacheKey struct {
	adaptor string
	key     string
	version string
}

func makeCacheKey(ref Ref) cacheKey {
	return cacheKey{
		adaptor: ref.Adaptor,
		key:     ref.Key,
		version: ref.Version,
	}
}

type cacheEntry struct {
	ref        Ref
	version    string
	ciphertext []byte
	keyID      string
	fetchedAt  time.Time
	expiresAt  time.Time
}

func (e cacheEntry) clone() cacheEntry {
	cp := e
	if e.ciphertext != nil {
		cp.ciphertext = bytes.Clone(e.ciphertext)
	}
	return cp
}

type cacheStats struct {
	hits          uint64
	misses        uint64
	evictions     uint64
	invalidations uint64
}

// ciphertextCache is a bounded TTL+LRU heap cache storing opaque spa1
// ciphertext envelopes and metadata ({ref, version, ciphertext, keyid, fetchedAt}).
// Plaintext never enters this cache unless explicitly authorized via break-glass
// RefPolicy.Plaintext.
type ciphertextCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	lru        *list.List
	items      map[cacheKey]*list.Element
	now        func() time.Time
	stats      cacheStats
}

func newCiphertextCache(maxEntries int, ttl time.Duration) *ciphertextCache {
	if maxEntries < 0 {
		maxEntries = 0
	}
	if ttl < 0 {
		ttl = 0
	}
	return &ciphertextCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		lru:        list.New(),
		items:      make(map[cacheKey]*list.Element, maxEntries),
		now:        time.Now,
	}
}

func (c *ciphertextCache) enabled() bool {
	return c != nil && c.maxEntries > 0
}

// get looks up ref in the cache, evicting and reporting a miss if expired.
// Returns a defensive copy of the cached entry and true on hit.
func (c *ciphertextCache) get(ref Ref) (cacheEntry, bool) {
	if !c.enabled() {
		return cacheEntry{}, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	k := makeCacheKey(ref)
	elem, ok := c.items[k]
	if !ok {
		c.stats.misses++
		return cacheEntry{}, false
	}

	entry := elem.Value.(cacheEntry)
	now := c.now()
	if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
		c.removeElementLocked(elem)
		c.stats.misses++
		return cacheEntry{}, false
	}

	c.lru.MoveToFront(elem)
	c.stats.hits++
	return entry.clone(), true
}

// put inserts or updates a ciphertext envelope entry for ref.
// Rejects payloads lacking the "spa1|" envelope prefix unless allowPlaintext is true.
func (c *ciphertextCache) put(ref Ref, version, keyID string, ciphertext []byte, allowPlaintext bool) error {
	if len(ciphertext) == 0 {
		return fmt.Errorf("%w: empty payload", ErrPlaintextCacheRejected)
	}
	if !allowPlaintext && !envelope.IsEnvelope(ciphertext) {
		return ErrPlaintextCacheRejected
	}
	if !c.enabled() {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	var exp time.Time
	if c.ttl > 0 {
		exp = now.Add(c.ttl)
	}

	effVersion := version
	if effVersion == "" {
		effVersion = ref.Version
	}

	entry := cacheEntry{
		ref:        ref,
		version:    effVersion,
		ciphertext: bytes.Clone(ciphertext),
		keyID:      keyID,
		fetchedAt:  now,
		expiresAt:  exp,
	}

	k := makeCacheKey(ref)
	if elem, exists := c.items[k]; exists {
		elem.Value = entry
		c.lru.MoveToFront(elem)
		return nil
	}

	if c.lru.Len() >= c.maxEntries {
		oldest := c.lru.Back()
		if oldest != nil {
			c.removeElementLocked(oldest)
			c.stats.evictions++
		}
	}

	elem := c.lru.PushFront(entry)
	c.items[k] = elem
	return nil
}

// replace atomically updates the cached entry for ref (used by notify, Refresh,
// Rotate, and rewrap) and invalidates any stale "latest" alias when a pinned
// version is replaced.
func (c *ciphertextCache) replace(ref Ref, version, keyID string, ciphertext []byte, allowPlaintext bool) error {
	if err := c.put(ref, version, keyID, ciphertext, allowPlaintext); err != nil {
		return err
	}
	if ref.Version != "" && c.enabled() {
		c.mu.Lock()
		latestKey := cacheKey{adaptor: ref.Adaptor, key: ref.Key, version: ""}
		if elem, ok := c.items[latestKey]; ok {
			c.removeElementLocked(elem)
			c.stats.invalidations++
		}
		c.mu.Unlock()
	}
	return nil
}

// invalidate removes the exact entry for ref (and the latest entry if ref pins
// a specific version) so subsequent reads re-fetch fresh ciphertext.
func (c *ciphertextCache) invalidate(ref Ref) int {
	if !c.enabled() {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	removed := 0
	k := makeCacheKey(ref)
	if elem, ok := c.items[k]; ok {
		c.removeElementLocked(elem)
		removed++
	}
	if ref.Version != "" {
		latestKey := cacheKey{adaptor: ref.Adaptor, key: ref.Key, version: ""}
		if elem, ok := c.items[latestKey]; ok {
			c.removeElementLocked(elem)
			removed++
		}
	}
	c.stats.invalidations += uint64(removed)
	return removed
}

// invalidateKey removes all cached versions for (adaptor, key).
func (c *ciphertextCache) invalidateKey(adaptor, key string) int {
	if !c.enabled() {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	removed := 0
	for k, elem := range c.items {
		if k.adaptor == adaptor && k.key == key {
			c.removeElementLocked(elem)
			removed++
		}
	}
	c.stats.invalidations += uint64(removed)
	return removed
}

// invalidateAdaptor removes all cached entries belonging to adaptor.
func (c *ciphertextCache) invalidateAdaptor(adaptor string) int {
	if !c.enabled() {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	removed := 0
	for k, elem := range c.items {
		if k.adaptor == adaptor {
			c.removeElementLocked(elem)
			removed++
		}
	}
	c.stats.invalidations += uint64(removed)
	return removed
}

// clear removes all cached entries.
func (c *ciphertextCache) clear() {
	if !c.enabled() {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.stats.invalidations += uint64(c.lru.Len())
	c.lru.Init()
	clear(c.items)
}

func (c *ciphertextCache) len() int {
	if !c.enabled() {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

func (c *ciphertextCache) snapshotStats() cacheStats {
	if c == nil {
		return cacheStats{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// entries returns a defensive snapshot of all cached entries from most-recent to least-recent.
func (c *ciphertextCache) entries() []cacheEntry {
	if !c.enabled() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]cacheEntry, 0, c.lru.Len())
	for elem := c.lru.Front(); elem != nil; elem = elem.Next() {
		out = append(out, elem.Value.(cacheEntry).clone())
	}
	return out
}

func (c *ciphertextCache) removeElementLocked(elem *list.Element) {
	entry := elem.Value.(cacheEntry)
	delete(c.items, makeCacheKey(entry.ref))
	c.lru.Remove(elem)
}
