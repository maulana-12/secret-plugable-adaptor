package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// ErrHubClosed is returned when the Hub is used after Close.
// Fail-closed: a closed hub never serves or stores material.
var ErrHubClosed = errors.New("secret: hub closed")

// subscription is a metadata-only event registration.
type subscription struct {
	id      int
	ref     Ref
	fn      func(Event)
	timeout time.Duration
}

// matches reports whether the subscription covers the event's ref: the
// key must be equal, and an empty subscription adaptor matches any (i.e.
// the default) adaptor.
func (s subscription) matches(evRef Ref) bool {
	if s.ref.Key != evRef.Key {
		return false
	}
	return s.ref.Adaptor == "" || s.ref.Adaptor == evRef.Adaptor
}

// Hub is the guardian of secrets and the generic execution sandbox. It
// owns the adaptor registry, the ciphertext-only cache, and the envelope
// keys: backends only move opaque spa1 ciphertext, plaintext is opened
// exclusively inside locked RAM, and consumers receive finished results
// only — never raw material.
type Hub struct {
	mu     sync.RWMutex
	reg    *registry
	cache  *ciphertextCache
	cfg    hubConfig
	closed bool

	// ring is the lazily-initialized locked keyring used by Rewrap
	// (dual-read across old and new envelope keys).
	ring *keyRing

	subsMu sync.Mutex
	subs   []subscription
	subSeq int

	// knownRefs tracks the refs the Hub has observed (reads and writes) so
	// the background prune loop knows where retention applies. nil when no
	// prune interval was configured.
	knownRefs *refTracker
	// pruneCancel/pruneDone shut the background prune loop down in Close.
	// Both nil when the loop was never started; guarded by mu.
	pruneCancel context.CancelFunc
	pruneDone   chan struct{}
}

// New builds a Hub from options.
func New(opts ...Option) (*Hub, error) {
	cfg, err := applyHubOptions(opts)
	if err != nil {
		return nil, err
	}
	h := &Hub{
		reg:   newRegistry(),
		cache: newCiphertextCache(cfg.cacheMaxEntries, cfg.cacheTTL),
		cfg:   cfg,
	}
	if cfg.pruneInterval > 0 {
		h.knownRefs = newRefTracker(maxTrackedRefs)
		pruneCtx, pruneCancel := context.WithCancel(context.Background())
		h.pruneCancel = pruneCancel
		h.pruneDone = make(chan struct{})
		go h.pruneLoop(pruneCtx, cfg.pruneInterval, h.pruneDone)
	}
	return h, nil
}

func (h *Hub) closedErr() error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return ErrHubClosed
	}
	return nil
}

// Register stores a vault adaptor; duplicate names are rejected.
func (h *Hub) Register(a Adaptor) error {
	if err := h.closedErr(); err != nil {
		return err
	}
	return h.reg.register(a)
}

// RegisterOp stores an operation adaptor; duplicate names are rejected.
func (h *Hub) RegisterOp(o OpAdaptor) error {
	if err := h.closedErr(); err != nil {
		return err
	}
	return h.reg.registerOp(o)
}

// SetDefault marks a registered adaptor as the default for Refs that do
// not name one.
func (h *Hub) SetDefault(name string) error {
	if err := h.closedErr(); err != nil {
		return err
	}
	return h.reg.setDefault(name)
}

// Default reports the configured default adaptor name.
func (h *Hub) Default() string {
	return h.reg.Default()
}

// Execute resolves ref, opens the envelope inside locked RAM (cache hit
// first, backend Get on miss), runs the registered OpAdaptor in its
// scoped reveal window with panic-safe wipe, and returns the finished
// result only. The plaintext buffer is destroyed when Run returns, even
// on panic: a retained reference reads destroyed memory (fail-closed).
func (h *Hub) Execute(ctx context.Context, ref Ref, op string, in []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}

	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		return nil, err
	}
	opImpl, err := h.reg.resolveOp(op)
	if err != nil {
		return nil, err
	}

	entry, hit := h.cache.get(ref)
	var blob []byte
	var version string
	if hit {
		blob = entry.ciphertext
		version = entry.version
	} else {
		blob, err = adaptor.Get(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(ref), adaptor.Name(), err)
		}
		version = ref.Version
	}

	breakGlass := h.isPlaintextRef(adaptor.Name(), ref)
	var plain *Buffer
	var keyID string
	if breakGlass {
		plain, keyID, err = h.plainFromRaw(blob)
	} else {
		plain, keyID, err = h.openEnvelope(blob, ref)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = plain.Destroy() }() // panic-safe wipe

	if !hit {
		if err := h.cache.put(ref, version, keyID, blob, breakGlass); err != nil {
			return nil, fmt.Errorf("secret: %s: cache: %w", formatRef(ref), err)
		}
	}
	h.trackRef(adaptor.Name(), ref.Key)

	result, runErr := runOp(ctx, opImpl, plain, in)
	if runErr != nil {
		return nil, runErr
	}
	return result, nil
}

// openEnvelope parses the spa1 blob and opens it inside locked RAM,
// resolving the envelope key through the configured KeyProvider. Master
// key buffers are destroyed once the open completes.
func (h *Hub) openEnvelope(blob []byte, ref Ref) (*Buffer, string, error) {
	hdr, err := envelope.ParseHeader(blob, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
	if err != nil {
		return nil, "", fmt.Errorf("secret: %s: %w", formatRef(ref), translateEnvelopeError(err))
	}

	var masters []*locked.Buffer
	defer func() {
		for _, m := range masters {
			_ = m.Destroy()
		}
	}()
	resolver := func(keyID string) (*locked.Buffer, error) {
		lb, err := h.loadMasterLocked(keyID)
		if err != nil {
			return nil, err
		}
		masters = append(masters, lb)
		return lb, nil
	}

	lb, err := envelope.Open(blob, ref.Key, resolver, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
	if err != nil {
		return nil, "", fmt.Errorf("secret: %s: %w", formatRef(ref), translateEnvelopeError(err))
	}
	return wrapLockedBuffer(lb), hdr.KeyID, nil
}

// plainFromRaw materializes a break-glass plaintext payload in locked RAM.
func (h *Hub) plainFromRaw(blob []byte) (*Buffer, string, error) {
	plain, err := newLockedBuffer(len(blob))
	if err != nil {
		return nil, "", err
	}
	if err := plain.Reveal(func(raw []byte) error {
		copy(raw, blob)
		return nil
	}); err != nil {
		_ = plain.Destroy()
		return nil, "", err
	}
	return plain, "", nil
}

// loadMasterLocked fetches the envelope master key for keyID from the
// configured provider into locked RAM.
func (h *Hub) loadMasterLocked(keyID string) (*locked.Buffer, error) {
	// Keyring first: after Rewrap the cache holds envelopes sealed under the
	// new primary (or retired dual-read keys) that the single KeyProvider
	// does not serve. resolveForOpen returns a locked CLONE the caller owns.
	h.mu.RLock()
	ring := h.ring
	h.mu.RUnlock()
	if ring != nil {
		lb, ringErr := ring.resolveForOpen(keyID)
		if ringErr == nil {
			return lb, nil
		}
		// The keyring is authoritative once initialized: an expired or
		// wiped retired key must not be resurrected via the provider.
		return nil, ringErr
	}
	p := h.cfg.keyProvider
	if p == nil {
		return nil, fmt.Errorf("%w: no key provider configured", ErrKeyNotFound)
	}
	if keyID != p.KeyID() {
		return nil, fmt.Errorf("%w: %q not served by provider %q", ErrKeyNotFound, keyID, p.KeyID())
	}
	buf, err := p.Load(context.Background())
	if err != nil {
		return nil, fmt.Errorf("%w: provider %q: %w", ErrKeyNotFound, keyID, err)
	}
	lb := buf.unwrapLocked()
	if lb == nil {
		return nil, ErrBufferDestroyed
	}
	return lb, nil
}

// isPlaintextRef reports whether the break-glass plaintext policy covers
// the ref.
func (h *Hub) isPlaintextRef(adaptorName string, ref Ref) bool {
	if _, ok := h.cfg.plaintextRefs[plaintextRefKey(adaptorName, ref.Key)]; ok {
		return true
	}
	_, ok := h.cfg.plaintextRefs[plaintextRefKey("", ref.Key)]
	return ok
}

// Refresh forces a re-pull of ref: the cache entry is invalidated, the
// backend is queried, and the fresh ciphertext replaces the entry.
// changed reports whether the value differs from what was cached before
// (false when nothing was cached).
func (h *Hub) Refresh(ctx context.Context, ref Ref) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := h.closedErr(); err != nil {
		return false, err
	}

	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		return false, err
	}

	oldEntry, hadOld := h.cache.get(ref)
	h.cache.invalidate(ref)

	blob, err := adaptor.Get(ctx, ref)
	if err != nil {
		return false, fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(ref), adaptor.Name(), err)
	}

	breakGlass := h.isPlaintextRef(adaptor.Name(), ref)
	version := ref.Version
	keyID := ""
	if !breakGlass {
		hdr, err := envelope.ParseHeader(blob, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
		if err != nil {
			return false, fmt.Errorf("secret: %s: %w", formatRef(ref), translateEnvelopeError(err))
		}
		keyID = hdr.KeyID
	}
	if cs, ok := h.reg.capabilitiesFor(adaptor.Name()); ok && cs.versioner != nil {
		if v, verr := cs.versioner.Version(ctx, ref); verr == nil {
			version = v
		}
	}
	if err := h.cache.put(ref, version, keyID, blob, breakGlass); err != nil {
		return false, fmt.Errorf("secret: %s: cache: %w", formatRef(ref), err)
	}
	h.trackRef(adaptor.Name(), ref.Key)

	changed := hadOld && !bytes.Equal(oldEntry.ciphertext, blob)
	return changed, nil
}

// Envelope returns the opaque bytes stored for ref, fetched straight
// from the backend adaptor without parsing, opening, or caching them.
// Zero-plaintext holds by construction: for normal refs the result is
// the untouched spa1 ciphertext envelope, suitable for inspection,
// backup, and migration tooling (paired with Relay). For break-glass
// plaintext-policy refs the backend value may be raw plaintext — the
// Hub does not inspect or redact it; callers must treat the result as
// opaque and must never log or display it without explicit operator
// intent (the CLI get subcommand enforces this with a double
// confirmation).
func (h *Hub) Envelope(ctx context.Context, ref Ref) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}

	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		return nil, err
	}
	blob, err := adaptor.Get(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(ref), adaptor.Name(), err)
	}
	h.trackRef(adaptor.Name(), ref.Key)
	return blob, nil
}

// Subscribe registers a metadata-only event listener for ref (key match;
// empty adaptor matches the default). Events never carry secret values.
// Each invocation is bounded by the configured subscriber timeout and
// recovered against subscriber panics. Subscribing on a closed hub
// yields a no-op registration.
func (h *Hub) Subscribe(ref Ref, fn func(Event)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}
	h.subsMu.Lock()
	if h.isClosed() {
		h.subsMu.Unlock()
		return func() {}
	}
	h.subSeq++
	id := h.subSeq
	h.subs = append(h.subs, subscription{id: id, ref: ref, fn: fn, timeout: h.cfg.subTimeout})
	h.subsMu.Unlock()

	return func() {
		h.subsMu.Lock()
		defer h.subsMu.Unlock()
		for i, s := range h.subs {
			if s.id == id {
				h.subs = append(h.subs[:i], h.subs[i+1:]...)
				return
			}
		}
	}
}

// dispatchEvent fans an event out to matching subscribers, one at a
// time, bounded per call and panic-recovered. The rotation watcher loop
// (watcher, poller, notify, webhook) feeds events here.
func (h *Hub) dispatchEvent(ev Event) {
	h.subsMu.Lock()
	subs := make([]subscription, len(h.subs))
	copy(subs, h.subs)
	h.subsMu.Unlock()

	for _, s := range subs {
		if !s.matches(ev.Ref) {
			continue
		}
		h.invokeSubscriber(s, ev)
	}
}

// invokeSubscriber runs one subscriber under timeout and panic recovery.
func (h *Hub) invokeSubscriber(s subscription, ev Event) {
	done := make(chan struct{})
	go func() {
		defer func() {
			_ = recover() // subscriber panics never take the hub down
			close(done)
		}()
		s.fn(ev)
	}()
	select {
	case <-done:
	case <-time.After(s.timeout):
		// Slow subscriber abandoned; its goroutine ends when fn returns.
	}
}

func (h *Hub) isClosed() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.closed
}

// Close wipes cached ciphertext, drops subscribers, closes any locked keyring,
// shuts down any spot worker pool, and fails all further use of the hub.
// Safe to call multiple times.
func (h *Hub) Close() error {
	h.mu.Lock()
	h.closed = true
	ring := h.ring
	h.ring = nil
	pruneCancel := h.pruneCancel
	pruneDone := h.pruneDone
	h.pruneCancel = nil
	h.pruneDone = nil
	h.mu.Unlock()

	if pruneCancel != nil {
		pruneCancel()
	}
	if pruneDone != nil {
		<-pruneDone
	}

	h.subsMu.Lock()
	h.subs = nil
	h.subsMu.Unlock()

	h.cache.clear()
	h.closeSpotPool()
	if ring != nil {
		return ring.close()
	}
	return nil
}

// runOp invokes the operation adaptor, converting panics into errors
// after the caller-side wipe deferred in Execute.
func runOp(ctx context.Context, op OpAdaptor, plain *Buffer, in []byte) (result []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			result = nil
			err = fmt.Errorf("secret: op %q panicked: %v", op.Name(), r)
		}
	}()
	return op.Run(ctx, plain, in)
}

// translateEnvelopeError maps internal envelope sentinels onto the
// public secret sentinels so callers can errors.Is without reaching
// into internal packages (sentinel ownership map in errors.go).
func translateEnvelopeError(err error) error {
	switch {
	case errors.Is(err, envelope.ErrKeyNotFound):
		return fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	case errors.Is(err, envelope.ErrAADVerifyFailed):
		return fmt.Errorf("%w: %w", ErrAADVerifyFailed, err)
	case errors.Is(err, envelope.ErrPayloadTooLarge):
		return fmt.Errorf("%w: %w", ErrPayloadTooLarge, err)
	default:
		return err
	}
}

// formatRef renders a ref for value-free logs and errors.
func formatRef(ref Ref) string {
	if ref.Version == "" {
		return ref.Adaptor + "/" + ref.Key
	}
	return fmt.Sprintf("%s/%s@%s", ref.Adaptor, ref.Key, ref.Version)
}
