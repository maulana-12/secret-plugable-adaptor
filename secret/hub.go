package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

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
// key must be equal, and an empty subscription adaptor matches events
// from any adaptor carrying that key (an empty event adaptor means the
// event was resolved via the hub default).
func (s subscription) matches(evRef Ref) bool {
	if s.ref.Key != evRef.Key {
		return false
	}
	return s.ref.Adaptor == "" || s.ref.Adaptor == evRef.Adaptor
}

// Hub is the guardian of secrets and the execution enclave. It owns the
// vault and module registries, the ciphertext-only cache, secret
// generation, spa1 envelope keys, and lifecycle enforcement. Backends
// move opaque spa1 ciphertext only; BE communicates exclusively with
// module adaptors via OpCall.
type Hub struct {
	mu     sync.RWMutex
	reg    *registry
	cache  *ciphertextCache
	cfg    hubConfig
	closed bool

	// spot is the lazily-created spot worker pool used by Claim/TryClaim/
	// SubmitCoalesced. nil until first use; guarded by mu.
	spot *spotPool

	// rewrapMu serializes Rewrap executions per hub: rewraps are rare
	// administrative operations, and interleaving keyring promotion with
	// backend rewrites for the same ref must never happen.
	rewrapMu sync.Mutex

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
// Registration attempts are recorded on the audit trail.
func (h *Hub) Register(a Adaptor) error {
	if err := h.closedErr(); err != nil {
		return err
	}
	err := h.reg.register(a)
	evRef := Ref{}
	if a != nil {
		evRef = Ref{Adaptor: a.Name()}
	}
	h.RecordAudit(context.Background(), NewAuditEvent(AuditActionRegister, evRef, "", AuditOutcomeSuccess, err))
	return err
}

// RegisterOp validates and stores a module adaptor along with its unique
// Ref, mandatory SecretSpec, and mandatory LifecyclePolicy. It returns an
// exclusive OpRunner bound permanently to that module and its Ref.
// Registration attempts are recorded on the audit trail.
func (h *Hub) RegisterOp(o OpAdaptor) (OpRunner, error) {
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	entry, err := h.reg.registerOp(o)
	evRef := Ref{}
	evOp := ""
	if o != nil {
		evOp = o.Name()
	}
	if err == nil {
		evRef = entry.ref
		evOp = entry.name
	}
	ev := NewAuditEvent(AuditActionRegisterOp, evRef, "", AuditOutcomeSuccess, err)
	ev.Op = evOp
	h.RecordAudit(context.Background(), ev)
	if err != nil {
		return nil, err
	}
	return &opRunner{hub: h, name: entry.name}, nil
}

// SetDefault marks a registered adaptor as the default for Refs that do
// not name one. Attempts are recorded on the audit trail.
func (h *Hub) SetDefault(name string) error {
	if err := h.closedErr(); err != nil {
		return err
	}
	err := h.reg.setDefault(name)
	h.RecordAudit(context.Background(), NewAuditEvent(AuditActionSetDefault, Ref{Adaptor: name}, "", AuditOutcomeSuccess, err))
	return err
}

// Default reports the configured default adaptor name.
func (h *Hub) Default() string {
	return h.reg.Default()
}

// execOpCall executes one single-use OpCall for the named module adaptor,
// opening its exclusive Ref inside locked RAM, invoking Run, wiping the
// plaintext buffer in defer (including on panic), and committing the
// result exclusively into call. Every execution is recorded on the audit
// trail (AuditActionExecute) without ever carrying secret values.
func (h *Hub) execOpCall(opName string, call *OpCall) error {
	if call == nil {
		return fmt.Errorf("secret: nil op call")
	}
	if !call.claim() {
		return ErrCallAlreadyExecuted
	}

	var (
		outRes    OpResult
		outErr    error
		outRef    Ref
		outKeyID  string
		committed bool
	)
	defer func() {
		if outErr == nil && !committed {
			// Panic between commit points: surface and audit as failure,
			// never as success (WatchResult would otherwise observe an
			// empty success).
			outErr = fmt.Errorf("secret: op %q panicked", opName)
		}
		call.finish(outRes, outErr)
		ev := NewAuditEvent(AuditActionExecute, outRef, outKeyID, AuditOutcomeSuccess, outErr)
		ev.Op = opName
		h.RecordAudit(call.ctx, ev)
	}()

	if err := call.ctx.Err(); err != nil {
		outErr = err
		return outErr
	}
	if err := h.closedErr(); err != nil {
		outErr = err
		return outErr
	}

	entry, err := h.reg.resolveOp(opName)
	if err != nil {
		outErr = err
		return outErr
	}
	ref := entry.ref
	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		outErr = err
		return outErr
	}
	// Normalize cache keys to the resolved adaptor name so empty-adaptor
	// modules and Rotate/RotateNotify/Relay always share one cache entry.
	cacheRef := Ref{Adaptor: adaptor.Name(), Key: ref.Key, Version: ref.Version}
	outRef = cacheRef

	cached, hit := h.cache.get(cacheRef)
	var blob []byte
	var version string
	if hit {
		blob = cached.ciphertext
		version = cached.version
	} else {
		blob, err = adaptor.Get(call.ctx, cacheRef)
		if err != nil {
			outErr = fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(cacheRef), adaptor.Name(), err)
			return outErr
		}
		version = cacheRef.Version
		if version == "" {
			if cs, ok := h.reg.capabilitiesFor(adaptor.Name()); ok && cs.versionStore != nil {
				if infos, verr := cs.versionStore.ListVersions(call.ctx, cacheRef); verr == nil && len(infos) > 0 {
					version = infos[len(infos)-1].ID
				}
			}
		}
	}

	plain, keyID, err := h.openEnvelope(blob, cacheRef)
	if err != nil {
		outErr = err
		return outErr
	}
	outKeyID = keyID
	defer func() { _ = plain.Destroy() }() // panic-safe wipe

	if !hit {
		if err := h.cache.put(cacheRef, version, keyID, blob); err != nil {
			outErr = fmt.Errorf("secret: %s: cache: %w", formatRef(cacheRef), err)
			return outErr
		}
	}
	h.trackRef(adaptor.Name(), cacheRef.Key)

	result, runErr := runOp(call.ctx, entry.name, entry.op, plain, call.in)
	if runErr != nil {
		outErr = runErr
		return outErr
	}
	safeOut, checkErr := validateAndCloneOpOutput(entry.name, plain, result)
	if checkErr != nil {
		outErr = checkErr
		return outErr
	}
	outRes = OpResult{
		SecretVersion: version,
		Out:           safeOut,
	}
	committed = true
	return nil
}

// validateAndCloneOpOutput verifies BEFORE plain is unmapped that the
// module output neither aliases the locked plaintext buffer (which would
// SIGSEGV after Destroy) nor contains the raw plaintext bytes, then
// returns an isolated copy for OpCall.
func validateAndCloneOpOutput(opName string, plain *Buffer, result []byte) ([]byte, error) {
	if len(result) == 0 {
		return nil, nil
	}
	var out []byte
	if err := plain.Reveal(func(raw []byte) error {
		if len(raw) > 0 {
			rawStart := uintptr(unsafe.Pointer(unsafe.SliceData(raw)))
			rawEnd := rawStart + uintptr(len(raw))
			resStart := uintptr(unsafe.Pointer(unsafe.SliceData(result)))
			resEnd := resStart + uintptr(len(result))
			if resStart < rawEnd && rawStart < resEnd {
				return fmt.Errorf("secret: op %q output aliases plaintext buffer", opName)
			}
			if bytes.Contains(result, raw) {
				return fmt.Errorf("secret: op %q output leaked raw plaintext", opName)
			}
		}
		out = bytes.Clone(result)
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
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

// loadMasterLocked fetches the envelope master key for keyID from the
// configured provider or active keyring into locked RAM.
func (h *Hub) loadMasterLocked(keyID string) (*locked.Buffer, error) {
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

// Refresh forces a re-pull of ref: the cache entry is invalidated, the
// backend is queried, and the fresh ciphertext replaces the entry.
// changed reports whether the value differs from what was cached before
// (false when nothing was cached). Every refresh is recorded on the
// audit trail (AuditActionRefresh).
func (h *Hub) Refresh(ctx context.Context, ref Ref) (changed bool, err error) {
	auditRef, auditKeyID := ref, ""
	defer func() {
		h.RecordAudit(ctx, NewAuditEvent(AuditActionRefresh, auditRef, auditKeyID, AuditOutcomeSuccess, err))
	}()

	if err = ctx.Err(); err != nil {
		return false, err
	}
	if err = h.closedErr(); err != nil {
		return false, err
	}

	var adaptor Adaptor
	adaptor, err = h.reg.resolve(ref)
	if err != nil {
		return false, err
	}
	var canonKey string
	canonKey, err = envelope.CanonicalKey(ref.Key)
	if err != nil {
		return false, fmt.Errorf("secret: refresh key: %w", err)
	}
	cacheRef := Ref{Adaptor: adaptor.Name(), Key: canonKey, Version: ref.Version}
	auditRef = cacheRef

	oldEntry, hadOld := h.cache.get(cacheRef)
	h.cache.invalidate(cacheRef)

	var blob []byte
	blob, err = adaptor.Get(ctx, cacheRef)
	if err != nil {
		return false, fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(cacheRef), adaptor.Name(), err)
	}

	var hdr envelope.Header
	hdr, err = envelope.ParseHeader(blob, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
	if err != nil {
		return false, fmt.Errorf("secret: %s: %w", formatRef(cacheRef), translateEnvelopeError(err))
	}
	auditKeyID = hdr.KeyID
	version := cacheRef.Version
	if version == "" {
		if cs, ok := h.reg.capabilitiesFor(adaptor.Name()); ok && cs.versionStore != nil {
			if infos, verr := cs.versionStore.ListVersions(ctx, cacheRef); verr == nil && len(infos) > 0 {
				version = infos[len(infos)-1].ID
			}
		}
	}
	if err = h.cache.put(cacheRef, version, hdr.KeyID, blob); err != nil {
		return false, fmt.Errorf("secret: %s: cache: %w", formatRef(cacheRef), err)
	}
	h.trackRef(adaptor.Name(), cacheRef.Key)

	changed = hadOld && !bytes.Equal(oldEntry.ciphertext, blob)
	return changed, nil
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
// time, bounded per call and panic-recovered.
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
// Safe to call multiple times; the first close is recorded on the audit
// trail (AuditActionClose).
func (h *Hub) Close() error {
	h.mu.Lock()
	firstClose := !h.closed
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

	var closeErr error
	if ring != nil {
		closeErr = ring.close()
	}
	if firstClose {
		h.RecordAudit(context.Background(), NewAuditEvent(AuditActionClose, Ref{}, "", AuditOutcomeSuccess, closeErr))
	}
	return closeErr
}

// runOp invokes the module adaptor, converting panics into static errors
// (never formatting the raw panic value, which could contain secret bytes).
func runOp(ctx context.Context, opName string, op OpAdaptor, plain *Buffer, in []byte) (result []byte, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = fmt.Errorf("secret: op %q panicked", opName)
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
