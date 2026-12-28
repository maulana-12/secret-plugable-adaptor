package secret

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// DefaultTransitionWindow is the default dual-read transition duration when
// TransitionDuration is selected without an explicit positive duration.
const DefaultTransitionWindow = 24 * time.Hour

// RewrapOptions configures how Hub.Rewrap executes its 3-phase transition
// (1. Dual-read -> 2. Reencrypt -> 3. Retire & wipe expired keys) without
// mutating or exposing plaintext secret values.
type RewrapOptions struct {
	// NewKeyID identifies the target primary envelope key ID for re-encryption.
	// When empty, the Hub's configured KeyProvider.KeyID() is used.
	NewKeyID string

	// NewKeyProvider supplies the new primary master key when rotating/rewrapping
	// to a new key ID. When nil, the Hub's configured KeyProvider is used.
	NewKeyProvider KeyProvider

	// Policy controls key retirement behavior (immediate vs duration T).
	// When zero, TransitionDuration with DefaultTransitionWindow is used.
	Policy TransitionPolicy

	// RetireOldKey controls whether the prior key is retired after re-encryption.
	// Defaults to true when NewKeyID differs from the previous key ID.
	RetireOldKey bool
}

func normalizeRewrapOptions(h *Hub, opts RewrapOptions) (string, KeyProvider, TransitionPolicy, error) {
	provider := opts.NewKeyProvider
	if provider == nil {
		provider = h.cfg.keyProvider
	}
	if provider == nil {
		return "", nil, TransitionPolicy{}, fmt.Errorf("%w: no key provider configured for rewrap", ErrKeyNotFound)
	}

	keyID := strings.TrimSpace(opts.NewKeyID)
	if keyID == "" {
		keyID = provider.KeyID()
	}
	validID, err := validateProviderKeyID(keyID)
	if err != nil {
		return "", nil, TransitionPolicy{}, err
	}

	pol := opts.Policy
	if pol.Mode == "" {
		pol = TransitionPolicy{
			Mode:     TransitionDuration,
			Duration: DefaultTransitionWindow,
		}
	}
	if pol.Mode != TransitionImmediate && pol.Mode != TransitionDuration {
		return "", nil, TransitionPolicy{}, fmt.Errorf("secret: invalid transition mode %q", pol.Mode)
	}
	if pol.Mode == TransitionDuration && pol.Duration <= 0 {
		pol.Duration = DefaultTransitionWindow
	}
	return validID, provider, pol, nil
}

// ensureKeyRing lazily initializes the Hub's locked keyRing from the configured
// KeyProvider so dual-read across old and new keys works seamlessly.
func (h *Hub) ensureKeyRing(ctx context.Context) (*keyRing, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, ErrHubClosed
	}
	if h.ring != nil {
		ring := h.ring
		h.mu.Unlock()
		return ring, nil
	}
	h.mu.Unlock()

	var initialID string
	var initialBuf *Buffer
	if h.cfg.keyProvider != nil {
		initialID = h.cfg.keyProvider.KeyID()
		loaded, err := h.cfg.keyProvider.Load(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: load initial key %q: %w", ErrKeyNotFound, initialID, err)
		}
		initialBuf = loaded
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		if initialBuf != nil {
			_ = initialBuf.Destroy()
		}
		return nil, ErrHubClosed
	}
	if h.ring != nil {
		if initialBuf != nil {
			_ = initialBuf.Destroy()
		}
		return h.ring, nil
	}
	h.ring = newKeyRing(initialID, initialBuf)
	return h.ring, nil
}

// Rewrap performs the envelope key re-encryption for ref:
//  1. Dual-read: open the existing envelope through the keyring so both the
//     primary and non-expired retired keys can resolve it.
//  2. Reencrypt: re-seal the plaintext under the NEW key inside locked RAM.
//  3. Persist: write the re-encrypted envelope back to the backend via Put
//     (initial creation) or Rotate (new version, same secret value) BEFORE
//     promoting the new key. A backend write failure returns an error and
//     leaves the old key primary and the backend/cache untouched: the secret
//     stays readable (fail-closed durability).
//  4. Retire: promote the new primary key per policy (immediate wipe or
//     bounded duration window for the old key), update the cache, purge
//     expired retired keys, and enforce the owning module's retention.
//
// The secret VALUE never changes: rewrap only re-encrypts the same plaintext
// under a new envelope master key. Rewraps are serialized per hub, and every
// attempt is recorded on the audit trail (AuditActionRewrap). The per-hub
// serialization lock is held while calling the backend adaptor: an adaptor
// implementation that calls back into hub.Rewrap deadlocks.
func (h *Hub) Rewrap(ctx context.Context, ref Ref, opts RewrapOptions) (err error) {
	auditRef, auditKeyID := ref, ""
	defer func() {
		ev := NewAuditEvent(AuditActionRewrap, auditRef, auditKeyID, AuditOutcomeSuccess, err)
		h.RecordAudit(ctx, ev)
	}()

	if err = ctx.Err(); err != nil {
		return err
	}
	if err = h.closedErr(); err != nil {
		return err
	}
	var canonKey string
	canonKey, err = envelope.CanonicalKey(ref.Key)
	if err != nil {
		return fmt.Errorf("secret: rewrap key: %w", err)
	}

	var targetKeyID string
	var provider KeyProvider
	var policy TransitionPolicy
	targetKeyID, provider, policy, err = normalizeRewrapOptions(h, opts)
	if err != nil {
		return err
	}
	auditKeyID = targetKeyID

	var adaptor Adaptor
	adaptor, err = h.reg.resolve(ref)
	if err != nil {
		return err
	}

	var ring *keyRing
	ring, err = h.ensureKeyRing(ctx)
	if err != nil {
		return err
	}

	// Rewraps are rare administrative operations: serialize them per hub so
	// two concurrent rewraps can never interleave keyring promotion and
	// backend rewrites for the same ref.
	h.rewrapMu.Lock()
	defer h.rewrapMu.Unlock()

	var newKeyBuf *Buffer
	newKeyBuf, err = provider.Load(ctx)
	if err != nil {
		return fmt.Errorf("%w: load new key %q: %w", ErrKeyNotFound, targetKeyID, err)
	}
	if newKeyBuf == nil {
		return fmt.Errorf("%w: provider %q returned nil key buffer", ErrKeyNotFound, targetKeyID)
	}
	prevKeyID := ring.primaryKeyID()

	resolvedRef := Ref{
		Adaptor: adaptor.Name(),
		Key:     canonKey,
		Version: ref.Version,
	}
	auditRef = resolvedRef

	// Fetch existing ciphertext envelope (cache hit first, then backend Get).
	entry, hit := h.cache.get(resolvedRef)
	var blob []byte
	var version string
	if hit {
		blob = entry.ciphertext
		version = entry.version
	} else {
		blob, err = adaptor.Get(ctx, resolvedRef)
		if err != nil {
			return fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(resolvedRef), adaptor.Name(), err)
		}
		version = ref.Version
	}

	// Phase 1+2: dual-read open via the keyring, then seal under the NEW key
	// directly — before any state mutation — so every failure below leaves
	// the old key primary and the backend untouched.
	resolver := func(keyID string) (*locked.Buffer, error) {
		return ring.resolveForOpen(keyID)
	}
	var plainLocked *locked.Buffer
	plainLocked, err = envelope.Open(blob, canonKey, resolver, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
	if err != nil {
		return fmt.Errorf("secret: %s: open during rewrap: %w", formatRef(resolvedRef), translateEnvelopeError(err))
	}
	defer func() { _ = plainLocked.Destroy() }()

	newKeyLocked := newKeyBuf.unwrapLocked()
	if newKeyLocked == nil {
		_ = newKeyBuf.Destroy()
		return ErrBufferDestroyed
	}
	var rewrappedBlob []byte
	rewrappedBlob, err = envelope.Seal(
		plainLocked,
		canonKey,
		targetKeyID,
		newKeyLocked,
		envelope.WithMaxPayloadSize(h.cfg.maxPayload),
	)
	if err != nil {
		_ = newKeyBuf.Destroy()
		return fmt.Errorf("secret: %s: seal during rewrap: %w", formatRef(resolvedRef), translateEnvelopeError(err))
	}

	// Phase 3: persist the re-encrypted envelope BEFORE promoting the new
	// key. The value is unchanged; the backend gains a version whose latest
	// entry opens with the new primary even after the transition window
	// expires (audit 2026-12-28 P0-1: rewrap previously only replaced the
	// TTL-bounded cache copy, so the value became unreadable once the old
	// key was retired).
	var exists bool
	exists, err = h.hasExistingSecret(ctx, resolvedRef, adaptor.Name(), adaptor)
	if err != nil {
		_ = newKeyBuf.Destroy()
		return err
	}
	var putBuf *Buffer
	putBuf, err = NewBuffer(append([]byte(nil), rewrappedBlob...))
	if err != nil {
		_ = newKeyBuf.Destroy()
		return fmt.Errorf("secret: %s: lock rewrap payload: %w", formatRef(resolvedRef), err)
	}
	var newVersion string
	newVersion, err = h.writeSealed(ctx, resolvedRef, adaptor.Name(), adaptor, putBuf, !exists)
	_ = putBuf.Destroy()
	if err != nil {
		_ = newKeyBuf.Destroy()
		return fmt.Errorf("secret: %s: persist rewrapped envelope: %w", formatRef(resolvedRef), err)
	}
	if newVersion == "" {
		newVersion = version
	}

	// Phase 4: promote the new primary key (parks or wipes the old key per
	// policy), update the cache, then retire per RetireOldKey.
	if err = ring.setPrimary(targetKeyID, newKeyBuf, policy); err != nil {
		_ = newKeyBuf.Destroy()
		return err
	}
	if err = h.cache.replace(resolvedRef, newVersion, targetKeyID, rewrappedBlob); err != nil {
		return fmt.Errorf("secret: %s: cache replace after rewrap: %w", formatRef(resolvedRef), err)
	}
	h.trackRef(adaptor.Name(), resolvedRef.Key)

	if (opts.RetireOldKey || policy.Mode == TransitionImmediate) && prevKeyID != "" && prevKeyID != targetKeyID {
		if err = ring.retireKey(prevKeyID, policy); err != nil {
			return fmt.Errorf("secret: %s: retire key %q: %w", formatRef(resolvedRef), prevKeyID, err)
		}
	}
	ring.purgeExpired()

	if err = h.enforceRetention(ctx, Ref{Adaptor: adaptor.Name(), Key: canonKey}, adaptor.Name()); err != nil {
		return err
	}
	return nil
}
