package secret

import (
	"context"
	"errors"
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

// Rewrap performs the 3-phase envelope key re-encryption for ref:
//  1. Dual-read: ensure old key remains readable in the keyring while new key
//     is installed as primary.
//  2. Reencrypt: read existing ciphertext envelope (cache or backend Get), open
//     in locked RAM, and re-seal under the new primary key (AAD = ref.Key).
//  3. Retire: retire the old key according to policy (immediate wipe or
//     duration window) and purge any expired retired keys without touching
//     backend secret values.
func (h *Hub) Rewrap(ctx context.Context, ref Ref, opts RewrapOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}
	canonKey, err := envelope.CanonicalKey(ref.Key)
	if err != nil {
		return fmt.Errorf("secret: rewrap key: %w", err)
	}

	targetKeyID, provider, policy, err := normalizeRewrapOptions(h, opts)
	if err != nil {
		return err
	}

	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		return err
	}
	if h.isPlaintextRef(adaptor.Name(), ref) {
		return fmt.Errorf("secret: %s: cannot rewrap break-glass plaintext ref", formatRef(ref))
	}

	ring, err := h.ensureKeyRing(ctx)
	if err != nil {
		return err
	}

	// Phase 1: Dual-read — load new primary key into locked RAM and promote it
	// while retaining prior key in retired[] when policy requires transition.
	newKeyBuf, err := provider.Load(ctx)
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

	// Phase 2: Reencrypt — open existing envelope via keyring (dual-read across
	// primary and non-expired retired keys), then seal under new primary key.
	resolver := func(keyID string) (*locked.Buffer, error) {
		return ring.resolveForOpen(keyID)
	}
	plainLocked, err := envelope.Open(blob, canonKey, resolver, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
	if err != nil {
		return fmt.Errorf("secret: %s: open during rewrap: %w", formatRef(resolvedRef), translateEnvelopeError(err))
	}
	defer func() { _ = plainLocked.Destroy() }()

	// Phase 1: promote the new primary key only AFTER the dual-read open
	// above — immediate policies wipe the old key here, duration policies
	// park it in the retired window.
	if err := ring.setPrimary(targetKeyID, newKeyBuf, policy); err != nil {
		_ = newKeyBuf.Destroy()
		return err
	}

	sealedKeyID, sealKey, err := ring.primaryClone()
	if err != nil {
		return fmt.Errorf("secret: %s: clone primary key during rewrap: %w", formatRef(resolvedRef), err)
	}
	defer func() { _ = sealKey.Destroy() }()

	rewrappedBlob, err := envelope.Seal(
		plainLocked,
		canonKey,
		sealedKeyID,
		sealKey,
		envelope.WithMaxPayloadSize(h.cfg.maxPayload),
	)
	if err != nil {
		return fmt.Errorf("secret: %s: seal during rewrap: %w", formatRef(resolvedRef), translateEnvelopeError(err))
	}

	if err := h.cache.replace(resolvedRef, version, sealedKeyID, rewrappedBlob, false); err != nil {
		return fmt.Errorf("secret: %s: cache replace after rewrap: %w", formatRef(resolvedRef), err)
	}
	if ref.Adaptor != resolvedRef.Adaptor {
		if err := h.cache.replace(ref, version, sealedKeyID, rewrappedBlob, false); err != nil {
			return fmt.Errorf("secret: %s: cache replace (caller ref): %w", formatRef(ref), err)
		}
	}
	h.trackRef(adaptor.Name(), resolvedRef.Key)

	// Phase 3: Retire & wipe expired keys.
	if (opts.RetireOldKey || policy.Mode == TransitionImmediate) && prevKeyID != "" && prevKeyID != targetKeyID {
		if err := ring.retireKey(prevKeyID, policy); err != nil {
			return fmt.Errorf("secret: %s: retire key %q: %w", formatRef(resolvedRef), prevKeyID, err)
		}
	}
	ring.purgeExpired()
	return nil
}

var _ = errors.New
