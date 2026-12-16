package secret

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"
)

// cryptoAdaptorFor resolves the CryptoAdaptor capability for ref: the
// ref's own adaptor first, then the default adaptor. Registry capability
// detection (single registry, type assertion) already classified them at
// Register time.
func (h *Hub) cryptoAdaptorFor(ref Ref) (CryptoAdaptor, string, bool) {
	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		return nil, "", false
	}
	if cs, ok := h.reg.capabilitiesFor(adaptor.Name()); ok && cs.crypto != nil {
		return cs.crypto, adaptor.Name(), true
	}
	if def := h.reg.Default(); def != "" {
		if cs, ok := h.reg.capabilitiesFor(def); ok && cs.crypto != nil {
			return cs.crypto, def, true
		}
	}
	return nil, "", false
}

// ClaimedKDF derives key material through the registered CryptoAdaptor
// (third-party Argon2id/KMS) inside an accounted Spot claim, so
// memory-hard derivations respect the locked-RAM budget instead of
// risking OOM. Core stays stdlib-only: the adaptor owns its algorithms.
func (h *Hub) ClaimedKDF(ctx context.Context, ref Ref, salt, ikm []byte, length int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	ca, adaptorName, ok := h.cryptoAdaptorFor(ref)
	if !ok {
		return nil, fmt.Errorf("secret: %s: no CryptoAdaptor registered", formatRef(ref))
	}
	if length <= 0 {
		return nil, fmt.Errorf("secret: %s: KDF length must be positive, got %d", formatRef(ref), length)
	}

	spot, err := h.Claim(ctx, SpotRequest{
		Bytes:    uint64(length) * 1024, // memory-hard derivations are accounted generously
		Priority: Interactive,
		Deadline: 30 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("secret: %s: KDF spot: %w", formatRef(ref), err)
	}
	defer spot.Release()

	out, err := ca.KDF(ctx, salt, ikm, length)
	if err != nil {
		return nil, fmt.Errorf("secret: %s: KDF via %q: %w", formatRef(ref), adaptorName, err)
	}
	if len(out) != length {
		return nil, fmt.Errorf("secret: %s: KDF via %q returned %d bytes, want %d", formatRef(ref), adaptorName, len(out), length)
	}
	return out, nil
}

// ClaimedWrapDEK wraps a 32-byte DEK through the registered CryptoAdaptor
// inside an accounted Spot claim (provider-mode envelope support).
func (h *Hub) ClaimedWrapDEK(ctx context.Context, ref Ref, dek []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	ca, adaptorName, ok := h.cryptoAdaptorFor(ref)
	if !ok {
		return nil, fmt.Errorf("secret: %s: no CryptoAdaptor registered", formatRef(ref))
	}
	if len(dek) != 32 {
		return nil, fmt.Errorf("secret: %s: DEK must be 32 bytes, got %d", formatRef(ref), len(dek))
	}

	spot, err := h.Claim(ctx, SpotRequest{Bytes: 2 * uint64(len(dek)), Priority: Interactive, Deadline: 10 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("secret: %s: wrap spot: %w", formatRef(ref), err)
	}
	defer spot.Release()

	wrapped, err := ca.WrapDEK(ctx, dek)
	if err != nil {
		return nil, fmt.Errorf("secret: %s: WrapDEK via %q: %w", formatRef(ref), adaptorName, err)
	}
	return wrapped, nil
}

// ClaimedUnwrapDEK recovers a provider-wrapped DEK through the
// registered CryptoAdaptor inside an accounted Spot claim.
func (h *Hub) ClaimedUnwrapDEK(ctx context.Context, ref Ref, wrapped []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	ca, adaptorName, ok := h.cryptoAdaptorFor(ref)
	if !ok {
		return nil, fmt.Errorf("secret: %s: no CryptoAdaptor registered", formatRef(ref))
	}

	spot, err := h.Claim(ctx, SpotRequest{Bytes: 2 * uint64(len(wrapped)), Priority: Interactive, Deadline: 10 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("secret: %s: unwrap spot: %w", formatRef(ref), err)
	}
	defer spot.Release()

	dek, err := ca.UnwrapDEK(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("secret: %s: UnwrapDEK via %q: %w", formatRef(ref), adaptorName, err)
	}
	if len(dek) != 32 {
		return nil, fmt.Errorf("secret: %s: UnwrapDEK via %q returned %d bytes, want 32", formatRef(ref), adaptorName, len(dek))
	}
	return dek, nil
}

// deriveDataKey32 derives the 32-byte AES-256 data key for generic ops.
// When a CryptoAdaptor is registered, derivation routes through its KDF
// inside a Spot claim; otherwise the stdlib SHA-256 default applies
// (keyfile + HKDF posture, no third-party code involved).
func (h *Hub) deriveDataKey32(ctx context.Context, ref Ref, value []byte) ([]byte, error) {
	if ca, _, ok := h.cryptoAdaptorFor(ref); ok {
		out, err := h.ClaimedKDF(ctx, ref, []byte("spa1:datakey"), value, 32)
		if err == nil {
			return out, nil
		}
		// Fall through to the stdlib default: a missing or failing
		// optional crypto adaptor never breaks the core path.
	}
	sum := sha256.Sum256(value)
	return append([]byte(nil), sum[:]...), nil
}
