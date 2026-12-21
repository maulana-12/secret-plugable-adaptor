package secret

import (
	"context"
	"time"
)

// Adaptor is the required contract for a secret backend (vault role).
// Implementations are owned by third parties; this repo ships none.
// The payload returned by Get is an opaque envelope ciphertext: the Hub
// opens it, never the backend and never the caller.
type Adaptor interface {
	// Name is the registry key used by Ref.Adaptor and SetDefault.
	Name() string
	// Get fetches the opaque ciphertext envelope for ref.
	Get(ctx context.Context, ref Ref) ([]byte, error)
}

// Watcher is the optional "how to notice rotate" capability for backends
// with native push notifications (GSM Pub/Sub, webhook). An adaptor
// without it stays valid: the Hub falls back to Versioner polling or
// on-demand Refresh.
type Watcher interface {
	// Watch streams metadata-only rotation events for ref until stop is
	// called or ctx is cancelled. The channel carries no secret values.
	Watch(ctx context.Context, ref Ref) (events <-chan Event, stop func() error, err error)
}

// Versioner is the optional capability exposing backend version
// metadata, enabling the Hub's polling fallback for backends without a
// Watcher.
type Versioner interface {
	// Version reports the current backend version for ref.
	Version(ctx context.Context, ref Ref) (string, error)
}

// Writer is the optional capability required to become a hub.Rotate
// target. The value handed to Put is a locked *Buffer the Hub has
// already sealed: backends only ever move ciphertext.
type Writer interface {
	// Put stores value (opaque ciphertext) as a new version of ref.
	Put(ctx context.Context, ref Ref, value *Buffer) error
}

// Rotator is the optional capability to trigger rotation on a
// self-rotating backend (vault-managed rotation) instead of pushing an
// application-generated value.
type Rotator interface {
	// Rotate asks the backend to produce a new version of ref and
	// reports the version it created.
	Rotate(ctx context.Context, ref Ref) (newVersion string, err error)
}

// VersionInfo is one backend version reported by Pruner.ListVersions.
// It is metadata only: an identifier plus the backend-reported creation
// time. CreatedAt may be zero when a backend does not expose it; TTL-based
// retention then treats that version as unexpired (fail-safe: unknown age
// is never deleted for age reasons).
type VersionInfo struct {
	// ID is the backend version identifier, usable as Ref.Version for
	// pinned reads.
	ID string
	// CreatedAt is the backend-reported creation time (UTC); zero when
	// unknown.
	CreatedAt time.Time
}

// Pruner is the optional capability exposing primitive version listing
// and version deletion on a backend. The module adaptor declares its own
// Hub-enforced RetentionPolicy via RetentionPolicy(); the Hub evaluates that
// policy (keep-N / TTL) and calls these primitives after a successful
// Rotate/Relay, from Prune, or from the optional WithPruneInterval ticker.
// The adaptor never deletes versions on its own, and without Pruner the Hub
// can never delete anything, so an adaptor remains free to be strictly
// add-only.
type Pruner interface {
	// RetentionPolicy declares this module adaptor's retention policy. Zero
	// bounds disable that bound; a zero policy disables Hub pruning entirely
	// (fail-safe). Negative bounds are rejected at registration.
	RetentionPolicy() RetentionPolicy
	// ListVersions reports the backend versions of ref, oldest first and
	// newest last. An absent key returns an error and a nil slice. Each
	// ID must match the one accepted by Ref.Version when pinning a read.
	// The Hub never retires the newest (last) entry for age reasons. When
	// CreatedAt timestamps are reported they must be non-decreasing;
	// misordered timestamps fail closed with ErrInvalidVersionOrder.
	ListVersions(ctx context.Context, ref Ref) ([]VersionInfo, error)
	// DeleteVersion deletes one version of ref. Deleting an absent
	// version must fail without side effects.
	DeleteVersion(ctx context.Context, ref Ref, version string) error
}

// SecretFormat selects how generated entropy is encoded into the stored
// plaintext secret.
type SecretFormat string

const (
	// SecretFormatRaw stores the random entropy bytes as-is.
	SecretFormatRaw SecretFormat = "raw"
	// SecretFormatHex stores the entropy hex-encoded (lowercase).
	SecretFormatHex SecretFormat = "hex"
	// SecretFormatBase64URL stores the entropy as unpadded base64url.
	SecretFormatBase64URL SecretFormat = "base64url"
)

// SecretSpec is a module adaptor's declared requirement for the fresh
// plaintext secret it consumes. The module declares the requirement; the Hub
// generates the material (crypto/rand), locks it, seals it, and fans it out.
// The zero value means "no declaration" and falls back to the Hub default.
type SecretSpec struct {
	// EntropyBits is the required random entropy in bits. It must be
	// positive and a multiple of 8 when a spec is declared.
	EntropyBits int
	// Format is the encoding applied to the entropy bytes before storage.
	Format SecretFormat
}

// isZero reports whether the spec is undeclared.
func (s SecretSpec) isZero() bool {
	return s.EntropyBits == 0 && s.Format == ""
}

// SecretSpecProvider is the optional capability a module adaptor (OpAdaptor)
// implements to declare the size and format of the secret it requires.
// SecretSpec is read once at RegisterOp; invalid declarations fail closed
// with ErrInvalidSecretSpec.
type SecretSpecProvider interface {
	SecretSpec() SecretSpec
}

// OpAdaptor is the module-adaptor role: the only external party allowed
// to see plaintext, inside the execution scope of the Hub. Backends
// receive finished results only, never raw material.
type OpAdaptor interface {
	// Name is the registry key used by Hub.Execute.
	Name() string
	// Run receives plain as a locked Buffer (read via plain.Reveal,
	// scoped) and in as non-secret caller input. It must return a
	// finished result, never raw plaintext.
	Run(ctx context.Context, plain *Buffer, in []byte) ([]byte, error)
}

// CryptoAdaptor is the pluggable crypto capability serving the Hub's own
// envelope only (DEK wrapping, key derivation): KMS, RSA-wrap, or
// Argon2id providers plug in here while the core stays stdlib-only.
// Derivations run inside a Spot claim so they respect the locked RAM
// budget.
type CryptoAdaptor interface {
	// WrapDEK wraps a 32-byte DEK for the envelope provider mode.
	WrapDEK(ctx context.Context, dek []byte) (wrapped []byte, err error)
	// UnwrapDEK recovers a DEK from its wrapped form.
	UnwrapDEK(ctx context.Context, wrapped []byte) ([]byte, error)
	// KDF derives length bytes of key material from ikm and salt
	// (e.g. Argon2id); parameters are owned by the implementation.
	KDF(ctx context.Context, salt, ikm []byte, length int) ([]byte, error)
}

// Generator produces a fresh secret value as a locked Buffer for
// hub.Rotate. Implementations must place material into locked RAM, e.g.
// via NewBuffer, and wipe whatever source slice they were given.
type Generator func(ctx context.Context) (*Buffer, error)
