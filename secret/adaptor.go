package secret

import "context"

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
