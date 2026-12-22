// Package secret defines the public contract of the Secret Plugable
// Adaptor: the Hub, adaptor capability interfaces, and core value types.
//
// The package is 100% Go standard library. Plaintext never crosses this
// API: backends only move opaque envelope ciphertext, BE communicates
// strictly through module adaptors via OpCall, and the Hub owns secret
// generation, sealing, enclave isolation, and lifecycle enforcement.
package secret

import "errors"

// Sentinel errors returned by the Hub, registry, and envelope plumbing.
// Callers should compare them with errors.Is.
//
// Sentinel ownership map (audit 2026-12-16, plan pl_891dad6b266dce469129ec6f):
//
//	secret.*             public contract: the ONLY errors callers match on.
//	envelope.*           internal codec layer; hub boundaries translate them
//	                     into the secret sentinels via translateEnvelopeError.
//	capacity.*           internal admission layer; Spot/Claim surfaces map
//	                     capacity failures onto secret.ErrCapacityExceeded.
//	locked.*             internal isolation layer; mapped by envelope/hub
//	                     (ErrAuthFailed -> ErrAADVerifyFailed, etc).
var (
	// ErrNoDefaultAdaptor is returned when a Ref does not name an adaptor
	// and no default adaptor has been registered via SetDefault.
	ErrNoDefaultAdaptor = errors.New("secret: no default adaptor")

	// ErrDuplicateAdaptor is returned when Register is called with a name
	// that is already registered.
	ErrDuplicateAdaptor = errors.New("secret: adaptor already registered")

	// ErrAdaptorNotFound is returned when a Ref names an adaptor that is
	// not registered.
	ErrAdaptorNotFound = errors.New("secret: adaptor not found")

	// ErrSecretNotFound is returned by vault Adaptor.Get and
	// VersionStore.ListVersions when a secret key does not exist yet.
	// Hub lifecycle checks distinguish ErrSecretNotFound (safe initial Put)
	// from operational errors (fail closed).
	ErrSecretNotFound = errors.New("secret: secret not found")

	// ErrOpNotFound is returned when an operation references a module name
	// that has not been registered via RegisterOp.
	ErrOpNotFound = errors.New("secret: operation not found")

	// ErrDuplicateOp is returned when RegisterOp is called with a name
	// that is already registered.
	ErrDuplicateOp = errors.New("secret: operation already registered")

	// ErrDuplicateModuleRef is returned when RegisterOp is called with a
	// Ref that is already owned by another registered module adaptor.
	// Each module owns one exclusive Ref; merging rules across modules
	// is forbidden.
	ErrDuplicateModuleRef = errors.New("secret: module ref already registered")

	// ErrBufferDestroyed is returned when a locked Buffer is used after
	// Destroy. Fail-closed: destroyed material is never resurrected.
	ErrBufferDestroyed = errors.New("secret: buffer already destroyed")

	// ErrMlockFailed is returned when mlock cannot lock a buffer region
	// (ulimit/privilege). Fail-closed: there is no heap fallback.
	ErrMlockFailed = errors.New("secret: mlock failed")

	// ErrCapacityExceeded is returned when a locked allocation would push
	// locked RAM usage past the configured ceiling.
	ErrCapacityExceeded = errors.New("secret: locked memory capacity exceeded")

	// ErrPayloadTooLarge is returned when a payload exceeds the maximum
	// envelope size.
	ErrPayloadTooLarge = errors.New("secret: payload too large")

	// ErrKeyNotFound is returned when an envelope key id cannot be
	// resolved through the configured KeyProvider or keyring.
	ErrKeyNotFound = errors.New("secret: envelope key not found")

	// ErrAADVerifyFailed is returned when envelope decryption fails AAD
	// verification, e.g. ciphertext transplanted across keys.
	ErrAADVerifyFailed = errors.New("secret: envelope AAD verification failed")

	// ErrVersionStoreNotSupported is returned when lifecycle evaluation
	// (TTL/GraceTTL/MaxKeep pruning) targets a vault adaptor that does not
	// implement the optional VersionStore capability.
	ErrVersionStoreNotSupported = errors.New("secret: adaptor does not implement VersionStore")

	// ErrInvalidVersionOrder is returned when VersionStore.ListVersions
	// reports CreatedAt timestamps that go backwards against the
	// oldest-first contract. The Hub fails closed without deleting anything.
	ErrInvalidVersionOrder = errors.New("secret: version list is not ordered oldest first")

	// ErrUnknownVersionAge is returned when TTL evaluation encounters a
	// latest version with a zero CreatedAt timestamp. The Hub fails closed
	// rather than guessing secret age.
	ErrUnknownVersionAge = errors.New("secret: latest version has unknown creation time")

	// ErrInvalidSecretSpec is returned when a module adaptor declares a
	// missing or malformed SecretSpec (or a Generator is requested for one).
	ErrInvalidSecretSpec = errors.New("secret: invalid module secret spec")

	// ErrInvalidLifecyclePolicy is returned when a module adaptor declares
	// an invalid LifecyclePolicy (e.g. MaxKeep < 1, negative TTL/GraceTTL,
	// or missing GraceTTL when MaxKeep > 1).
	ErrInvalidLifecyclePolicy = errors.New("secret: invalid module lifecycle policy")

	// ErrCallAlreadyExecuted is returned when the same OpCall instance is
	// submitted to Exec more than once. Each OpCall is single-use.
	ErrCallAlreadyExecuted = errors.New("secret: op call already executed")
)
