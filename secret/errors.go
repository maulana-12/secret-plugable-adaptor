// Package secret defines the public contract of the Secret Plugable
// Adaptor: the Hub, adaptor capability interfaces, and core value types.
//
// The package is 100% Go standard library. Plaintext never crosses this
// API: backends only move opaque envelope ciphertext, and consumption
// happens exclusively through Hub.Execute or the built-in generic crypto
// operations.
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

	// ErrOpNotFound is returned when Execute references an operation name
	// that has not been registered via RegisterOp.
	ErrOpNotFound = errors.New("secret: operation not found")

	// ErrDuplicateOp is returned when RegisterOp is called with a name
	// that is already registered.
	ErrDuplicateOp = errors.New("secret: operation already registered")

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

	// ErrPrunerNotSupported is returned when retention enforcement targets
	// an adaptor that does not implement the optional Pruner capability.
	ErrPrunerNotSupported = errors.New("secret: adaptor does not implement Pruner")

	// ErrRetentionPolicyNotConfigured is returned when retention enforcement
	// is requested but no targeted Pruner module adaptor declares an active
	// RetentionPolicy.
	// Deletion is irreversible, so the policy must come from explicit
	// configuration, never from an ad-hoc call.
	ErrRetentionPolicyNotConfigured = errors.New("secret: max-versions retention policy not configured")

	// ErrInvalidVersionOrder is returned when Pruner.ListVersions reports
	// CreatedAt timestamps that go backwards against the oldest-first
	// contract. The Hub fails closed without deleting anything.
	ErrInvalidVersionOrder = errors.New("secret: version list is not ordered oldest first")

	// ErrInvalidSecretSpec is returned when a module adaptor declares a
	// malformed SecretSpec (or a Generator is requested for one).
	ErrInvalidSecretSpec = errors.New("secret: invalid module secret spec")

	// ErrSecretSpecConflict is returned when one rotation is resolved against
	// multiple module adaptors whose declared SecretSpecs cannot be combined
	// (different storage formats).
	ErrSecretSpecConflict = errors.New("secret: module secret specs conflict")
)
