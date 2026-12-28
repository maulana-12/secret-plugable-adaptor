package secret

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// defaultGeneratedEntropyBytes is the entropy size (32 bytes = 256 bits)
// produced by DefaultGenerator before base64url encoding.
const defaultGeneratedEntropyBytes = 32

// validateSecretSpec validates a module adaptor's declared SecretSpec.
// Zero values are rejected when a spec is required by RegisterOp.
func validateSecretSpec(spec SecretSpec) error {
	if spec.isZero() {
		return fmt.Errorf("%w: empty secret spec", ErrInvalidSecretSpec)
	}
	if spec.EntropyBits <= 0 {
		return fmt.Errorf("%w: EntropyBits must be > 0, got %d", ErrInvalidSecretSpec, spec.EntropyBits)
	}
	if spec.EntropyBits%8 != 0 {
		return fmt.Errorf("%w: EntropyBits must be a multiple of 8, got %d", ErrInvalidSecretSpec, spec.EntropyBits)
	}
	switch spec.Format {
	case SecretFormatRaw, SecretFormatHex, SecretFormatBase64URL:
		return nil
	default:
		return fmt.Errorf("%w: unsupported format %q", ErrInvalidSecretSpec, spec.Format)
	}
}

// secretEncodedLen returns the stored byte length for a spec's entropy.
func secretEncodedLen(bits int, format SecretFormat) int64 {
	rawBytes := int64(bits) / 8
	switch format {
	case SecretFormatHex:
		return rawBytes * 2
	case SecretFormatBase64URL:
		return (rawBytes*4 + 2) / 3
	default:
		return rawBytes
	}
}

// generatorForSpec builds a validated Generator that reads the spec's entropy
// from crypto/rand, encodes it in the requested format, places the result in
// locked RAM, and wipes temporary heap slices.
func generatorForSpec(spec SecretSpec) Generator {
	entropyBytes := spec.EntropyBits / 8
	format := spec.Format
	return func(ctx context.Context) (*Buffer, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw := make([]byte, entropyBytes)
		defer clear(raw)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("secret: generator rand.Read: %w", err)
		}

		switch format {
		case SecretFormatRaw:
			return NewBuffer(raw)
		case SecretFormatHex:
			encoded := make([]byte, hex.EncodedLen(len(raw)))
			defer clear(encoded)
			hex.Encode(encoded, raw)
			return NewBuffer(encoded)
		case SecretFormatBase64URL:
			encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
			defer clear(encoded)
			base64.RawURLEncoding.Encode(encoded, raw)
			return NewBuffer(encoded)
		default:
			return nil, fmt.Errorf("%w: unsupported format %q", ErrInvalidSecretSpec, format)
		}
	}
}

// GeneratorForSpec returns a Generator producing entropy matching spec.
func GeneratorForSpec(spec SecretSpec) (Generator, error) {
	if err := validateSecretSpec(spec); err != nil {
		return nil, err
	}
	return generatorForSpec(spec), nil
}

// DefaultGenerator returns a Generator that reads 32 cryptographically random
// bytes from crypto/rand, encodes them as unpadded base64url, copies the
// secret into a locked Buffer, and wipes temporary heap slices before return.
func DefaultGenerator() Generator {
	return generatorForSpec(SecretSpec{
		EntropyBits: defaultGeneratedEntropyBytes * 8,
		Format:      SecretFormatBase64URL,
	})
}

type writeTarget struct {
	name    string
	adaptor Adaptor
}

// resolveTargetNames resolves deduplicated vault adaptor target names.
// When targets is empty, it falls back to ref.Adaptor or the Hub default.
func (h *Hub) resolveTargetNames(ref Ref, targets []string) ([]string, error) {
	var names []string
	if len(targets) == 0 {
		name := ref.Adaptor
		if name == "" {
			name = h.reg.Default()
			if name == "" {
				return nil, ErrNoDefaultAdaptor
			}
		}
		names = []string{name}
	} else {
		seen := make(map[string]struct{}, len(targets))
		for _, rawName := range targets {
			name := strings.TrimSpace(rawName)
			if name == "" {
				return nil, ErrAdaptorNotFound
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return names, nil
}

func (h *Hub) resolveWriteTargets(ref Ref, targets []string) ([]writeTarget, error) {
	names, err := h.resolveTargetNames(ref, targets)
	if err != nil {
		return nil, err
	}
	resolved := make([]writeTarget, 0, len(names))
	for _, name := range names {
		a, err := h.reg.resolve(Ref{Adaptor: name, Key: ref.Key})
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, writeTarget{
			name:    name,
			adaptor: a,
		})
	}
	return resolved, nil
}

// hasExistingSecret reports whether targetRef already exists in adaptor.
// Only ErrSecretNotFound (or an empty VersionStore list with nil error)
// returns (false, nil); all other errors fail closed so operational
// failures never misroute Rotate to Put.
func (h *Hub) hasExistingSecret(ctx context.Context, targetRef Ref, name string, adaptor Adaptor) (bool, error) {
	lookupRef := Ref{Adaptor: name, Key: targetRef.Key}
	if cs, ok := h.reg.capabilitiesFor(name); ok && cs.versionStore != nil {
		infos, err := cs.versionStore.ListVersions(ctx, lookupRef)
		if err != nil {
			if errors.Is(err, ErrSecretNotFound) {
				return false, nil
			}
			return false, fmt.Errorf("secret: %s: list versions: %w", formatRef(lookupRef), err)
		}
		return len(infos) > 0, nil
	}
	_, err := adaptor.Get(ctx, lookupRef)
	if err != nil {
		if errors.Is(err, ErrSecretNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(lookupRef), name, err)
	}
	return true, nil
}

// writeSealed chooses Put for initial creation or Rotate for replacing an
// existing secret version. The Hub always owns generation and sealing.
func (h *Hub) writeSealed(ctx context.Context, targetRef Ref, name string, adaptor Adaptor, putBuf *Buffer, isInitial bool) (string, error) {
	if isInitial {
		if err := adaptor.Put(ctx, targetRef, putBuf); err != nil {
			return "", fmt.Errorf("secret: %s: adaptor %q Put: %w", formatRef(targetRef), name, err)
		}
		newVersion := targetRef.Version
		if cs, ok := h.reg.capabilitiesFor(name); ok && cs.versionStore != nil {
			if infos, verr := cs.versionStore.ListVersions(ctx, Ref{Adaptor: name, Key: targetRef.Key}); verr == nil && len(infos) > 0 {
				newVersion = infos[len(infos)-1].ID
			}
		}
		return newVersion, nil
	}
	newVersion, err := adaptor.Rotate(ctx, targetRef, putBuf)
	if err != nil {
		return "", fmt.Errorf("secret: %s: adaptor %q Rotate: %w", formatRef(targetRef), name, err)
	}
	if newVersion == "" {
		newVersion = targetRef.Version
	}
	return newVersion, nil
}

// sealNewPlaintext seals a locked plaintext Buffer under the active primary
// key (the keyring once initialized by Rewrap, otherwise KeyProvider) with
// canonical AAD = ref.Key, returning the spa1 ciphertext blob and keyID.
func (h *Hub) sealNewPlaintext(plain *Buffer, ref Ref) ([]byte, string, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, "", ErrBufferDestroyed
	}
	var keyID string
	var masterLocked *locked.Buffer

	h.mu.RLock()
	ring := h.ring
	h.mu.RUnlock()
	if ring != nil {
		var err error
		keyID, masterLocked, err = ring.primaryClone()
		if err != nil {
			return nil, "", fmt.Errorf("%w: keyring primary: %w", ErrKeyNotFound, err)
		}
		defer func() { _ = masterLocked.Destroy() }()
	} else {
		p := h.cfg.keyProvider
		if p == nil {
			return nil, "", fmt.Errorf("%w: no key provider configured", ErrKeyNotFound)
		}
		keyID = p.KeyID()
		masterBuf, err := p.Load(context.Background())
		if err != nil {
			return nil, "", fmt.Errorf("%w: provider %q: %w", ErrKeyNotFound, keyID, err)
		}
		if masterBuf == nil {
			return nil, "", fmt.Errorf("%w: provider %q returned nil buffer", ErrKeyNotFound, keyID)
		}
		defer func() { _ = masterBuf.Destroy() }()
		masterLocked = masterBuf.unwrapLocked()
		if masterLocked == nil {
			return nil, "", ErrBufferDestroyed
		}
	}

	plainLocked := plain.unwrapLocked()
	if plainLocked == nil {
		return nil, "", ErrBufferDestroyed
	}

	blob, err := envelope.Seal(
		plainLocked,
		ref.Key,
		keyID,
		masterLocked,
		envelope.WithMaxPayloadSize(h.cfg.maxPayload),
	)
	if err != nil {
		return nil, "", fmt.Errorf("secret: %s: seal: %w", formatRef(ref), err)
	}
	return blob, keyID, nil
}

// RotateFor generates a fresh secret matching the SecretSpec declared by
// the named module adaptor, seals it into an spa1 envelope bound to that
// module's exclusive Ref.Key, writes it via Put (initial) or Rotate
// (replacement), updates the ciphertext cache, emits EventRotatePush, and
// enforces the module's LifecyclePolicy retention rules. Targets owned by
// a different registered module fail closed with ErrDuplicateModuleRef.
func (h *Hub) RotateFor(ctx context.Context, opName string, targets ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}
	entry, err := h.reg.resolveOp(opName)
	if err != nil {
		return err
	}
	if required := secretEncodedLen(entry.spec.EntropyBits, entry.spec.Format); required > int64(h.cfg.maxPayload) {
		return fmt.Errorf("secret: %s: %w: declared secret requires %d bytes > max %d", formatRef(entry.ref), ErrPayloadTooLarge, required, h.cfg.maxPayload)
	}
	return h.rotate(ctx, entry.ref, generatorForSpec(entry.spec), nil, entry.name, targets...)
}

// Rotate generates a fresh secret value inside locked RAM via gen
// (defaulting to DefaultGenerator when nil), seals it into an spa1
// envelope bound to ref.Key, writes to every target adaptor (Put for
// initial creation, Rotate for replacement), updates the ciphertext
// cache, emits metadata-only EventRotatePush notifications, and enforces
// any registered module LifecyclePolicy for ref. Targets owned by a
// registered module fail closed with ErrDuplicateModuleRef (use RotateFor
// so the module's SecretSpec is always enforced).
func (h *Hub) Rotate(ctx context.Context, ref Ref, gen Generator, targets ...string) error {
	return h.rotate(ctx, ref, gen, nil, "", targets...)
}

// RotateNotify is the Hub's cron/in-process lifecycle trigger. It is not
// a notification broadcaster to BE: it checks every registered module
// adaptor with TTL > 0 against its vault VersionStore, rotates expired
// secrets (or initializes absent ones via Put only on ErrSecretNotFound or
// an empty list) using Hub-owned generation and sealing matching the
// module's SecretSpec, and enforces MaxKeep / GraceTTL pruning.
func (h *Hub) RotateNotify(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}

	entries := h.reg.listOps()
	now := time.Now()
	var errs []error

	for _, entry := range entries {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if entry.lifecycle.TTL == 0 {
			continue
		}

		adaptor, err := h.reg.resolve(entry.ref)
		if err != nil {
			errs = append(errs, fmt.Errorf("secret: op %q: %w", entry.name, err))
			continue
		}
		name := adaptor.Name()
		targetRef := Ref{Adaptor: name, Key: entry.ref.Key}

		cs, ok := h.reg.capabilitiesFor(name)
		if !ok || cs.versionStore == nil {
			err := fmt.Errorf("secret: op %q (%s): %w", entry.name, formatRef(targetRef), ErrVersionStoreNotSupported)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, "", AuditOutcomeFailure, err))
			errs = append(errs, err)
			continue
		}

		infos, listErr := cs.versionStore.ListVersions(ctx, targetRef)
		if listErr != nil && !errors.Is(listErr, ErrSecretNotFound) {
			err := fmt.Errorf("secret: op %q (%s): list versions: %w", entry.name, formatRef(targetRef), listErr)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, "", AuditOutcomeFailure, err))
			errs = append(errs, err)
			continue
		}
		if errors.Is(listErr, ErrSecretNotFound) || len(infos) == 0 {
			if required := secretEncodedLen(entry.spec.EntropyBits, entry.spec.Format); required > int64(h.cfg.maxPayload) {
				errs = append(errs, fmt.Errorf("secret: op %q (%s): %w: declared secret requires %d bytes > max %d", entry.name, formatRef(targetRef), ErrPayloadTooLarge, required, h.cfg.maxPayload))
				continue
			}
			isInitial := true
			if err := h.rotate(ctx, targetRef, generatorForSpec(entry.spec), &isInitial, entry.name, name); err != nil {
				errs = append(errs, err)
			}
			continue
		}

		if err := validateVersionOrder(infos); err != nil {
			err = fmt.Errorf("secret: op %q (%s): %w", entry.name, formatRef(targetRef), err)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, "", AuditOutcomeFailure, err))
			errs = append(errs, err)
			continue
		}

		latest := infos[len(infos)-1]
		if latest.CreatedAt.IsZero() {
			err := fmt.Errorf("secret: op %q (%s): %w (version %q)", entry.name, formatRef(targetRef), ErrUnknownVersionAge, latest.ID)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, "", AuditOutcomeFailure, err))
			errs = append(errs, err)
			continue
		}

		if now.Sub(latest.CreatedAt) > entry.lifecycle.TTL {
			if required := secretEncodedLen(entry.spec.EntropyBits, entry.spec.Format); required > int64(h.cfg.maxPayload) {
				errs = append(errs, fmt.Errorf("secret: op %q (%s): %w: declared secret requires %d bytes > max %d", entry.name, formatRef(targetRef), ErrPayloadTooLarge, required, h.cfg.maxPayload))
				continue
			}
			isInitial := false
			if err := h.rotate(ctx, targetRef, generatorForSpec(entry.spec), &isInitial, entry.name, name); err != nil {
				errs = append(errs, err)
			}
			continue
		}

		if err := h.enforceRetention(ctx, targetRef, name); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func (h *Hub) rotate(ctx context.Context, ref Ref, gen Generator, forceInitial *bool, ownerOpName string, targets ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}
	canonKey, err := envelope.CanonicalKey(ref.Key)
	if err != nil {
		return fmt.Errorf("secret: rotate requires a valid ref.Key: %w", err)
	}
	ref.Key = canonKey

	writeTargets, err := h.resolveWriteTargets(ref, targets)
	if err != nil {
		return err
	}
	// Enforce exclusive module Ref ownership and SecretSpec across targets.
	for _, wt := range writeTargets {
		if owner, owned := h.reg.resolveOpByRef(Ref{Adaptor: wt.name, Key: canonKey}); owned && owner.name != ownerOpName {
			return fmt.Errorf("%w: target %s is owned by module %q (use RotateFor)", ErrDuplicateModuleRef, formatRef(Ref{Adaptor: wt.name, Key: canonKey}), owner.name)
		}
	}

	if gen == nil {
		gen = DefaultGenerator()
	}
	plain, err := gen(ctx)
	if err != nil {
		return fmt.Errorf("secret: %s: generate: %w", formatRef(ref), err)
	}
	if plain == nil || plain.IsDestroyed() {
		return fmt.Errorf("secret: %s: generator returned destroyed buffer: %w", formatRef(ref), ErrBufferDestroyed)
	}
	defer func() { _ = plain.Destroy() }()

	if plain.Len() > h.cfg.maxPayload {
		return fmt.Errorf("secret: %s: %w (%d > %d)", formatRef(ref), ErrPayloadTooLarge, plain.Len(), h.cfg.maxPayload)
	}

	sealedBlob, sealedKeyID, err := h.sealNewPlaintext(plain, ref)
	if err != nil {
		return err
	}

	var putErrs []error
	for _, wt := range writeTargets {
		targetRef := Ref{
			Adaptor: wt.name,
			Key:     canonKey,
			Version: ref.Version,
		}

		var isInitial bool
		if forceInitial != nil {
			isInitial = *forceInitial
		} else {
			exists, existErr := h.hasExistingSecret(ctx, targetRef, wt.name, wt.adaptor)
			if existErr != nil {
				putErrs = append(putErrs, existErr)
				h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, sealedKeyID, AuditOutcomeFailure, existErr))
				continue
			}
			isInitial = !exists
		}

		putBuf, err := NewBuffer(append([]byte(nil), sealedBlob...))
		if err != nil {
			putErrs = append(putErrs, fmt.Errorf("secret: %s: lock outbound: %w", formatRef(targetRef), err))
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, sealedKeyID, AuditOutcomeFailure, err))
			continue
		}

		oldEntry, _ := h.cache.get(targetRef)
		newVersion, writeErr := h.writeSealed(ctx, targetRef, wt.name, wt.adaptor, putBuf, isInitial)
		_ = putBuf.Destroy()
		if writeErr != nil {
			putErrs = append(putErrs, writeErr)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, sealedKeyID, AuditOutcomeFailure, writeErr))
			continue
		}

		if err := h.cache.replace(targetRef, newVersion, sealedKeyID, sealedBlob); err != nil {
			putErrs = append(putErrs, fmt.Errorf("secret: %s: cache update: %w", formatRef(targetRef), err))
			h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, targetRef, sealedKeyID, AuditOutcomeFailure, err))
			continue
		}
		h.trackRef(wt.name, targetRef.Key)

		h.RecordAudit(ctx, NewAuditEvent(AuditActionRotate, Ref{Adaptor: targetRef.Adaptor, Key: targetRef.Key, Version: newVersion}, sealedKeyID, AuditOutcomeSuccess, nil))

		h.dispatchEvent(Event{
			Ref:        targetRef,
			OldVersion: oldEntry.version,
			NewVersion: newVersion,
			Reason:     EventRotatePush,
		})

		if err := h.enforceRetention(ctx, targetRef, wt.name); err != nil {
			putErrs = append(putErrs, err)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionPrune, targetRef, sealedKeyID, AuditOutcomeFailure, err))
		}
	}

	return errors.Join(putErrs...)
}

// Relay copies an opaque ciphertext envelope from one adaptor to another
// without ever opening the enclave or touching plaintext. Because spa1
// AAD binds strictly to the logical secret Key, from.Key and to.Key must
// match; cross-key transplants fail closed. Relaying into a Ref owned by
// a different registered module also fails closed with ErrDuplicateModuleRef.
// Every relay attempt is recorded on the audit trail (AuditActionRelay).
func (h *Hub) Relay(ctx context.Context, from, to Ref) (err error) {
	auditRef, auditKeyID := to, ""
	defer func() {
		h.RecordAudit(ctx, NewAuditEvent(AuditActionRelay, auditRef, auditKeyID, AuditOutcomeSuccess, err))
	}()

	if err = ctx.Err(); err != nil {
		return err
	}
	if err = h.closedErr(); err != nil {
		return err
	}

	var srcKey, dstKey string
	srcKey, err = envelope.CanonicalKey(from.Key)
	if err != nil {
		return fmt.Errorf("secret: relay source key: %w", err)
	}
	dstKey, err = envelope.CanonicalKey(to.Key)
	if err != nil {
		return fmt.Errorf("secret: relay destination key: %w", err)
	}
	if srcKey != dstKey {
		return fmt.Errorf("%w: relay cannot transplant key %q to %q", ErrAADVerifyFailed, srcKey, dstKey)
	}

	var srcAdaptor, dstAdaptor Adaptor
	srcAdaptor, err = h.reg.resolve(from)
	if err != nil {
		return err
	}
	dstAdaptor, err = h.reg.resolve(to)
	if err != nil {
		return err
	}
	dstName := dstAdaptor.Name()

	resolvedFrom := Ref{
		Adaptor: srcAdaptor.Name(),
		Key:     srcKey,
		Version: from.Version,
	}
	resolvedTo := Ref{
		Adaptor: dstName,
		Key:     dstKey,
		Version: to.Version,
	}
	auditRef = resolvedTo

	if dstOwner, dstOwned := h.reg.resolveOpByRef(Ref{Adaptor: dstName, Key: dstKey}); dstOwned {
		srcOwner, srcOwned := h.reg.resolveOpByRef(Ref{Adaptor: srcAdaptor.Name(), Key: srcKey})
		if !srcOwned || srcOwner.name != dstOwner.name {
			return fmt.Errorf("%w: relay destination %s is owned by module %q", ErrDuplicateModuleRef, formatRef(resolvedTo), dstOwner.name)
		}
	}

	// Read opaque ciphertext from cache or source backend — never open enclave.
	var blob []byte
	if entry, hit := h.cache.get(resolvedFrom); hit {
		blob = entry.ciphertext
	} else {
		blob, err = srcAdaptor.Get(ctx, resolvedFrom)
		if err != nil {
			return fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(resolvedFrom), srcAdaptor.Name(), err)
		}
	}

	if len(blob) > h.cfg.maxPayload {
		return fmt.Errorf("secret: %s: %w (%d > %d)", formatRef(resolvedFrom), ErrPayloadTooLarge, len(blob), h.cfg.maxPayload)
	}
	h.trackRef(srcAdaptor.Name(), srcKey)

	var hdr envelope.Header
	hdr, err = envelope.ParseHeader(blob, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
	if err != nil {
		return fmt.Errorf("secret: %s: %w", formatRef(resolvedFrom), translateEnvelopeError(err))
	}
	auditKeyID = hdr.KeyID

	var exists bool
	exists, err = h.hasExistingSecret(ctx, resolvedTo, dstName, dstAdaptor)
	if err != nil {
		return err
	}

	var putBuf *Buffer
	putBuf, err = NewBuffer(append([]byte(nil), blob...))
	if err != nil {
		return fmt.Errorf("secret: %s: lock relay payload: %w", formatRef(resolvedTo), err)
	}
	var newVersion string
	newVersion, err = h.writeSealed(ctx, resolvedTo, dstName, dstAdaptor, putBuf, !exists)
	_ = putBuf.Destroy()
	if err != nil {
		return err
	}

	if err = h.cache.replace(resolvedTo, newVersion, hdr.KeyID, blob); err != nil {
		return fmt.Errorf("secret: %s: cache update: %w", formatRef(resolvedTo), err)
	}
	h.trackRef(dstName, resolvedTo.Key)

	if err = h.enforceRetention(ctx, Ref{Adaptor: dstName, Key: dstKey}, dstName); err != nil {
		return err
	}
	return nil
}
