package secret

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// defaultGeneratedEntropyBytes is the entropy size (32 bytes = 256 bits)
// produced by DefaultGenerator before base64url encoding.
const defaultGeneratedEntropyBytes = 32

// ErrWriterNotSupported is returned when Rotate or Relay targets an adaptor
// that does not implement the optional Writer capability.
var ErrWriterNotSupported = errors.New("secret: adaptor does not implement Writer")

// validateSecretSpec validates a module adaptor's declared SecretSpec. The
// zero value means "undeclared" and is valid; any declared spec must be
// explicit and well-formed (fail-closed).
func validateSecretSpec(spec SecretSpec) error {
	if spec.isZero() {
		return nil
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

// secretEncodedLen returns the stored byte length for a spec's entropy. It is
// computed in int64 because EntropyBits fits in int and hex/base64url expand
// the raw byte count.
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

// GeneratorForSpec returns a Generator producing entropy matching spec. The
// zero spec is rejected: callers without a declared requirement should use
// DefaultGenerator or pass nil to Rotate.
func GeneratorForSpec(spec SecretSpec) (Generator, error) {
	if spec.isZero() {
		return nil, fmt.Errorf("%w: empty secret spec", ErrInvalidSecretSpec)
	}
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
	writer  Writer
}

// resolveTargetNames resolves the deduplicated adaptor target names shared
// by Rotate and Prune. When targets is empty, it falls back to ref.Adaptor
// or the Hub's configured default adaptor.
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

// resolveWriteTargets resolves the deduplicated list of Writer-capable
// adaptors for Rotate. When targets is empty, it falls back to ref.Adaptor
// or the Hub's configured default adaptor.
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
		cs, ok := h.reg.capabilitiesFor(name)
		if !ok || cs.writer == nil {
			return nil, fmt.Errorf("%w: %q", ErrWriterNotSupported, name)
		}
		resolved = append(resolved, writeTarget{
			name:    name,
			adaptor: a,
			writer:  cs.writer,
		})
	}
	return resolved, nil
}

// sealNewPlaintext seals a locked plaintext Buffer under the Hub's configured
// KeyProvider with canonical AAD = ref.Key, returning the spa1 ciphertext blob
// and keyID. The master key buffer is destroyed immediately after sealing.
func (h *Hub) sealNewPlaintext(plain *Buffer, ref Ref) ([]byte, string, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, "", ErrBufferDestroyed
	}
	p := h.cfg.keyProvider
	if p == nil {
		return nil, "", fmt.Errorf("%w: no key provider configured", ErrKeyNotFound)
	}
	keyID := p.KeyID()
	masterBuf, err := p.Load(context.Background())
	if err != nil {
		return nil, "", fmt.Errorf("%w: provider %q: %w", ErrKeyNotFound, keyID, err)
	}
	if masterBuf == nil {
		return nil, "", fmt.Errorf("%w: provider %q returned nil buffer", ErrKeyNotFound, keyID)
	}
	defer func() { _ = masterBuf.Destroy() }()

	masterLocked := masterBuf.unwrapLocked()
	if masterLocked == nil {
		return nil, "", ErrBufferDestroyed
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

// resolveModuleSecretSpec combines the SecretSpecs declared by the named
// module adaptors. Undeclared (zero) specs are skipped; when several declared
// specs are compatible the maximum entropy requirement wins, while conflicting
// formats fail closed with ErrSecretSpecConflict. The bool reports whether any
// module declared a spec.
func (h *Hub) resolveModuleSecretSpec(opNames []string) (SecretSpec, bool, error) {
	var combined SecretSpec
	declared := false
	for _, name := range opNames {
		spec, err := h.reg.opSecretSpec(name)
		if err != nil {
			return SecretSpec{}, false, err
		}
		if spec.isZero() {
			continue
		}
		if !declared {
			combined = spec
			declared = true
			continue
		}
		if spec.Format != combined.Format {
			return SecretSpec{}, false, fmt.Errorf("%w: formats %q and %q", ErrSecretSpecConflict, combined.Format, spec.Format)
		}
		if spec.EntropyBits > combined.EntropyBits {
			combined.EntropyBits = spec.EntropyBits
		}
	}
	return combined, declared, nil
}

// RotateFor generates a fresh secret matching the SecretSpec declared by the
// named module adaptor (when it implements SecretSpecProvider; otherwise the
// Hub default is used), then seals, fans out to the target Writers, updates the
// ciphertext cache, and emits metadata-only EventRotatePush notifications like
// Rotate. Unknown module names fail closed with ErrOpNotFound.
func (h *Hub) RotateFor(ctx context.Context, ref Ref, opName string, targets ...string) error {
	return h.RotateForOps(ctx, ref, []string{opName}, targets...)
}

// RotateForOps is RotateFor resolved against several module adaptors that may
// consume the same secret: compatible declared specs compose by taking the
// maximum EntropyBits, and differing formats fail closed with
// ErrSecretSpecConflict. An empty list uses the Hub default generator.
func (h *Hub) RotateForOps(ctx context.Context, ref Ref, opNames []string, targets ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}
	spec, declared, err := h.resolveModuleSecretSpec(opNames)
	if err != nil {
		return err
	}
	if !declared {
		return h.rotate(ctx, ref, nil, targets...)
	}
	if err := validateSecretSpec(spec); err != nil {
		return err
	}
	if required := secretEncodedLen(spec.EntropyBits, spec.Format); required > int64(h.cfg.maxPayload) {
		return fmt.Errorf("secret: %s: %w: declared secret requires %d bytes > max %d", formatRef(ref), ErrPayloadTooLarge, required, h.cfg.maxPayload)
	}
	return h.rotate(ctx, ref, generatorForSpec(spec), targets...)
}

// Rotate generates a fresh secret value inside locked RAM via gen (defaulting to
// DefaultGenerator when nil), seals it into an spa1 envelope bound to ref.Key
// (unless ref has explicit break-glass Plaintext policy), fans out Writer.Put
// to every target adaptor, updates the ciphertext cache, and emits metadata-only
// EventRotatePush notifications to subscribers.
func (h *Hub) Rotate(ctx context.Context, ref Ref, gen Generator, targets ...string) error {
	return h.rotate(ctx, ref, gen, targets...)
}

func (h *Hub) rotate(ctx context.Context, ref Ref, gen Generator, targets ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}
	if strings.TrimSpace(ref.Key) == "" {
		return fmt.Errorf("secret: rotate requires a non-empty ref.Key: %w", envelope.ErrInvalidSecretKey)
	}

	writeTargets, err := h.resolveWriteTargets(ref, targets)
	if err != nil {
		return err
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

	// Precompute sealed envelope if at least one target requires envelope sealing.
	needSeal := false
	for _, wt := range writeTargets {
		if !h.isPlaintextRef(wt.name, ref) {
			needSeal = true
			break
		}
	}

	var sealedBlob []byte
	var sealedKeyID string
	if needSeal {
		sealedBlob, sealedKeyID, err = h.sealNewPlaintext(plain, ref)
		if err != nil {
			return err
		}
	}

	var putErrs []error
	for _, wt := range writeTargets {
		targetRef := Ref{
			Adaptor: wt.name,
			Key:     ref.Key,
			Version: ref.Version,
		}
		breakGlass := h.isPlaintextRef(wt.name, ref)

		var outbound []byte
		var keyID string
		if breakGlass {
			if err := plain.Reveal(func(raw []byte) error {
				outbound = append([]byte(nil), raw...)
				return nil
			}); err != nil {
				putErrs = append(putErrs, fmt.Errorf("secret: %s: reveal: %w", formatRef(targetRef), err))
				continue
			}
		} else {
			outbound = sealedBlob
			keyID = sealedKeyID
		}

		putBuf, err := NewBuffer(append([]byte(nil), outbound...))
		if err != nil {
			clear(outbound)
			putErrs = append(putErrs, fmt.Errorf("secret: %s: lock outbound: %w", formatRef(targetRef), err))
			continue
		}

		oldEntry, _ := h.cache.get(targetRef)
		putErr := wt.writer.Put(ctx, targetRef, putBuf)
		_ = putBuf.Destroy()
		if breakGlass {
			clear(outbound)
		}
		if putErr != nil {
			putErrs = append(putErrs, fmt.Errorf("secret: %s: adaptor %q Put: %w", formatRef(targetRef), wt.name, putErr))
			continue
		}

		newVersion := targetRef.Version
		if cs, ok := h.reg.capabilitiesFor(wt.name); ok && cs.versioner != nil {
			if v, verr := cs.versioner.Version(ctx, targetRef); verr == nil && v != "" {
				newVersion = v
			}
		}

		if err := h.cache.replace(targetRef, newVersion, keyID, outbound, breakGlass); err != nil {
			putErrs = append(putErrs, fmt.Errorf("secret: %s: cache update: %w", formatRef(targetRef), err))
			continue
		}
		h.trackRef(wt.name, targetRef.Key)

		h.dispatchEvent(Event{
			Ref:        targetRef,
			OldVersion: oldEntry.version,
			NewVersion: newVersion,
			Reason:     EventRotatePush,
		})

		// The write is committed: enforce the configured version retention
		// on this target now. A retention failure does not undo the new
		// version; it is reported alongside any Put failures.
		if err := h.enforceRetention(ctx, targetRef, wt.name); err != nil {
			putErrs = append(putErrs, err)
		}
	}

	return errors.Join(putErrs...)
}

// Relay copies an opaque ciphertext envelope from one adaptor to another
// without ever opening the enclave or touching plaintext (DEC-20261216-132500).
// Because spa1 AAD binds strictly to the logical secret Key, from.Key and to.Key
// must match; cross-key transplants fail closed.
func (h *Hub) Relay(ctx context.Context, from, to Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.closedErr(); err != nil {
		return err
	}

	srcKey, err := envelope.CanonicalKey(from.Key)
	if err != nil {
		return fmt.Errorf("secret: relay source key: %w", err)
	}
	dstKey, err := envelope.CanonicalKey(to.Key)
	if err != nil {
		return fmt.Errorf("secret: relay destination key: %w", err)
	}
	if srcKey != dstKey {
		return fmt.Errorf("%w: relay cannot transplant key %q to %q", ErrAADVerifyFailed, srcKey, dstKey)
	}

	srcAdaptor, err := h.reg.resolve(from)
	if err != nil {
		return err
	}
	dstAdaptor, err := h.reg.resolve(to)
	if err != nil {
		return err
	}
	dstName := dstAdaptor.Name()
	cs, ok := h.reg.capabilitiesFor(dstName)
	if !ok || cs.writer == nil {
		return fmt.Errorf("%w: %q", ErrWriterNotSupported, dstName)
	}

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

	// Read opaque ciphertext from cache or source backend — never open enclave.
	var blob []byte
	if entry, hit := h.cache.get(resolvedFrom); hit {
		blob = entry.ciphertext
	} else if entry, hit := h.cache.get(from); hit {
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

	breakGlass := h.isPlaintextRef(dstName, resolvedTo)
	var keyID string
	if !breakGlass {
		hdr, err := envelope.ParseHeader(blob, envelope.WithMaxPayloadSize(h.cfg.maxPayload))
		if err != nil {
			return fmt.Errorf("secret: %s: %w", formatRef(resolvedFrom), translateEnvelopeError(err))
		}
		keyID = hdr.KeyID
	}

	putBuf, err := NewBuffer(append([]byte(nil), blob...))
	if err != nil {
		return fmt.Errorf("secret: %s: lock relay payload: %w", formatRef(resolvedTo), err)
	}
	putErr := cs.writer.Put(ctx, resolvedTo, putBuf)
	_ = putBuf.Destroy()
	if putErr != nil {
		return fmt.Errorf("secret: %s: adaptor %q Put: %w", formatRef(resolvedTo), dstName, putErr)
	}

	newVersion := resolvedTo.Version
	if cs.versioner != nil {
		if v, verr := cs.versioner.Version(ctx, resolvedTo); verr == nil && v != "" {
			newVersion = v
		}
	}

	if err := h.cache.replace(resolvedTo, newVersion, keyID, blob, breakGlass); err != nil {
		return fmt.Errorf("secret: %s: cache update: %w", formatRef(resolvedTo), err)
	}
	h.trackRef(dstName, resolvedTo.Key)

	// The copy is committed: enforce the configured version retention on
	// the destination so Relay migrations do not accumulate stale versions.
	if err := h.enforceRetention(ctx, Ref{Adaptor: dstName, Key: dstKey}, dstName); err != nil {
		return err
	}
	return nil
}

// ensure locked import remains referenced for internal enclave invariants.
var _ = (*locked.Buffer)(nil)
