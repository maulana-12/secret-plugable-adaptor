// Package envelope implements the ciphertext-only spa1 wire format used by
// the Hub to seal secrets before backend storage and open them inside locked
// RAM. Backends only ever transport opaque spa1 blobs.
package envelope

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

const (
	// FormatMagic identifies the envelope wire format.
	FormatMagic = "spa1"

	// FormatVersion is the current wire format version.
	FormatVersion = "1"

	// DefaultMaxPayloadSize is the default 1 MiB ceiling for secret payloads.
	DefaultMaxPayloadSize = 1 << 20

	fieldSeparator = "|"
	fieldCount     = 7
)

// Sentinel errors returned by envelope parsing, sealing, opening, and rewrapping.
var (
	// ErrInvalidEnvelope is returned when an envelope blob is malformed or truncated.
	ErrInvalidEnvelope = errors.New("envelope: invalid spa1 format")

	// ErrUnsupportedVersion is returned when an envelope uses an unknown format version.
	ErrUnsupportedVersion = errors.New("envelope: unsupported format version")

	// ErrInvalidKeyID is returned when keyid is empty or contains delimiter/control characters.
	ErrInvalidKeyID = errors.New("envelope: invalid key id")

	// ErrInvalidSecretKey is returned when the canonical secret key (AAD) is empty.
	ErrInvalidSecretKey = errors.New("envelope: invalid secret key")

	// ErrPayloadTooLarge is returned when plaintext or ciphertext exceeds the configured cap.
	ErrPayloadTooLarge = errors.New("envelope: payload too large")

	// ErrKeyNotFound is returned when a KeyResolver cannot locate the envelope key for keyid.
	ErrKeyNotFound = errors.New("envelope: key not found")

	// ErrAADVerifyFailed is returned when AEAD authentication fails (wrong key, tampered blob,
	// or ciphertext transplanted across different secret keys).
	ErrAADVerifyFailed = errors.New("envelope: AAD verification failed")
)

// KeyResolver looks up a master key in locked RAM by key ID.
// Callers retain ownership of the returned *locked.Buffer unless documented otherwise.
type KeyResolver func(keyID string) (*locked.Buffer, error)

// DEKUnwrapper unwraps a provider-wrapped DEK into a 32-byte locked Buffer.
// OpenWithDEK destroys the returned DEK buffer once decryption completes.
type DEKUnwrapper func(keyID string, wrappedDEK []byte) (*locked.Buffer, error)

// Header carries parsed metadata from an spa1 envelope without decrypting the payload.
type Header struct {
	Format        string
	Version       string
	KeyID         string
	WrappedDEK    []byte
	CiphertextLen int
}

// IsWrappedDEK reports whether the envelope uses a provider-wrapped DEK instead of HKDF derivation.
func (h Header) IsWrappedDEK() bool {
	return len(h.WrappedDEK) > 0
}

// Option customizes envelope sealing, opening, or rewrapping limits.
type Option func(*config) error

type config struct {
	maxPayload int
}

func defaultConfig() config {
	return config{maxPayload: DefaultMaxPayloadSize}
}

func applyOptions(opts []Option) (config, error) {
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return config{}, err
		}
	}
	if cfg.maxPayload <= 0 {
		return config{}, fmt.Errorf("%w: max payload size must be > 0, got %d", ErrInvalidEnvelope, cfg.maxPayload)
	}
	return cfg, nil
}

// WithMaxPayloadSize overrides the maximum allowed payload size in bytes (default 1 MiB).
func WithMaxPayloadSize(maxBytes int) Option {
	return func(c *config) error {
		if maxBytes <= 0 {
			return fmt.Errorf("%w: max payload size must be > 0, got %d", ErrInvalidEnvelope, maxBytes)
		}
		c.maxPayload = maxBytes
		return nil
	}
}

// IsEnvelope reports whether blob starts with the "spa1|" wire header prefix.
func IsEnvelope(blob []byte) bool {
	return bytes.HasPrefix(blob, []byte(FormatMagic+fieldSeparator))
}

// CanonicalKey normalizes a secret key (Ref.Key) used as canonical AAD.
// Per DEC-20261216-132500, AAD binds strictly to the logical key (not adaptor
// or version) so zero-plaintext relay across backends succeeds while
// cross-key transplants fail closed.
func CanonicalKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return "", ErrInvalidSecretKey
	}
	return trimmed, nil
}

func validateKeyID(keyID string) (string, error) {
	trimmed := strings.TrimSpace(keyID)
	if trimmed == "" || trimmed != keyID {
		return "", ErrInvalidKeyID
	}
	if strings.ContainsAny(trimmed, "|\r\n\x00") {
		return "", ErrInvalidKeyID
	}
	return trimmed, nil
}

type parsedEnvelope struct {
	header     Header
	nonce      []byte
	ciphertext []byte
	tag        []byte
}

func parseEnvelope(blob []byte, maxPayload int) (parsedEnvelope, error) {
	if len(blob) == 0 {
		return parsedEnvelope{}, fmt.Errorf("%w: empty blob", ErrInvalidEnvelope)
	}
	parts := strings.Split(string(blob), fieldSeparator)
	if len(parts) != fieldCount {
		return parsedEnvelope{}, fmt.Errorf("%w: expected %d fields, got %d", ErrInvalidEnvelope, fieldCount, len(parts))
	}
	if parts[0] != FormatMagic {
		return parsedEnvelope{}, fmt.Errorf("%w: unexpected magic %q", ErrInvalidEnvelope, parts[0])
	}
	if parts[1] != FormatVersion {
		return parsedEnvelope{}, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedVersion, parts[1], FormatVersion)
	}
	keyID, err := validateKeyID(parts[2])
	if err != nil {
		return parsedEnvelope{}, err
	}

	var wrappedDEK []byte
	if parts[3] != "" {
		wrappedDEK, err = base64.RawURLEncoding.DecodeString(parts[3])
		if err != nil {
			return parsedEnvelope{}, fmt.Errorf("%w: decode dekwrap: %w", ErrInvalidEnvelope, err)
		}
	}

	nonce, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return parsedEnvelope{}, fmt.Errorf("%w: decode nonce: %w", ErrInvalidEnvelope, err)
	}
	if len(nonce) != locked.EnclaveNonceSize {
		return parsedEnvelope{}, fmt.Errorf("%w: nonce length %d, want %d", ErrInvalidEnvelope, len(nonce), locked.EnclaveNonceSize)
	}

	ct, err := base64.RawURLEncoding.DecodeString(parts[5])
	if err != nil {
		return parsedEnvelope{}, fmt.Errorf("%w: decode ciphertext: %w", ErrInvalidEnvelope, err)
	}
	if len(ct) > maxPayload {
		return parsedEnvelope{}, fmt.Errorf("%w: %d bytes exceeds cap %d", ErrPayloadTooLarge, len(ct), maxPayload)
	}

	tag, err := base64.RawURLEncoding.DecodeString(parts[6])
	if err != nil {
		return parsedEnvelope{}, fmt.Errorf("%w: decode tag: %w", ErrInvalidEnvelope, err)
	}
	if len(tag) != locked.EnclaveTagSize {
		return parsedEnvelope{}, fmt.Errorf("%w: tag length %d, want %d", ErrInvalidEnvelope, len(tag), locked.EnclaveTagSize)
	}

	return parsedEnvelope{
		header: Header{
			Format:        FormatMagic,
			Version:       FormatVersion,
			KeyID:         keyID,
			WrappedDEK:    wrappedDEK,
			CiphertextLen: len(ct),
		},
		nonce:      nonce,
		ciphertext: ct,
		tag:        tag,
	}, nil
}

// ParseHeader parses and validates the spa1 envelope header without decrypting
// the ciphertext or requiring key material.
func ParseHeader(blob []byte, opts ...Option) (Header, error) {
	cfg, err := applyOptions(opts)
	if err != nil {
		return Header{}, err
	}
	parsed, err := parseEnvelope(blob, cfg.maxPayload)
	if err != nil {
		return Header{}, err
	}
	return parsed.header, nil
}

// deriveHKDFEnclave derives a 32-byte per-key DEK from masterKey using stdlib
// crypto/hkdf (HKDF-SHA256) and loads it into a locked Enclave, wiping the
// derived key slice immediately.
func deriveHKDFEnclave(masterKey *locked.Buffer, keyID, canonicalKey string) (*locked.Enclave, error) {
	if masterKey == nil || masterKey.IsDestroyed() {
		return nil, locked.ErrBufferDestroyed
	}
	if masterKey.Len() == 0 {
		return nil, fmt.Errorf("%w: empty master key", ErrInvalidSecretKey)
	}

	var enc *locked.Enclave
	err := masterKey.Reveal(func(masterRaw []byte) error {
		salt := []byte(FormatMagic + ":" + keyID)
		info := "secret-plugable-adaptor:v1:dek:" + canonicalKey
		dek, err := hkdf.Key(sha256.New, masterRaw, salt, info, locked.EnclaveKeySize)
		if err != nil {
			return fmt.Errorf("envelope: hkdf derive: %w", err)
		}
		// locked.NewEnclave copies dek into locked RAM and wipes dek unconditionally.
		e, err := locked.NewEnclave(dek)
		if err != nil {
			return err
		}
		enc = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return enc, nil
}

// enclaveFromDEKBuffer constructs a locked Enclave from a 32-byte locked DEK buffer
// without leaving key material on the Go heap.
func enclaveFromDEKBuffer(dek *locked.Buffer) (*locked.Enclave, error) {
	if dek == nil || dek.IsDestroyed() {
		return nil, locked.ErrBufferDestroyed
	}
	if dek.Len() != locked.EnclaveKeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", locked.ErrInvalidKeySize, dek.Len(), locked.EnclaveKeySize)
	}

	var enc *locked.Enclave
	err := dek.Reveal(func(dekRaw []byte) error {
		tmp := make([]byte, len(dekRaw))
		copy(tmp, dekRaw)
		// locked.NewEnclave wipes tmp unconditionally before returning.
		e, err := locked.NewEnclave(tmp)
		if err != nil {
			return err
		}
		enc = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return enc, nil
}

func formatSealedBuffer(sealed *locked.Buffer, keyID string, wrappedDEK []byte) ([]byte, error) {
	var encoded string
	err := sealed.Reveal(func(raw []byte) error {
		minLen := locked.EnclaveNonceSize + locked.EnclaveTagSize
		if len(raw) < minLen {
			return fmt.Errorf("%w: sealed buffer too short (%d bytes)", ErrInvalidEnvelope, len(raw))
		}
		nonce := raw[:locked.EnclaveNonceSize]
		ct := raw[locked.EnclaveNonceSize : len(raw)-locked.EnclaveTagSize]
		tag := raw[len(raw)-locked.EnclaveTagSize:]

		var wrappedB64 string
		if len(wrappedDEK) > 0 {
			wrappedB64 = base64.RawURLEncoding.EncodeToString(wrappedDEK)
		}

		encoded = strings.Join([]string{
			FormatMagic,
			FormatVersion,
			keyID,
			wrappedB64,
			base64.RawURLEncoding.EncodeToString(nonce),
			base64.RawURLEncoding.EncodeToString(ct),
			base64.RawURLEncoding.EncodeToString(tag),
		}, fieldSeparator)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return []byte(encoded), nil
}

// Seal encrypts plain (in locked RAM) into an spa1 envelope using HKDF-SHA256
// per-key DEK derivation from masterKey and AAD bound to canonicalKey.
func Seal(plain *locked.Buffer, canonicalKey, keyID string, masterKey *locked.Buffer, opts ...Option) ([]byte, error) {
	cfg, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, locked.ErrBufferDestroyed
	}
	if plain.Len() > cfg.maxPayload {
		return nil, fmt.Errorf("%w: %d bytes exceeds cap %d", ErrPayloadTooLarge, plain.Len(), cfg.maxPayload)
	}
	canonKey, err := CanonicalKey(canonicalKey)
	if err != nil {
		return nil, err
	}
	validKeyID, err := validateKeyID(keyID)
	if err != nil {
		return nil, err
	}

	enc, err := deriveHKDFEnclave(masterKey, validKeyID, canonKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = enc.Close() }()

	sealedBuf, err := enc.Seal(plain, []byte(canonKey))
	if err != nil {
		return nil, err
	}
	defer func() { _ = sealedBuf.Destroy() }()

	return formatSealedBuffer(sealedBuf, validKeyID, nil)
}

// SealWithDEK encrypts plain (in locked RAM) into an spa1 envelope using a
// caller-supplied 32-byte DEK (in locked RAM) and its provider-wrapped DEK bytes.
func SealWithDEK(plain *locked.Buffer, canonicalKey, keyID string, dek *locked.Buffer, wrappedDEK []byte, opts ...Option) ([]byte, error) {
	cfg, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, locked.ErrBufferDestroyed
	}
	if plain.Len() > cfg.maxPayload {
		return nil, fmt.Errorf("%w: %d bytes exceeds cap %d", ErrPayloadTooLarge, plain.Len(), cfg.maxPayload)
	}
	if len(wrappedDEK) == 0 {
		return nil, fmt.Errorf("%w: wrappedDEK cannot be empty in provider mode", ErrInvalidEnvelope)
	}
	canonKey, err := CanonicalKey(canonicalKey)
	if err != nil {
		return nil, err
	}
	validKeyID, err := validateKeyID(keyID)
	if err != nil {
		return nil, err
	}

	enc, err := enclaveFromDEKBuffer(dek)
	if err != nil {
		return nil, err
	}
	defer func() { _ = enc.Close() }()

	sealedBuf, err := enc.Seal(plain, []byte(canonKey))
	if err != nil {
		return nil, err
	}
	defer func() { _ = sealedBuf.Destroy() }()

	return formatSealedBuffer(sealedBuf, validKeyID, wrappedDEK)
}

func openParsed(parsed parsedEnvelope, canonKey string, enc *locked.Enclave) (*locked.Buffer, error) {
	totalLen := len(parsed.nonce) + len(parsed.ciphertext) + len(parsed.tag)
	sealedBuf, err := locked.New(totalLen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sealedBuf.Destroy() }()

	if err := sealedBuf.Reveal(func(raw []byte) error {
		copy(raw[:locked.EnclaveNonceSize], parsed.nonce)
		copy(raw[locked.EnclaveNonceSize:locked.EnclaveNonceSize+len(parsed.ciphertext)], parsed.ciphertext)
		copy(raw[locked.EnclaveNonceSize+len(parsed.ciphertext):], parsed.tag)
		return nil
	}); err != nil {
		return nil, err
	}

	plainBuf, err := enc.Open(sealedBuf, []byte(canonKey))
	if err != nil {
		if errors.Is(err, locked.ErrAuthFailed) {
			return nil, fmt.Errorf("%w: %w", ErrAADVerifyFailed, err)
		}
		return nil, err
	}
	return plainBuf, nil
}

// Open parses an spa1 envelope, resolves the master key for Header.KeyID, derives
// the per-key DEK via HKDF-SHA256, verifies AAD == canonicalKey, and returns
// the decrypted plaintext exclusively in a new locked Buffer.
func Open(blob []byte, canonicalKey string, resolveKey KeyResolver, opts ...Option) (*locked.Buffer, error) {
	cfg, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	canonKey, err := CanonicalKey(canonicalKey)
	if err != nil {
		return nil, err
	}
	parsed, err := parseEnvelope(blob, cfg.maxPayload)
	if err != nil {
		return nil, err
	}
	if parsed.header.IsWrappedDEK() {
		return nil, fmt.Errorf("%w: envelope carries wrapped DEK; use OpenWithDEK", ErrInvalidEnvelope)
	}
	if resolveKey == nil {
		return nil, fmt.Errorf("%w: nil key resolver for %q", ErrKeyNotFound, parsed.header.KeyID)
	}

	masterKey, err := resolveKey(parsed.header.KeyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	}
	if masterKey == nil {
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, parsed.header.KeyID)
	}

	enc, err := deriveHKDFEnclave(masterKey, parsed.header.KeyID, canonKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = enc.Close() }()

	return openParsed(parsed, canonKey, enc)
}

// OpenWithDEK parses a provider-mode spa1 envelope, unwraps its DEK into locked
// RAM via unwrap, verifies AAD == canonicalKey, and returns the plaintext in a
// new locked Buffer while destroying the unwrapped DEK immediately.
func OpenWithDEK(blob []byte, canonicalKey string, unwrap DEKUnwrapper, opts ...Option) (*locked.Buffer, error) {
	cfg, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	canonKey, err := CanonicalKey(canonicalKey)
	if err != nil {
		return nil, err
	}
	parsed, err := parseEnvelope(blob, cfg.maxPayload)
	if err != nil {
		return nil, err
	}
	if !parsed.header.IsWrappedDEK() {
		return nil, fmt.Errorf("%w: envelope has empty dekwrap; use Open", ErrInvalidEnvelope)
	}
	if unwrap == nil {
		return nil, fmt.Errorf("%w: nil DEK unwrapper for %q", ErrKeyNotFound, parsed.header.KeyID)
	}

	dekBuf, err := unwrap(parsed.header.KeyID, parsed.header.WrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	}
	if dekBuf == nil {
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, parsed.header.KeyID)
	}
	defer func() { _ = dekBuf.Destroy() }()

	enc, err := enclaveFromDEKBuffer(dekBuf)
	if err != nil {
		return nil, err
	}
	defer func() { _ = enc.Close() }()

	return openParsed(parsed, canonKey, enc)
}

// Rewrap re-encrypts an existing HKDF-mode spa1 envelope from its current key ID
// to newKeyID + newMasterKey inside locked RAM without touching any backend.
// The intermediate locked plaintext buffer is wiped unconditionally before return.
func Rewrap(blob []byte, canonicalKey string, resolveOld KeyResolver, newKeyID string, newMasterKey *locked.Buffer, opts ...Option) ([]byte, error) {
	plainBuf, err := Open(blob, canonicalKey, resolveOld, opts...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = plainBuf.Destroy() }()

	return Seal(plainBuf, canonicalKey, newKeyID, newMasterKey, opts...)
}

// RewrapWithDEK re-encrypts a provider-mode spa1 envelope under a fresh DEK and
// wrappedDEK inside locked RAM, wiping the intermediate plaintext buffer on return.
func RewrapWithDEK(blob []byte, canonicalKey string, unwrapOld DEKUnwrapper, newKeyID string, newDEK *locked.Buffer, newWrappedDEK []byte, opts ...Option) ([]byte, error) {
	plainBuf, err := OpenWithDEK(blob, canonicalKey, unwrapOld, opts...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = plainBuf.Destroy() }()

	return SealWithDEK(plainBuf, canonicalKey, newKeyID, newDEK, newWrappedDEK, opts...)
}
