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

	// MaxKeyIDLen bounds envelope key identifiers so header fields cannot
	// grow without bound (the blob pre-check below relies on it).
	MaxKeyIDLen = 128

	// maxEnvelopeHeaderSlack is the generous byte budget reserved for
	// header fields (magic, version, keyid, dekwrap, separators) on top of
	// the base64-encoded nonce+ciphertext+tag in the blob pre-check.
	maxEnvelopeHeaderSlack = 4096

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
	if len(trimmed) > MaxKeyIDLen {
		return "", fmt.Errorf("%w: key id %d chars exceeds cap %d", ErrInvalidKeyID, len(trimmed), MaxKeyIDLen)
	}
	if strings.ContainsAny(trimmed, "|\r\n\x00") {
		return "", ErrInvalidKeyID
	}
	return trimmed, nil
}

// maxEnvelopeBlobLen bounds the wire size of a valid envelope whose
// ciphertext payload is at most maxPayload bytes: base64url(nonce),
// base64url(ciphertext), and base64url(tag) plus a generous header slack.
func maxEnvelopeBlobLen(maxPayload int) int {
	return (maxPayload*4+2)/3 + maxEnvelopeHeaderSlack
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
	// Bound the raw blob BEFORE any allocation-heavy parsing: a valid
	// envelope cannot exceed base64(nonce+ct+tag) plus header slack, so a
	// corrupted or hostile oversized blob fails closed immediately instead
	// of materializing heap copies of arbitrary size (audit 2026-12-28).
	if len(blob) > maxEnvelopeBlobLen(maxPayload) {
		return parsedEnvelope{}, fmt.Errorf("%w: blob %d bytes exceeds cap %d", ErrPayloadTooLarge, len(blob), maxEnvelopeBlobLen(maxPayload))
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
		return nil, fmt.Errorf("%w: envelope carries wrapped DEK; wrapped-DEK provider mode is not supported by this build", ErrInvalidEnvelope)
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
