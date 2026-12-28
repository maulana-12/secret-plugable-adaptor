package secret

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// EnvelopeKeySize is the required AES-256 master key size in bytes.
const EnvelopeKeySize = 32

const maxKeyFileBytes = 4096

// Sentinel errors returned by KeyProvider implementations.
var (
	// ErrInvalidKeyProvider is returned when a KeyProvider is constructed with invalid parameters.
	ErrInvalidKeyProvider = errors.New("secret: invalid key provider configuration")

	// ErrInsecureKeyFile is returned when a keyfile is not a regular file or has permissions looser than 0600/0400.
	ErrInsecureKeyFile = errors.New("secret: insecure keyfile mode or type")

	// ErrInvalidKeyMaterial is returned when loaded key bytes are malformed or have an invalid length.
	ErrInvalidKeyMaterial = errors.New("secret: invalid envelope key material")
)

// KeyProvider supplies envelope master keys owned by the integrating application.
// The Hub never reads environment variables directly; integrators inject a
// KeyProvider (such as FileKeyProvider or a custom KMS/HSM provider).
type KeyProvider interface {
	// KeyID identifies the active envelope key version (stored in the spa1 header).
	KeyID() string

	// Load materializes the master key into a newly allocated locked Buffer.
	// Callers take ownership of the returned Buffer and must Destroy it after copying.
	Load(ctx context.Context) (*Buffer, error)
}

//go:noinline
func wipeKeySlice(b []byte) {
	for _, pattern := range [...]byte{0xFF, 0x55, 0xAA, 0x00} {
		for i := range b {
			b[i] = pattern
		}
	}
}

// validateProviderKeyID validates a provider key ID with the same charset
// and length constraints the spa1 envelope enforces (envelope.MaxKeyIDLen),
// so an oversized ID fails closed at provider construction instead of at
// the first Seal/Open (audit 2026-12-28 follow-up: gate symmetry).
func validateProviderKeyID(keyID string) (string, error) {
	trimmed := strings.TrimSpace(keyID)
	if trimmed == "" || trimmed != keyID {
		return "", fmt.Errorf("%w: key id must be non-empty without leading/trailing whitespace", ErrInvalidKeyProvider)
	}
	if len(trimmed) > envelope.MaxKeyIDLen {
		return "", fmt.Errorf("%w: key id %d chars exceeds cap %d", ErrInvalidKeyProvider, len(trimmed), envelope.MaxKeyIDLen)
	}
	if strings.ContainsAny(trimmed, "|\r\n\x00") {
		return "", fmt.Errorf("%w: key id contains forbidden delimiter or control characters", ErrInvalidKeyProvider)
	}
	return trimmed, nil
}

func parseEnvelopeKeyBytes(raw []byte) (*Buffer, error) {
	defer wipeKeySlice(raw)

	if len(raw) == EnvelopeKeySize {
		return NewBuffer(raw)
	}

	trimmed := bytes.TrimSpace(raw)
	switch len(trimmed) {
	case EnvelopeKeySize * 2:
		decoded := make([]byte, EnvelopeKeySize)
		defer wipeKeySlice(decoded)
		if _, err := hex.Decode(decoded, trimmed); err != nil {
			return nil, fmt.Errorf("%w: decode hex key: %w", ErrInvalidKeyMaterial, err)
		}
		return NewBuffer(decoded)
	case EnvelopeKeySize:
		return NewBuffer(trimmed)
	default:
		return nil, fmt.Errorf("%w: got %d bytes, want %d raw bytes or %d hex chars", ErrInvalidKeyMaterial, len(raw), EnvelopeKeySize, EnvelopeKeySize*2)
	}
}

// FileKeyProvider is the reference KeyProvider that loads a 32-byte raw or
// 64-character hex-encoded master key from a local file with strict 0600 or
// 0400 permissions. It never reads environment variables.
type FileKeyProvider struct {
	keyID string
	path  string
}

// NewFileKeyProvider validates keyID and path and returns a FileKeyProvider.
func NewFileKeyProvider(keyID, path string) (*FileKeyProvider, error) {
	validID, err := validateProviderKeyID(keyID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: keyfile path is required", ErrInvalidKeyProvider)
	}
	return &FileKeyProvider{
		keyID: validID,
		path:  path,
	}, nil
}

// KeyID returns the configured envelope key identifier.
func (p *FileKeyProvider) KeyID() string {
	if p == nil {
		return ""
	}
	return p.keyID
}

// Path returns the configured keyfile path.
func (p *FileKeyProvider) Path() string {
	if p == nil {
		return ""
	}
	return p.path
}

// Load rejects symlinks via Lstat (symlinked keyfiles are never trusted),
// then stats the opened handle so the regular-file, permission (0600/0400),
// and size checks apply to the exact inode that is read. It loads the key
// into a locked Buffer and wipes temporary heap buffers before returning.
func (p *FileKeyProvider) Load(ctx context.Context) (*Buffer, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil FileKeyProvider", ErrInvalidKeyProvider)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	// Lstat does not follow symlinks: a symlinked keyfile fails closed here.
	linkInfo, err := os.Lstat(p.path)
	if err != nil {
		return nil, fmt.Errorf("secret: stat keyfile %q: %w", p.path, err)
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file (mode %v)", ErrInsecureKeyFile, p.path, linkInfo.Mode())
	}

	f, err := os.Open(p.path)
	if err != nil {
		return nil, fmt.Errorf("secret: open keyfile %q: %w", p.path, err)
	}
	defer func() { _ = f.Close() }()

	// Stat the opened handle: type/permission/size checks apply to the inode
	// actually read, closing the Lstat→ReadFile mode-swap window. Residual
	// risk: the path may be swapped for a different regular 0600 file between
	// Lstat and Open; the handle checks still gate what is read.
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("secret: stat keyfile %q: %w", p.path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file (mode %v)", ErrInsecureKeyFile, p.path, info.Mode())
	}
	if runtime.GOOS != "windows" {
		perm := info.Mode().Perm()
		if perm != 0o600 && perm != 0o400 {
			return nil, fmt.Errorf("%w: %q has mode %04o (want 0600 or 0400)", ErrInsecureKeyFile, p.path, perm)
		}
	}
	if info.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: keyfile %q exceeds %d bytes", ErrInvalidKeyMaterial, p.path, maxKeyFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("secret: read keyfile %q: %w", p.path, err)
	}
	return parseEnvelopeKeyBytes(raw)
}

// StaticKeyProvider holds an in-memory 32-byte master key inside locked RAM for
// tests and programmatic integrators, returning an independent locked Buffer copy
// on each Load call.
type StaticKeyProvider struct {
	mu     sync.RWMutex
	keyID  string
	master *Buffer
	closed bool
}

// NewStaticKeyProvider copies key into locked RAM and wipes the caller's key
// slice unconditionally (including on validation or mlock failure).
func NewStaticKeyProvider(keyID string, key []byte) (*StaticKeyProvider, error) {
	defer wipeKeySlice(key)

	validID, err := validateProviderKeyID(keyID)
	if err != nil {
		return nil, err
	}
	if len(key) != EnvelopeKeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKeyMaterial, len(key), EnvelopeKeySize)
	}

	buf, err := NewBuffer(key)
	if err != nil {
		return nil, err
	}
	return &StaticKeyProvider{
		keyID:  validID,
		master: buf,
	}, nil
}

// KeyID returns the configured envelope key identifier.
func (p *StaticKeyProvider) KeyID() string {
	if p == nil {
		return ""
	}
	return p.keyID
}

// Load returns a fresh locked Buffer copy of the stored master key without
// materializing key bytes onto the Go heap.
func (p *StaticKeyProvider) Load(ctx context.Context) (*Buffer, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil StaticKeyProvider", ErrInvalidKeyProvider)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed || p.master == nil || p.master.IsDestroyed() {
		return nil, ErrBufferDestroyed
	}

	var out *Buffer
	err := p.master.Reveal(func(src []byte) error {
		dst, err := newLockedBuffer(len(src))
		if err != nil {
			return err
		}
		if revealErr := dst.Reveal(func(dstRaw []byte) error {
			copy(dstRaw, src)
			return nil
		}); revealErr != nil {
			_ = dst.Destroy()
			return revealErr
		}
		out = dst
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Close wipes and unmaps the StaticKeyProvider's internal locked master Buffer.
func (p *StaticKeyProvider) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil
	}
	p.closed = true
	if p.master != nil {
		err := p.master.Destroy()
		p.master = nil
		return err
	}
	return nil
}
