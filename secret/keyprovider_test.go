package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func randomKey32(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, EnvelopeKeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

// TestKeyProviderKeyIDCapMirrorsEnvelope proves provider key IDs are gated
// with the same length cap the spa1 envelope enforces (audit 2026-12-28
// follow-up): 128 chars pass at construction, 129 fail closed before any
// backend or envelope work.
func TestKeyProviderKeyIDCapMirrorsEnvelope(t *testing.T) {
	key := randomKey32(t)

	idAtCap := strings.Repeat("k", 128)
	spOK, err := NewStaticKeyProvider(idAtCap, bytes.Clone(key))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider(128 chars): %v", err)
	}
	defer func() { _ = spOK.Close() }()

	idOverCap := strings.Repeat("k", 129)
	if _, err := NewStaticKeyProvider(idOverCap, bytes.Clone(key)); !errors.Is(err, ErrInvalidKeyProvider) {
		t.Fatalf("NewStaticKeyProvider(129 chars) = %v, want ErrInvalidKeyProvider", err)
	}
	if _, err := NewFileKeyProvider(idOverCap, "master.key"); !errors.Is(err, ErrInvalidKeyProvider) {
		t.Fatalf("NewFileKeyProvider(129 chars) = %v, want ErrInvalidKeyProvider", err)
	}
}

func TestFileKeyProvider_LoadsRawAndHex0600And0400(t *testing.T) {
	dir := t.TempDir()
	rawKey := randomKey32(t)

	// 1. Raw 32-byte keyfile with 0600 permissions (including edge newline byte).
	rawWithNewlineEnd := bytes.Clone(rawKey)
	rawWithNewlineEnd[EnvelopeKeySize-1] = '\n'
	rawPath := filepath.Join(dir, "master.raw.key")
	if err := os.WriteFile(rawPath, rawWithNewlineEnd, 0o600); err != nil {
		t.Fatalf("WriteFile raw: %v", err)
	}

	fpRaw, err := NewFileKeyProvider("k1", rawPath)
	if err != nil {
		t.Fatalf("NewFileKeyProvider raw: %v", err)
	}
	if fpRaw.KeyID() != "k1" || fpRaw.Path() != rawPath {
		t.Fatalf("KeyID=%q Path=%q", fpRaw.KeyID(), fpRaw.Path())
	}

	buf1, err := fpRaw.Load(context.Background())
	if err != nil {
		t.Fatalf("Load raw: %v", err)
	}
	defer func() { _ = buf1.Destroy() }()

	if err := buf1.Reveal(func(got []byte) error {
		if !bytes.Equal(got, rawWithNewlineEnd) {
			t.Fatalf("loaded raw key mismatch: got %x, want %x", got, rawWithNewlineEnd)
		}
		return nil
	}); err != nil {
		t.Fatalf("Reveal raw: %v", err)
	}

	// 2. Hex-encoded 64-char keyfile with trailing newline and 0400 permissions.
	hexPath := filepath.Join(dir, "master.hex.key")
	hexPayload := []byte(hex.EncodeToString(rawKey) + "\n")
	if err := os.WriteFile(hexPath, hexPayload, 0o400); err != nil {
		t.Fatalf("WriteFile hex: %v", err)
	}

	fpHex, err := NewFileKeyProvider("k2", hexPath)
	if err != nil {
		t.Fatalf("NewFileKeyProvider hex: %v", err)
	}
	buf2, err := fpHex.Load(context.Background())
	if err != nil {
		t.Fatalf("Load hex: %v", err)
	}
	defer func() { _ = buf2.Destroy() }()

	if err := buf2.Reveal(func(got []byte) error {
		if !bytes.Equal(got, rawKey) {
			t.Fatalf("loaded hex key mismatch: got %x, want %x", got, rawKey)
		}
		return nil
	}); err != nil {
		t.Fatalf("Reveal hex: %v", err)
	}
}

func TestFileKeyProvider_FailClosedPermissionsSymlinkAndLength(t *testing.T) {
	dir := t.TempDir()
	rawKey := randomKey32(t)

	// World-readable 0644 must be rejected.
	openPath := filepath.Join(dir, "insecure.key")
	if err := os.WriteFile(openPath, rawKey, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chmod(openPath, 0o644); err != nil {
		t.Fatalf("Chmod 0644: %v", err)
	}
	fpOpen, err := NewFileKeyProvider("k1", openPath)
	if err != nil {
		t.Fatalf("NewFileKeyProvider: %v", err)
	}
	if buf, err := fpOpen.Load(context.Background()); !errors.Is(err, ErrInsecureKeyFile) {
		if buf != nil {
			_ = buf.Destroy()
		}
		t.Fatalf("Load(0644) = %v, want ErrInsecureKeyFile", err)
	}

	// Group-readable 0640 must also be rejected.
	if err := os.Chmod(openPath, 0o640); err != nil {
		t.Fatalf("Chmod 0640: %v", err)
	}
	if buf, err := fpOpen.Load(context.Background()); !errors.Is(err, ErrInsecureKeyFile) {
		if buf != nil {
			_ = buf.Destroy()
		}
		t.Fatalf("Load(0640) = %v, want ErrInsecureKeyFile", err)
	}

	// Symlink must be rejected even if target is 0600.
	validPath := filepath.Join(dir, "valid.key")
	if err := os.WriteFile(validPath, rawKey, 0o600); err != nil {
		t.Fatalf("WriteFile valid: %v", err)
	}
	symlinkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(validPath, symlinkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	fpLink, err := NewFileKeyProvider("k1", symlinkPath)
	if err != nil {
		t.Fatalf("NewFileKeyProvider link: %v", err)
	}
	if buf, err := fpLink.Load(context.Background()); !errors.Is(err, ErrInsecureKeyFile) {
		if buf != nil {
			_ = buf.Destroy()
		}
		t.Fatalf("Load(symlink) = %v, want ErrInsecureKeyFile", err)
	}

	// Wrong key length must fail closed with ErrInvalidKeyMaterial.
	shortPath := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortPath, []byte("too-short"), 0o600); err != nil {
		t.Fatalf("WriteFile short: %v", err)
	}
	fpShort, err := NewFileKeyProvider("k1", shortPath)
	if err != nil {
		t.Fatalf("NewFileKeyProvider short: %v", err)
	}
	if buf, err := fpShort.Load(context.Background()); !errors.Is(err, ErrInvalidKeyMaterial) {
		if buf != nil {
			_ = buf.Destroy()
		}
		t.Fatalf("Load(short) = %v, want ErrInvalidKeyMaterial", err)
	}

	// Cancelled context fails closed immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fpValid, _ := NewFileKeyProvider("k1", validPath)
	if buf, err := fpValid.Load(ctx); !errors.Is(err, context.Canceled) {
		if buf != nil {
			_ = buf.Destroy()
		}
		t.Fatalf("Load(canceled) = %v, want context.Canceled", err)
	}
}

func TestStaticKeyProvider_IndependentBuffersAndWipe(t *testing.T) {
	key := randomKey32(t)
	orig := bytes.Clone(key)

	sp, err := NewStaticKeyProvider("static-k1", key)
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	// Caller slice must be wiped on construction.
	for i, b := range key {
		if b != 0x00 {
			t.Fatalf("caller key[%d] = %#x, want 0x00", i, b)
		}
	}

	b1, err := sp.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 1: %v", err)
	}
	// Destroying b1 must not affect subsequent Load calls.
	if err := b1.Destroy(); err != nil {
		t.Fatalf("b1.Destroy: %v", err)
	}

	b2, err := sp.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 2: %v", err)
	}
	defer func() { _ = b2.Destroy() }()

	if err := b2.Reveal(func(got []byte) error {
		if !bytes.Equal(got, orig) {
			t.Fatalf("b2 = %x, want %x", got, orig)
		}
		return nil
	}); err != nil {
		t.Fatalf("b2.Reveal: %v", err)
	}

	if err := sp.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := sp.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
	if _, err := sp.Load(context.Background()); !errors.Is(err, ErrBufferDestroyed) {
		t.Fatalf("Load after Close = %v, want ErrBufferDestroyed", err)
	}
}

func TestKeyProvider_ZeroEnvASTGuard(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "keyprovider.go", nil, 0)
	if err != nil {
		t.Fatalf("parser.ParseFile: %v", err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || ident.Name != "os" {
			return true
		}
		if sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv" || sel.Sel.Name == "Environ" {
			t.Fatalf("security violation: secret/keyprovider.go calls os.%s", sel.Sel.Name)
		}
		return true
	})
}
