package envelope

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

func newMasterKey(t *testing.T) *locked.Buffer {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read master key: %v", err)
	}
	buf, err := locked.NewFromBytes(raw)
	if err != nil {
		t.Fatalf("locked.NewFromBytes master key: %v", err)
	}
	t.Cleanup(func() { _ = buf.Destroy() })
	return buf
}

func newLockedPlain(t *testing.T, data []byte) *locked.Buffer {
	t.Helper()
	buf, err := locked.NewFromBytes(bytes.Clone(data))
	if err != nil {
		t.Fatalf("locked.NewFromBytes plain: %v", err)
	}
	t.Cleanup(func() { _ = buf.Destroy() })
	return buf
}

func TestSealOpen_WireFormatAndRoundTrip(t *testing.T) {
	k1 := newMasterKey(t)
	secretVal := []byte("postgres://app:s3cr3t@db.internal:5432/prod")
	plain := newLockedPlain(t, secretVal)

	blob, err := Seal(plain, "db/prod/dsn", "k1", k1)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if !IsEnvelope(blob) {
		t.Fatalf("IsEnvelope(%q) = false, want true", blob)
	}
	if bytes.Contains(blob, secretVal) {
		t.Fatal("envelope blob must never contain plaintext")
	}

	parts := strings.Split(string(blob), "|")
	if len(parts) != 7 {
		t.Fatalf("wire field count = %d, want 7 (%q)", len(parts), blob)
	}
	if parts[0] != "spa1" || parts[1] != "1" || parts[2] != "k1" || parts[3] != "" {
		t.Fatalf("unexpected wire header fields: %v", parts[:4])
	}

	hdr, err := ParseHeader(blob)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if hdr.Format != "spa1" || hdr.Version != "1" || hdr.KeyID != "k1" || hdr.IsWrappedDEK() || hdr.CiphertextLen != len(secretVal) {
		t.Fatalf("ParseHeader = %+v", hdr)
	}

	resolver := func(id string) (*locked.Buffer, error) {
		if id == "k1" {
			return k1, nil
		}
		return nil, ErrKeyNotFound
	}

	opened, err := Open(blob, "db/prod/dsn", resolver)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = opened.Destroy() }()

	if err := opened.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, secretVal) {
			t.Fatalf("opened = %q, want %q", raw, secretVal)
		}
		return nil
	}); err != nil {
		t.Fatalf("opened.Reveal: %v", err)
	}
}

func TestEnvelope_KeyBoundAAD_RelayAllowed_TransplantRejected(t *testing.T) {
	k1 := newMasterKey(t)
	secretVal := []byte("shared-api-signing-key")
	plain := newLockedPlain(t, secretVal)

	// Sealed for canonical Ref.Key = "payments/hmac-key" (independent of backend adaptor).
	blob, err := Seal(plain, "payments/hmac-key", "k1", k1)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	resolver := func(id string) (*locked.Buffer, error) {
		if id == "k1" {
			return k1, nil
		}
		return nil, ErrKeyNotFound
	}

	// Zero-plaintext relay to another backend for the SAME Ref.Key must succeed.
	relayedCopy := bytes.Clone(blob)
	openedSameKey, err := Open(relayedCopy, "payments/hmac-key", resolver)
	if err != nil {
		t.Fatalf("Open relayed blob for same Ref.Key failed: %v", err)
	}
	_ = openedSameKey.Destroy()

	// Transplanting the ciphertext to a DIFFERENT Ref.Key must fail AAD verification.
	if out, err := Open(blob, "billing/hmac-key", resolver); !errors.Is(err, ErrAADVerifyFailed) {
		if out != nil {
			_ = out.Destroy()
		}
		t.Fatalf("Open transplanted to different Ref.Key = %v, want ErrAADVerifyFailed", err)
	}

	// Rewriting keyid in the header to another valid key ("k2") must also fail authentication
	// because HKDF salt binds keyid and GCM tag authenticates the derived key.
	k2 := newMasterKey(t)
	forged := strings.Replace(string(blob), "spa1|1|k1|", "spa1|1|k2|", 1)
	resolverBoth := func(id string) (*locked.Buffer, error) {
		switch id {
		case "k1":
			return k1, nil
		case "k2":
			return k2, nil
		default:
			return nil, ErrKeyNotFound
		}
	}
	if out, err := Open([]byte(forged), "payments/hmac-key", resolverBoth); !errors.Is(err, ErrAADVerifyFailed) {
		if out != nil {
			_ = out.Destroy()
		}
		t.Fatalf("Open with forged keyid = %v, want ErrAADVerifyFailed", err)
	}
}

func TestEnvelope_RewrapRotation(t *testing.T) {
	k1 := newMasterKey(t)
	k2 := newMasterKey(t)
	secretVal := []byte("jwt-private-seed-material")
	plain := newLockedPlain(t, secretVal)

	blobV1, err := Seal(plain, "auth/jwt-seed", "k1", k1)
	if err != nil {
		t.Fatalf("Seal k1: %v", err)
	}

	keyring := map[string]*locked.Buffer{
		"k1": k1,
		"k2": k2,
	}
	resolveAll := func(id string) (*locked.Buffer, error) {
		if b, ok := keyring[id]; ok {
			return b, nil
		}
		return nil, ErrKeyNotFound
	}

	blobV2, err := Rewrap(blobV1, "auth/jwt-seed", resolveAll, "k2", k2)
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}

	hdr, err := ParseHeader(blobV2)
	if err != nil {
		t.Fatalf("ParseHeader(blobV2): %v", err)
	}
	if hdr.KeyID != "k2" {
		t.Fatalf("rewrapped KeyID = %q, want %q", hdr.KeyID, "k2")
	}

	// After retiring k1, blobV2 must open with k2-only resolver while blobV1 fails with ErrKeyNotFound.
	resolveK2Only := func(id string) (*locked.Buffer, error) {
		if id == "k2" {
			return k2, nil
		}
		return nil, ErrKeyNotFound
	}

	if out, err := Open(blobV1, "auth/jwt-seed", resolveK2Only); !errors.Is(err, ErrKeyNotFound) {
		if out != nil {
			_ = out.Destroy()
		}
		t.Fatalf("Open retired blobV1 = %v, want ErrKeyNotFound", err)
	}

	openedV2, err := Open(blobV2, "auth/jwt-seed", resolveK2Only)
	if err != nil {
		t.Fatalf("Open blobV2: %v", err)
	}
	defer func() { _ = openedV2.Destroy() }()

	if err := openedV2.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, secretVal) {
			t.Fatalf("openedV2 = %q, want %q", raw, secretVal)
		}
		return nil
	}); err != nil {
		t.Fatalf("openedV2.Reveal: %v", err)
	}
}

func TestEnvelope_WrappedDEKProviderMode(t *testing.T) {
	rawDEK := make([]byte, 32)
	if _, err := rand.Read(rawDEK); err != nil {
		t.Fatalf("rand.Read dek: %v", err)
	}
	savedDEK := bytes.Clone(rawDEK)
	dekBuf, err := locked.NewFromBytes(rawDEK)
	if err != nil {
		t.Fatalf("NewFromBytes dek: %v", err)
	}
	defer func() { _ = dekBuf.Destroy() }()

	wrappedDEK := []byte("kms-wrapped-dek-ciphertext-bytes")
	plain := newLockedPlain(t, []byte("provider-mode-secret"))

	blob, err := SealWithDEK(plain, "kms/secret", "kms-k1", dekBuf, wrappedDEK)
	if err != nil {
		t.Fatalf("SealWithDEK: %v", err)
	}

	hdr, err := ParseHeader(blob)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if !hdr.IsWrappedDEK() || !bytes.Equal(hdr.WrappedDEK, wrappedDEK) {
		t.Fatalf("Header.WrappedDEK = %q, want %q", hdr.WrappedDEK, wrappedDEK)
	}

	// Standard HKDF Open must reject wrapped-DEK envelopes.
	if _, err := Open(blob, "kms/secret", func(string) (*locked.Buffer, error) { return dekBuf, nil }); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("Open on wrapped-DEK envelope = %v, want ErrInvalidEnvelope", err)
	}

	var returnedDEK *locked.Buffer
	opened, err := OpenWithDEK(blob, "kms/secret", func(keyID string, wrapped []byte) (*locked.Buffer, error) {
		if keyID != "kms-k1" || !bytes.Equal(wrapped, wrappedDEK) {
			return nil, ErrKeyNotFound
		}
		b, err := locked.NewFromBytes(bytes.Clone(savedDEK))
		if err != nil {
			return nil, err
		}
		returnedDEK = b
		return b, nil
	})
	if err != nil {
		t.Fatalf("OpenWithDEK: %v", err)
	}
	defer func() { _ = opened.Destroy() }()

	// OpenWithDEK must destroy the unwrapped DEK buffer immediately after decryption.
	if returnedDEK == nil || !returnedDEK.IsDestroyed() {
		t.Fatal("expected OpenWithDEK to destroy unwrapped DEK buffer after use")
	}

	if err := opened.Reveal(func(raw []byte) error {
		if string(raw) != "provider-mode-secret" {
			t.Fatalf("opened = %q, want %q", raw, "provider-mode-secret")
		}
		return nil
	}); err != nil {
		t.Fatalf("opened.Reveal: %v", err)
	}
}

func TestEnvelope_PayloadSizeCapAndValidation(t *testing.T) {
	k1 := newMasterKey(t)

	// Default 1 MiB cap: 1 MiB + 1 byte must fail closed with ErrPayloadTooLarge.
	oversized := make([]byte, DefaultMaxPayloadSize+1)
	oversizedBuf, err := locked.NewFromBytes(oversized)
	if err != nil {
		t.Fatalf("NewFromBytes oversized: %v", err)
	}
	defer func() { _ = oversizedBuf.Destroy() }()

	if _, err := Seal(oversizedBuf, "large/blob", "k1", k1); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("Seal(>1MiB) = %v, want ErrPayloadTooLarge", err)
	}

	// Custom smaller cap enforced on both Seal and Open.
	medium := newLockedPlain(t, make([]byte, 512))
	if _, err := Seal(medium, "med/blob", "k1", k1, WithMaxPayloadSize(256)); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("Seal(>custom cap) = %v, want ErrPayloadTooLarge", err)
	}

	blob, err := Seal(medium, "med/blob", "k1", k1)
	if err != nil {
		t.Fatalf("Seal(512B): %v", err)
	}
	if _, err := Open(blob, "med/blob", func(string) (*locked.Buffer, error) { return k1, nil }, WithMaxPayloadSize(256)); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("Open(>custom cap) = %v, want ErrPayloadTooLarge", err)
	}

	// Invalid headers & inputs fail closed.
	if _, err := Seal(medium, "   ", "k1", k1); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("Seal(empty key) = %v, want ErrInvalidSecretKey", err)
	}
	if _, err := Seal(medium, "med/blob", "bad|id", k1); !errors.Is(err, ErrInvalidKeyID) {
		t.Fatalf("Seal(pipe in keyID) = %v, want ErrInvalidKeyID", err)
	}
	if _, err := ParseHeader([]byte("spa2|1|k1||aa|bb|cc")); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("ParseHeader(spa2) = %v, want ErrInvalidEnvelope", err)
	}
	if _, err := ParseHeader([]byte("spa1|99|k1||aa|bb|cc")); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("ParseHeader(v99) = %v, want ErrUnsupportedVersion", err)
	}
}
