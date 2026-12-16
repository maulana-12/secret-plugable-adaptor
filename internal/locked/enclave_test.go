package locked

import (
	"bytes"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
)

func mustTestKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, EnclaveKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read key: %v", err)
	}
	return key
}

func TestEnclave_SealOpenRoundTripAndKeyWipe(t *testing.T) {
	key := mustTestKey(t)
	enc, err := NewEnclave(key)
	if err != nil {
		t.Fatalf("NewEnclave: %v", err)
	}
	defer func() { _ = enc.Close() }()

	// Caller key slice must be wiped to zero on construction.
	for i, b := range key {
		if b != 0x00 {
			t.Fatalf("caller key[%d] = %#x, want 0x00", i, b)
		}
	}

	plaintext := []byte("db-password-super-secret-value-2026")
	origPlain := bytes.Clone(plaintext)
	aad := []byte("db/primary/password")

	plainBuf, err := NewFromBytes(plaintext)
	if err != nil {
		t.Fatalf("NewFromBytes: %v", err)
	}
	defer func() { _ = plainBuf.Destroy() }()

	sealed1, err := enc.Seal(plainBuf, aad)
	if err != nil {
		t.Fatalf("Seal 1: %v", err)
	}
	defer func() { _ = sealed1.Destroy() }()

	sealed2, err := enc.Seal(plainBuf, aad)
	if err != nil {
		t.Fatalf("Seal 2: %v", err)
	}
	defer func() { _ = sealed2.Destroy() }()

	wantSealedLen := EnclaveNonceSize + len(origPlain) + EnclaveTagSize
	if sealed1.Len() != wantSealedLen {
		t.Fatalf("sealed1.Len() = %d, want %d", sealed1.Len(), wantSealedLen)
	}

	// Two Seal calls with identical plaintext and AAD must generate distinct 96-bit nonces.
	var c1, c2 []byte
	_ = sealed1.Reveal(func(raw []byte) error { c1 = bytes.Clone(raw); return nil })
	_ = sealed2.Reveal(func(raw []byte) error { c2 = bytes.Clone(raw); return nil })
	if bytes.Equal(c1[:EnclaveNonceSize], c2[:EnclaveNonceSize]) {
		t.Fatal("expected distinct random nonces across Seal calls")
	}
	if bytes.Contains(c1, origPlain) {
		t.Fatal("sealed buffer must not contain raw plaintext")
	}

	opened, err := enc.Open(sealed1, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = opened.Destroy() }()

	if err := opened.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, origPlain) {
			t.Fatalf("opened = %q, want %q", raw, origPlain)
		}
		return nil
	}); err != nil {
		t.Fatalf("opened.Reveal: %v", err)
	}
}

func TestEnclave_EmptyPlaintextRoundTrip(t *testing.T) {
	enc, err := NewEnclave(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewEnclave: %v", err)
	}
	defer func() { _ = enc.Close() }()

	emptyBuf, err := New(0)
	if err != nil {
		t.Fatalf("New(0): %v", err)
	}
	defer func() { _ = emptyBuf.Destroy() }()

	sealed, err := enc.Seal(emptyBuf, []byte("empty/key"))
	if err != nil {
		t.Fatalf("Seal empty: %v", err)
	}
	defer func() { _ = sealed.Destroy() }()

	if sealed.Len() != EnclaveNonceSize+EnclaveTagSize {
		t.Fatalf("sealed.Len() = %d, want %d", sealed.Len(), EnclaveNonceSize+EnclaveTagSize)
	}

	opened, err := enc.Open(sealed, []byte("empty/key"))
	if err != nil {
		t.Fatalf("Open empty: %v", err)
	}
	defer func() { _ = opened.Destroy() }()

	if opened.Len() != 0 {
		t.Fatalf("opened.Len() = %d, want 0", opened.Len())
	}
}

func TestEnclave_RejectsWrongAADAndTamperedCiphertext(t *testing.T) {
	enc, err := NewEnclave(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewEnclave: %v", err)
	}
	defer func() { _ = enc.Close() }()

	plainBuf, err := NewFromBytes([]byte("secret-token"))
	if err != nil {
		t.Fatalf("NewFromBytes: %v", err)
	}
	defer func() { _ = plainBuf.Destroy() }()

	sealed, err := enc.Seal(plainBuf, []byte("key/a"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	defer func() { _ = sealed.Destroy() }()

	// Transplant to a different AAD key must fail authentication.
	if out, err := enc.Open(sealed, []byte("key/b")); !errors.Is(err, ErrAuthFailed) {
		if out != nil {
			_ = out.Destroy()
		}
		t.Fatalf("Open with mismatched AAD = %v, want ErrAuthFailed", err)
	}

	// Flip 1 bit in the ciphertext/tag region.
	if err := sealed.Reveal(func(raw []byte) error {
		raw[len(raw)-1] ^= 0x01
		return nil
	}); err != nil {
		t.Fatalf("sealed.Reveal: %v", err)
	}

	if out, err := enc.Open(sealed, []byte("key/a")); !errors.Is(err, ErrAuthFailed) {
		if out != nil {
			_ = out.Destroy()
		}
		t.Fatalf("Open tampered ciphertext = %v, want ErrAuthFailed", err)
	}

	// Truncated ciphertext must fail with ErrInvalidCiphertext.
	shortBuf, err := NewFromBytes(make([]byte, EnclaveNonceSize+EnclaveTagSize-1))
	if err != nil {
		t.Fatalf("NewFromBytes short: %v", err)
	}
	defer func() { _ = shortBuf.Destroy() }()

	if out, err := enc.Open(shortBuf, []byte("key/a")); !errors.Is(err, ErrInvalidCiphertext) {
		if out != nil {
			_ = out.Destroy()
		}
		t.Fatalf("Open truncated = %v, want ErrInvalidCiphertext", err)
	}
}

func TestEnclave_FailClosedLifecycleAndErrors(t *testing.T) {
	// Invalid key length still wipes caller key slice.
	badKey := []byte("too-short-key")
	if _, err := NewEnclave(badKey); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("NewEnclave(short) = %v, want ErrInvalidKeySize", err)
	}
	for i, b := range badKey {
		if b != 0x00 {
			t.Fatalf("badKey[%d] = %#x, want 0x00", i, b)
		}
	}

	enc, err := NewEnclave(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewEnclave: %v", err)
	}

	plainBuf, err := NewFromBytes([]byte("payload"))
	if err != nil {
		t.Fatalf("NewFromBytes: %v", err)
	}
	sealed, err := enc.Seal(plainBuf, nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	defer func() { _ = sealed.Destroy() }()

	// Destroyed input buffer fails closed.
	_ = plainBuf.Destroy()
	if _, err := enc.Seal(plainBuf, nil); !errors.Is(err, ErrBufferDestroyed) {
		t.Fatalf("Seal(destroyed) = %v, want ErrBufferDestroyed", err)
	}

	// Close enclave twice (idempotent) and verify subsequent operations fail closed.
	if err := enc.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := enc.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
	if !enc.IsClosed() {
		t.Fatal("expected IsClosed() == true after Close")
	}
	if _, err := enc.Open(sealed, nil); !errors.Is(err, ErrEnclaveClosed) {
		t.Fatalf("Open after Close = %v, want ErrEnclaveClosed", err)
	}
}

func TestEnclave_ConcurrentSealOpen(t *testing.T) {
	enc, err := NewEnclave(mustTestKey(t))
	if err != nil {
		t.Fatalf("NewEnclave: %v", err)
	}
	defer func() { _ = enc.Close() }()

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			msg := []byte("concurrent-secret-payload")
			want := bytes.Clone(msg)
			p, err := NewFromBytes(msg)
			if err != nil {
				t.Errorf("worker %d NewFromBytes: %v", id, err)
				return
			}
			defer func() { _ = p.Destroy() }()

			s, err := enc.Seal(p, []byte("shared/ref"))
			if err != nil {
				t.Errorf("worker %d Seal: %v", id, err)
				return
			}
			defer func() { _ = s.Destroy() }()

			o, err := enc.Open(s, []byte("shared/ref"))
			if err != nil {
				t.Errorf("worker %d Open: %v", id, err)
				return
			}
			defer func() { _ = o.Destroy() }()

			_ = o.Reveal(func(raw []byte) error {
				if !bytes.Equal(raw, want) {
					t.Errorf("worker %d mismatch: got %q, want %q", id, raw, want)
				}
				return nil
			})
		}(i)
	}
	wg.Wait()
}
