package secret

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"

	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// macSize is the HMAC-SHA256 output size in bytes.
const macSize = sha256.Size

// dataAAD binds generic-op data envelopes to the ref's logical key, so
// ciphertext transplanted across refs fails closed.
func dataAAD(ref Ref) []byte { return []byte(ref.Key) }

// keyForRef resolves the key material for ref into a locked buffer the
// caller owns and must Destroy (cache hit first, backend Get plus
// envelope.Open on miss). The plaintext never touches the Go heap.
func (h *Hub) keyForRef(ctx context.Context, ref Ref) (*locked.Buffer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	adaptor, err := h.reg.resolve(ref)
	if err != nil {
		return nil, err
	}
	entry, hit := h.cache.get(ref)
	var blob []byte
	var version string
	if hit {
		blob = entry.ciphertext
		version = entry.version
	} else {
		blob, err = adaptor.Get(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("secret: %s: adaptor %q Get: %w", formatRef(ref), adaptor.Name(), err)
		}
		version = ref.Version
	}

	breakGlass := h.isPlaintextRef(adaptor.Name(), ref)
	var plain *Buffer
	var keyID string
	if breakGlass {
		plain, keyID, err = h.plainFromRaw(blob)
	} else {
		plain, keyID, err = h.openEnvelope(blob, ref)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = plain.Destroy() }()

	if !hit {
		if err := h.cache.put(ref, version, keyID, blob, breakGlass); err != nil {
			return nil, fmt.Errorf("secret: %s: cache: %w", formatRef(ref), err)
		}
	}
	h.trackRef(adaptor.Name(), ref.Key)

	out, err := newLockedBuffer(plain.Len())
	if err != nil {
		return nil, err
	}
	if err := plain.Reveal(func(raw []byte) error {
		return out.Reveal(func(dst []byte) error {
			copy(dst, raw)
			return nil
		})
	}); err != nil {
		_ = out.Destroy()
		return nil, err
	}
	return out.unwrapLocked(), nil
}

// Encrypt seals plaintext with AES-256-GCM under a data key derived
// (SHA-256) from ref's value, returning the opaque data envelope
// nonce||ciphertext||tag for the backend to exchange. The key material
// never leaves the enclave and never reaches the caller.
func (h *Hub) Encrypt(ctx context.Context, ref Ref, plaintext []byte) ([]byte, error) {
	key, err := h.keyForRef(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = key.Destroy() }()

	var out []byte
	err = key.Reveal(func(raw []byte) error {
		sum := sha256.Sum256(raw) // derive a fixed 32-byte AES-256 data key from any-length secret
		tmp := append([]byte(nil), sum[:]...)
		enc, e := locked.NewEnclave(tmp) // wipes tmp
		if e != nil {
			return e
		}
		defer func() { _ = enc.Close() }()

		lb, e := locked.NewFromBytes(append([]byte(nil), plaintext...))
		if e != nil {
			return e
		}
		defer func() { _ = lb.Destroy() }()

		sealed, e := enc.Seal(lb, dataAAD(ref))
		if e != nil {
			return e
		}
		defer func() { _ = sealed.Destroy() }()
		return sealed.Reveal(func(raw []byte) error {
			out = append([]byte(nil), raw...)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("secret: %s: encrypt: %w", formatRef(ref), err)
	}
	return out, nil
}

// Decrypt opens a data envelope produced by Encrypt (nonce||ciphertext||tag)
// inside the enclave and returns the plaintext bytes to the backend.
func (h *Hub) Decrypt(ctx context.Context, ref Ref, data []byte) ([]byte, error) {
	if len(data) < locked.EnclaveNonceSize+locked.EnclaveTagSize {
		return nil, fmt.Errorf("secret: %s: data envelope too short (%d bytes)", formatRef(ref), len(data))
	}
	key, err := h.keyForRef(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = key.Destroy() }()

	var out []byte
	err = key.Reveal(func(raw []byte) error {
		sum := sha256.Sum256(raw)
		tmp := append([]byte(nil), sum[:]...)
		enc, e := locked.NewEnclave(tmp)
		if e != nil {
			return e
		}
		defer func() { _ = enc.Close() }()

		sealed, e := locked.New(len(data))
		if e != nil {
			return e
		}
		defer func() { _ = sealed.Destroy() }()
		if e := sealed.Reveal(func(dst []byte) error {
			copy(dst, data)
			return nil
		}); e != nil {
			return e
		}

		plain, e := enc.Open(sealed, dataAAD(ref))
		if e != nil {
			return e
		}
		defer func() { _ = plain.Destroy() }()
		return plain.Reveal(func(raw []byte) error {
			out = append([]byte(nil), raw...)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("secret: %s: decrypt: %w", formatRef(ref), err)
	}
	return out, nil
}

// Sign produces an HMAC-SHA256 signature of data under ref's raw value.
func (h *Hub) Sign(ctx context.Context, ref Ref, data []byte) ([]byte, error) {
	return h.mac(ctx, ref, data)
}

// HMAC produces the HMAC-SHA256 message authentication code of data
// under ref's raw value.
func (h *Hub) HMAC(ctx context.Context, ref Ref, data []byte) ([]byte, error) {
	return h.mac(ctx, ref, data)
}

// mac computes HMAC-SHA256(data, key = ref's raw value) inside the
// locked buffer, never copying the key to the heap.
func (h *Hub) mac(ctx context.Context, ref Ref, data []byte) ([]byte, error) {
	key, err := h.keyForRef(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = key.Destroy() }()

	var out []byte
	err = key.Reveal(func(raw []byte) error {
		m := hmac.New(sha256.New, raw)
		m.Write(data)
		out = m.Sum(nil)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("secret: %s: mac: %w", formatRef(ref), err)
	}
	return out, nil
}

// Verify checks a self-contained signed token: message || MAC, where the
// trailing macSize bytes are the HMAC-SHA256 of the message prefix.
// It returns false for malformed or mismatched tokens (fail-closed).
func (h *Hub) Verify(ctx context.Context, ref Ref, candidate []byte) (bool, error) {
	if len(candidate) < macSize {
		return false, nil
	}
	message := candidate[:len(candidate)-macSize]
	given := candidate[len(candidate)-macSize:]
	expected, err := h.mac(ctx, ref, message)
	if err != nil {
		return false, err
	}
	ok := subtle.ConstantTimeCompare(expected, given) == 1
	for i := range expected {
		expected[i] = 0
	}
	return ok, nil
}
