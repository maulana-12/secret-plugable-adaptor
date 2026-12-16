package locked

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

const (
	// EnclaveKeySize is the required AES-256 key size in bytes.
	EnclaveKeySize = 32

	// EnclaveNonceSize is the standard 96-bit GCM nonce size in bytes.
	EnclaveNonceSize = 12

	// EnclaveTagSize is the standard 128-bit GCM authentication tag size in bytes.
	EnclaveTagSize = 16
)

// Sentinel errors returned by Enclave operations.
var (
	// ErrInvalidKeySize is returned when NewEnclave receives a key whose length is not 32 bytes.
	ErrInvalidKeySize = errors.New("locked: invalid AES-256 key size")

	// ErrEnclaveClosed is returned when Seal or Open is called on a nil or closed Enclave.
	ErrEnclaveClosed = errors.New("locked: enclave closed")

	// ErrInvalidCiphertext is returned when Open receives a buffer shorter than nonce + GCM tag.
	ErrInvalidCiphertext = errors.New("locked: invalid ciphertext length")

	// ErrAuthFailed is returned when AES-256-GCM authentication or AAD verification fails.
	ErrAuthFailed = errors.New("locked: enclave authentication failed")
)

// Enclave holds an AES-256-GCM key exclusively inside an mlock'd Buffer and
// performs authenticated encryption and decryption directly between locked
// Buffers without materializing plaintext on the Go heap.
type Enclave struct {
	mu     sync.RWMutex
	key    *Buffer
	closed bool
}

// NewEnclave copies a 32-byte AES-256 key into a locked Buffer and wipes
// keyBytes unconditionally (including on validation or mlock failure).
func NewEnclave(keyBytes []byte) (*Enclave, error) {
	defer wipe(keyBytes)

	if len(keyBytes) != EnclaveKeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKeySize, len(keyBytes), EnclaveKeySize)
	}

	keyBuf, err := NewFromBytes(keyBytes)
	if err != nil {
		return nil, err
	}
	return &Enclave{key: keyBuf}, nil
}

// IsClosed reports whether the Enclave has been closed and its key wiped.
func (e *Enclave) IsClosed() bool {
	if e == nil {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.closed
}

// Close wipes and unmaps the Enclave's locked key Buffer. Safe to call multiple times.
func (e *Enclave) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return nil
	}
	e.closed = true
	var err error
	if e.key != nil {
		err = e.key.Destroy()
		e.key = nil
	}
	return err
}

// Seal encrypts plain using AES-256-GCM with a fresh 96-bit random nonce and
// optional AAD, writing nonce || ciphertext || tag directly into a new locked
// Buffer. Neither plain nor the key ever enters the Go heap.
func (e *Enclave) Seal(plain *Buffer, aad []byte) (*Buffer, error) {
	if e == nil {
		return nil, ErrEnclaveClosed
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, ErrBufferDestroyed
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.key == nil {
		return nil, ErrEnclaveClosed
	}

	var sealedOut *Buffer
	err := e.key.Reveal(func(keyRaw []byte) error {
		block, err := aes.NewCipher(keyRaw)
		if err != nil {
			return fmt.Errorf("locked: aes cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("locked: gcm mode: %w", err)
		}

		return plain.Reveal(func(plainRaw []byte) error {
			nonceSize := gcm.NonceSize()
			totalSize := nonceSize + len(plainRaw) + gcm.Overhead()

			out, err := New(totalSize)
			if err != nil {
				return err
			}

			revealErr := out.Reveal(func(outRaw []byte) error {
				nonce := outRaw[:nonceSize]
				if _, err := rand.Read(nonce); err != nil {
					return fmt.Errorf("locked: generate nonce: %w", err)
				}
				// Append ciphertext+tag directly into outRaw[nonceSize:] in-place.
				gcm.Seal(outRaw[:nonceSize], nonce, plainRaw, aad)
				return nil
			})
			if revealErr != nil {
				_ = out.Destroy()
				return revealErr
			}

			sealedOut = out
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return sealedOut, nil
}

// Open verifies the GCM tag (including AAD) and decrypts sealed (nonce || ciphertext || tag)
// directly into a newly allocated locked Buffer without materializing plaintext on the heap.
func (e *Enclave) Open(sealed *Buffer, aad []byte) (*Buffer, error) {
	if e == nil {
		return nil, ErrEnclaveClosed
	}
	if sealed == nil || sealed.IsDestroyed() {
		return nil, ErrBufferDestroyed
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.key == nil {
		return nil, ErrEnclaveClosed
	}

	var plainOut *Buffer
	err := e.key.Reveal(func(keyRaw []byte) error {
		block, err := aes.NewCipher(keyRaw)
		if err != nil {
			return fmt.Errorf("locked: aes cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("locked: gcm mode: %w", err)
		}

		return sealed.Reveal(func(sealedRaw []byte) error {
			nonceSize := gcm.NonceSize()
			minLen := nonceSize + gcm.Overhead()
			if len(sealedRaw) < minLen {
				return fmt.Errorf("%w: got %d bytes, minimum %d", ErrInvalidCiphertext, len(sealedRaw), minLen)
			}

			plainLen := len(sealedRaw) - minLen
			out, err := New(plainLen)
			if err != nil {
				return err
			}

			revealErr := out.Reveal(func(outRaw []byte) error {
				nonce := sealedRaw[:nonceSize]
				ciphertext := sealedRaw[nonceSize:]
				if _, err := gcm.Open(outRaw[:0], nonce, ciphertext, aad); err != nil {
					return fmt.Errorf("%w: %w", ErrAuthFailed, err)
				}
				return nil
			})
			if revealErr != nil {
				_ = out.Destroy()
				return revealErr
			}

			plainOut = out
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return plainOut, nil
}
