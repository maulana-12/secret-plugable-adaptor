package secret

import (
	"errors"
	"sync"
)

// secretValue is the unexported internal lifecycle wrapper around a locked
// plaintext Buffer. Plaintext never crosses the public package boundary:
// secretValue exposes no String, GoString, Bytes, or Marshal methods and is
// destroyed immediately after scoped Hub execution completes (including on panic).
type secretValue struct {
	mu        sync.RWMutex
	buf       *Buffer
	ref       Ref
	version   string
	keyID     string
	destroyed bool
}

func newSecretValue(buf *Buffer, ref Ref, version, keyID string) (*secretValue, error) {
	if buf == nil || buf.IsDestroyed() {
		return nil, ErrBufferDestroyed
	}
	return &secretValue{
		buf:     buf,
		ref:     ref,
		version: version,
		keyID:   keyID,
	}, nil
}

func newSecretValueFromBytes(raw []byte, ref Ref, version, keyID string) (*secretValue, error) {
	buf, err := NewBuffer(raw)
	if err != nil {
		return nil, err
	}
	return &secretValue{
		buf:     buf,
		ref:     ref,
		version: version,
		keyID:   keyID,
	}, nil
}

// reveal grants scoped access to the locked *Buffer for Hub-internal operations
// (such as OpAdaptor.Run or built-in KMS ops). Fails closed with
// ErrBufferDestroyed once destroyed.
func (s *secretValue) reveal(fn func(plain *Buffer) error) error {
	if s == nil {
		return ErrBufferDestroyed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.destroyed || s.buf == nil || s.buf.IsDestroyed() {
		return ErrBufferDestroyed
	}
	if fn == nil {
		return errors.New("secret: nil reveal callback")
	}
	return fn(s.buf)
}

// revealBytes grants scoped access to the raw locked byte slice without
// copying it onto the Go heap.
func (s *secretValue) revealBytes(fn func(raw []byte) error) error {
	return s.reveal(func(plain *Buffer) error {
		return plain.Reveal(fn)
	})
}

// destroy wipes and unmaps the underlying locked Buffer and clears metadata.
// Safe to call multiple times.
func (s *secretValue) destroy() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.destroyed {
		return nil
	}
	s.destroyed = true

	var err error
	if s.buf != nil {
		err = s.buf.Destroy()
		s.buf = nil
	}
	s.ref = Ref{}
	s.version = ""
	s.keyID = ""
	return err
}

func (s *secretValue) isDestroyed() bool {
	if s == nil {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.destroyed || s.buf == nil || s.buf.IsDestroyed()
}

func (s *secretValue) meta() (Ref, string, string) {
	if s == nil {
		return Ref{}, "", ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ref, s.version, s.keyID
}
