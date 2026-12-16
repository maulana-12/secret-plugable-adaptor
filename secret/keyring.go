package secret

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// retiredKeyEntry holds a previously active master key in locked RAM so
// envelopes sealed under it can still be decrypted during a transition
// window, then wiped once retiredAt expires.
type retiredKeyEntry struct {
	keyID     string
	buf       *Buffer
	retiredAt time.Time
	expiresAt time.Time // zero means no expiry unless purged explicitly
}

func (r *retiredKeyEntry) expired(now time.Time) bool {
	if r == nil || r.buf == nil || r.buf.IsDestroyed() {
		return true
	}
	return !r.expiresAt.IsZero() && !now.Before(r.expiresAt)
}

func (r *retiredKeyEntry) destroy() error {
	if r == nil || r.buf == nil {
		return nil
	}
	err := r.buf.Destroy()
	r.buf = nil
	return err
}

// keyRing manages the single primary envelope key (used for sealing) and a
// set of retired envelope keys (used for dual-read decryption only) inside
// locked RAM. All key buffers are wiped on rotation, expiry, or Close.
type keyRing struct {
	mu      sync.RWMutex
	now     func() time.Time
	primary *retiredKeyEntry
	retired map[string]*retiredKeyEntry
	closed  bool
}

func newKeyRing(primaryID string, primaryBuf *Buffer) *keyRing {
	kr := &keyRing{
		now:     time.Now,
		retired: make(map[string]*retiredKeyEntry),
	}
	if primaryBuf != nil {
		kr.primary = &retiredKeyEntry{
			keyID: primaryID,
			buf:   primaryBuf,
		}
	}
	return kr
}

func cloneBuffer(src *Buffer) (*Buffer, error) {
	if src == nil || src.IsDestroyed() {
		return nil, ErrBufferDestroyed
	}
	var out *Buffer
	err := src.Reveal(func(raw []byte) error {
		dst, err := newLockedBuffer(len(raw))
		if err != nil {
			return err
		}
		if revealErr := dst.Reveal(func(dstRaw []byte) error {
			copy(dstRaw, raw)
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

// setPrimary installs or updates the active primary key. If an existing
// primary key had a different keyID and policy requires a transition window,
// it moves to retired[]; otherwise it is wiped immediately.
func (kr *keyRing) setPrimary(keyID string, keyBuf *Buffer, policy TransitionPolicy) error {
	if keyBuf == nil || keyBuf.IsDestroyed() {
		return ErrBufferDestroyed
	}
	validID, err := validateProviderKeyID(keyID)
	if err != nil {
		return err
	}

	kr.mu.Lock()
	defer kr.mu.Unlock()
	if kr.closed {
		return ErrHubClosed
	}

	currentTime := kr.now()
	if kr.primary != nil && kr.primary.buf != nil {
		if kr.primary.keyID != validID {
			if policy.Mode == TransitionDuration && policy.Duration > 0 {
				// Replace any prior retired entry with the same ID cleanly.
				if prev, ok := kr.retired[kr.primary.keyID]; ok {
					_ = prev.destroy()
				}
				kr.retired[kr.primary.keyID] = &retiredKeyEntry{
					keyID:     kr.primary.keyID,
					buf:       kr.primary.buf,
					retiredAt: currentTime,
					expiresAt: currentTime.Add(policy.Duration),
				}
			} else {
				_ = kr.primary.destroy()
			}
		} else {
			_ = kr.primary.destroy()
		}
	}

	kr.primary = &retiredKeyEntry{
		keyID: validID,
		buf:   keyBuf,
	}
	return nil
}

func (kr *keyRing) primaryKeyID() string {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.primary == nil {
		return ""
	}
	return kr.primary.keyID
}

// primaryClone returns a locked *locked.Buffer copy of the primary key for
// envelope sealing. Caller must Destroy the returned locked.Buffer.
func (kr *keyRing) primaryClone() (string, *locked.Buffer, error) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.closed {
		return "", nil, ErrHubClosed
	}
	if kr.primary == nil || kr.primary.buf == nil || kr.primary.buf.IsDestroyed() {
		return "", nil, fmt.Errorf("%w: no primary key in keyring", ErrKeyNotFound)
	}
	cp, err := cloneBuffer(kr.primary.buf)
	if err != nil {
		return "", nil, err
	}
	lb := cp.unwrapLocked()
	if lb == nil {
		_ = cp.Destroy()
		return "", nil, ErrBufferDestroyed
	}
	return kr.primary.keyID, lb, nil
}

// resolveForOpen looks up keyID across the primary key first, then non-expired
// retired keys (dual-read). Expired retired keys are wiped immediately.
func (kr *keyRing) resolveForOpen(keyID string) (*locked.Buffer, error) {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if kr.closed {
		return nil, ErrHubClosed
	}

	currentTime := kr.now()
	if kr.primary != nil && kr.primary.keyID == keyID {
		cp, err := cloneBuffer(kr.primary.buf)
		if err != nil {
			return nil, err
		}
		lb := cp.unwrapLocked()
		if lb == nil {
			_ = cp.Destroy()
			return nil, ErrBufferDestroyed
		}
		return lb, nil
	}

	entry, ok := kr.retired[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: key id %q not found in keyring", ErrKeyNotFound, keyID)
	}
	if entry.expired(currentTime) {
		_ = entry.destroy()
		delete(kr.retired, keyID)
		return nil, fmt.Errorf("%w: retired key %q expired at %s", ErrKeyNotFound, keyID, entry.expiresAt.UTC().Format(time.RFC3339))
	}

	cp, err := cloneBuffer(entry.buf)
	if err != nil {
		return nil, err
	}
	lb := cp.unwrapLocked()
	if lb == nil {
		_ = cp.Destroy()
		return nil, ErrBufferDestroyed
	}
	return lb, nil
}

// retireKey moves keyID into retired[] if it is currently primary (or ensures
// an existing retired entry has its expiry bounded by policy), wiping on expiry.
func (kr *keyRing) retireKey(keyID string, policy TransitionPolicy) error {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if kr.closed {
		return ErrHubClosed
	}

	currentTime := kr.now()
	if kr.primary != nil && kr.primary.keyID == keyID {
		if policy.Mode == TransitionImmediate {
			_ = kr.primary.destroy()
			kr.primary = nil
			return nil
		}
		var exp time.Time
		if policy.Mode == TransitionDuration && policy.Duration > 0 {
			exp = currentTime.Add(policy.Duration)
		}
		kr.retired[keyID] = &retiredKeyEntry{
			keyID:     keyID,
			buf:       kr.primary.buf,
			retiredAt: currentTime,
			expiresAt: exp,
		}
		kr.primary = nil
		return nil
	}

	if entry, ok := kr.retired[keyID]; ok {
		if policy.Mode == TransitionImmediate || entry.expired(currentTime) {
			_ = entry.destroy()
			delete(kr.retired, keyID)
			return nil
		}
		if policy.Mode == TransitionDuration && policy.Duration > 0 {
			candidateExp := currentTime.Add(policy.Duration)
			if entry.expiresAt.IsZero() || candidateExp.Before(entry.expiresAt) {
				entry.expiresAt = candidateExp
			}
		}
	}
	return nil
}

// purgeExpired wipes and deletes all retired keys whose transition window has
// elapsed as of now.
func (kr *keyRing) purgeExpired() int {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if kr.closed {
		return 0
	}
	currentTime := kr.now()
	wiped := 0
	for id, entry := range kr.retired {
		if entry.expired(currentTime) {
			_ = entry.destroy()
			delete(kr.retired, id)
			wiped++
		}
	}
	return wiped
}

func (kr *keyRing) close() error {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if kr.closed {
		return nil
	}
	kr.closed = true
	var firstErr error
	if kr.primary != nil {
		if err := kr.primary.destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		kr.primary = nil
	}
	for id, entry := range kr.retired {
		if err := entry.destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(kr.retired, id)
	}
	return firstErr
}

// ensure context import is available for future Keyring hooks.
var _ = context.Background
