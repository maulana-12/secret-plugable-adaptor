// Package trial is a deliberately out-of-tree trial: it lives in its own Go
// module (see go.mod) and imports ONLY the public API of
// secret-plugable-adaptor. It demonstrates a third-party vault adaptor
// (Get, Put, Rotate, optional VersionStore) and module adaptor (OpAdaptor).
package trial

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// ErrNotFound is returned when a key or version does not exist in the trial vault.
var ErrNotFound = errors.New("trial: key not found")

type storedVersion struct {
	id        string
	createdAt time.Time
}

// Adaptor is a file-backed trial vault adaptor owned by "the third party".
type Adaptor struct {
	name string
	dir  string

	mu       sync.Mutex
	seq      uint64
	versions map[string][]storedVersion
}

// New creates a trial adaptor storing opaque blobs per key+version under dir.
func New(name, dir string) (*Adaptor, error) {
	if name == "" {
		return nil, errors.New("trial: adaptor name is required")
	}
	if dir == "" {
		return nil, errors.New("trial: storage dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("trial: create storage dir: %w", err)
	}
	return &Adaptor{
		name:     name,
		dir:      dir,
		versions: make(map[string][]storedVersion),
	}, nil
}

// Name implements secret.Adaptor.
func (a *Adaptor) Name() string { return a.name }

func (a *Adaptor) path(key, version string) string {
	return filepath.Join(a.dir, hex.EncodeToString([]byte(key))+"_"+hex.EncodeToString([]byte(version))+".blob")
}

// Get implements secret.Adaptor: return the stored opaque bytes untouched.
func (a *Adaptor) Get(_ context.Context, ref secret.Ref) ([]byte, error) {
	a.mu.Lock()
	entries := a.versions[ref.Key]
	if len(entries) == 0 {
		a.mu.Unlock()
		return nil, fmt.Errorf("%w: %w: %q", secret.ErrSecretNotFound, ErrNotFound, ref.Key)
	}
	version := ref.Version
	if version == "" {
		version = entries[len(entries)-1].id
	} else {
		found := false
		for _, e := range entries {
			if e.id == version {
				found = true
				break
			}
		}
		if !found {
			a.mu.Unlock()
			return nil, fmt.Errorf("%w: %q version %q", ErrNotFound, ref.Key, version)
		}
	}
	a.mu.Unlock()

	b, err := os.ReadFile(a.path(ref.Key, version))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q version %q", ErrNotFound, ref.Key, version)
		}
		return nil, fmt.Errorf("trial: read %q: %w", ref.Key, err)
	}
	return b, nil
}

func (a *Adaptor) writeVersion(key, explicitVersion string, value *secret.Buffer) (string, error) {
	if value == nil || value.IsDestroyed() {
		return "", secret.ErrBufferDestroyed
	}
	var blob []byte
	if err := value.Reveal(func(raw []byte) error {
		blob = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		return "", err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	version := explicitVersion
	if version == "" {
		a.seq++
		version = fmt.Sprintf("v%d", a.seq)
	}
	if err := os.WriteFile(a.path(key, version), blob, 0o600); err != nil {
		return "", fmt.Errorf("trial: write %q: %w", key, err)
	}
	a.versions[key] = append(a.versions[key], storedVersion{
		id:        version,
		createdAt: time.Now().UTC(),
	})
	return version, nil
}

// Put implements secret.Adaptor for initial storage of opaque spa1 ciphertext.
func (a *Adaptor) Put(_ context.Context, ref secret.Ref, value *secret.Buffer) error {
	_, err := a.writeVersion(ref.Key, ref.Version, value)
	return err
}

// Rotate implements secret.Adaptor for replacing a secret version with Hub-sealed ciphertext.
func (a *Adaptor) Rotate(_ context.Context, ref secret.Ref, value *secret.Buffer) (string, error) {
	return a.writeVersion(ref.Key, "", value)
}

// ListVersions implements secret.VersionStore (oldest first).
func (a *Adaptor) ListVersions(_ context.Context, ref secret.Ref) ([]secret.VersionInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entries := a.versions[ref.Key]
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: %w: %q", secret.ErrSecretNotFound, ErrNotFound, ref.Key)
	}
	out := make([]secret.VersionInfo, len(entries))
	for i, e := range entries {
		out[i] = secret.VersionInfo{ID: e.id, CreatedAt: e.createdAt}
	}
	return out, nil
}

// DeleteVersion implements secret.VersionStore.
func (a *Adaptor) DeleteVersion(_ context.Context, ref secret.Ref, version string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	entries := a.versions[ref.Key]
	for i, e := range entries {
		if e.id == version {
			a.versions[ref.Key] = append(entries[:i], entries[i+1:]...)
			_ = os.Remove(a.path(ref.Key, version))
			return nil
		}
	}
	return fmt.Errorf("%w: %q version %q", ErrNotFound, ref.Key, version)
}

// ReportOp is a trial module adapter (secret.OpAdaptor).
type ReportOp struct{}

func (ReportOp) Name() string               { return "trial-report" }
func (ReportOp) Ref() secret.Ref            { return secret.Ref{Key: "trial/report"} }
func (ReportOp) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}
}
func (ReportOp) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

func (ReportOp) Run(_ context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	length := plain.Len()
	out := fmt.Sprintf("trial-report input=%q secret-length=%d", string(in), length)
	return []byte(out), nil
}
