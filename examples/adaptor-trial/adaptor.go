// Package trial is a deliberately out-of-tree trial: it lives in its own Go
// module (see go.mod) and imports ONLY the public API of
// secret-plugable-adaptor. It exists to demonstrate the M4 exit criterion:
// a third-party vault adaptor and module adapter can be implemented in a
// foreign module without touching a single line of core, and pass the
// conformance kit unchanged.
//
// The adaptor is a tiny file-backed vault: each key maps to one file whose
// content is treated as an opaque envelope blob. It implements the required
// 2-method contract plus the optional Writer, Versioner, and Watcher
// capabilities via version tracking. The op adapter is a trivial
// length-reporting operation used for the ConformanceOp trial.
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

// ErrNotFound is returned when a key does not exist in the trial vault.
var ErrNotFound = errors.New("trial: key not found")

// Adaptor is a file-backed trial vault adaptor owned by "the third party".
type Adaptor struct {
	name string
	dir  string

	mu       sync.Mutex
	versions map[string]string
	watchers map[string]map[uint64]chan secret.Event
	nextID   uint64
}

// New creates a trial adaptor storing one blob per key under dir. The
// directory is created if missing. Blob bytes are NEVER interpreted: they
// are whatever the Hub handed over (opaque spa1 envelopes) or whatever the
// integrator seeded.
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
		versions: make(map[string]string),
		watchers: make(map[string]map[uint64]chan secret.Event),
	}, nil
}

// Name implements secret.Adaptor.
func (a *Adaptor) Name() string { return a.name }

func (a *Adaptor) path(key string) string {
	// Hex-encode the full logical key: filepath.Base would collide keys
	// such as "a/b" and "b" into one file.
	return filepath.Join(a.dir, hex.EncodeToString([]byte(key))+".blob")
}

// Get implements secret.Adaptor: return the stored opaque bytes untouched.
func (a *Adaptor) Get(_ context.Context, ref secret.Ref) ([]byte, error) {
	b, err := os.ReadFile(a.path(ref.Key))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q", ErrNotFound, ref.Key)
		}
		return nil, fmt.Errorf("trial: read %q: %w", ref.Key, err)
	}
	return b, nil
}

// Put implements secret.Writer: store the opaque bytes as a new version and
// notify watchers with a metadata-only event.
func (a *Adaptor) Put(_ context.Context, ref secret.Ref, value *secret.Buffer) error {
	if value == nil || value.IsDestroyed() {
		return secret.ErrBufferDestroyed
	}
	var blob []byte
	if err := value.Reveal(func(raw []byte) error {
		blob = append([]byte(nil), raw...) // copy out before writing
		return nil
	}); err != nil {
		return err
	}
	if err := os.WriteFile(a.path(ref.Key), blob, 0o600); err != nil {
		return fmt.Errorf("trial: write %q: %w", ref.Key, err)
	}

	a.mu.Lock()
	old := a.versions[ref.Key]
	version := time.Now().UTC().Format("20060102150405.000000000")
	a.versions[ref.Key] = version
	subs := a.snapshotWatchersLocked(ref.Key)
	a.emit(subs, secret.Event{
		Ref:        secret.Ref{Adaptor: a.name, Key: ref.Key, Version: version},
		OldVersion: old,
		NewVersion: version,
		Reason:     secret.EventNotify,
	})
	a.mu.Unlock()
	return nil
}

// Version implements secret.Versioner: report the stored version marker.
func (a *Adaptor) Version(_ context.Context, ref secret.Ref) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.versions[ref.Key]
	if !ok {
		return "", fmt.Errorf("%w: %q has no recorded version", ErrNotFound, ref.Key)
	}
	return v, nil
}

// Watch implements secret.Watcher: stream metadata-only events for ref.Key
// until stop is called or ctx is cancelled. Idempotent stop, ctx-aware.
func (a *Adaptor) Watch(ctx context.Context, ref secret.Ref) (
	events <-chan secret.Event, stop func() error, err error,
) {
	ch := make(chan secret.Event, 16)

	a.mu.Lock()
	a.nextID++
	id := a.nextID
	if a.watchers[ref.Key] == nil {
		a.watchers[ref.Key] = make(map[uint64]chan secret.Event)
	}
	a.watchers[ref.Key][id] = ch
	a.mu.Unlock()

	var once sync.Once
	stopFn := func() error {
		once.Do(func() { // idempotent: conformance calls stop twice
			a.mu.Lock()
			if subs, ok := a.watchers[ref.Key]; ok {
				delete(subs, id)
				if len(subs) == 0 {
					delete(a.watchers, ref.Key)
				}
			}
			a.mu.Unlock()
			close(ch)
		})
		return nil
	}
	if ctx != nil {
		go func() {
			<-ctx.Done()
			_ = stopFn()
		}()
	}
	return ch, stopFn, nil
}

func (a *Adaptor) snapshotWatchersLocked(key string) []chan secret.Event {
	subs := a.watchers[key]
	if len(subs) == 0 {
		return nil
	}
	out := make([]chan secret.Event, 0, len(subs))
	for _, ch := range subs {
		out = append(out, ch)
	}
	return out
}

// emit sends metadata-only events to watcher channels. It must be called
// while holding a.mu: stop() closes channels under the same lock, so a send
// can never race a close (send on closed channel panic). Sends are
// non-blocking so a slow watcher never stalls the backend.
func (a *Adaptor) emit(subs []chan secret.Event, ev secret.Event) {
	for _, ch := range subs {
		select {
		case ch <- ev: // metadata-only event
		default: // never block the backend on a slow watcher
		}
	}
}

// ReportOp is a trial module adapter (secret.OpAdaptor): the only external
// code that ever sees plaintext, inside the Hub's scoped reveal window. It
// returns a finished result — never raw plaintext.
type ReportOp struct{}

// Name implements secret.OpAdaptor.
func (ReportOp) Name() string { return "trial-report" }

// Run reports the plaintext length and the non-secret input, consuming the
// plaintext exclusively through the scoped Reveal callback.
func (ReportOp) Run(_ context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	length := plain.Len() // metadata is fine outside the reveal scope
	out := fmt.Sprintf("trial-report input=%q secret-length=%d", string(in), length)
	return []byte(out), nil
}
