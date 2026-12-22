package secret

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// versionedFakeVault extends fakeVault with VersionStore tracking.
type versionedFakeVault struct {
	*fakeVault
	mu       sync.Mutex
	version  int
	puts     int
	rotates  int
	putErr   error
	versions map[string][]VersionInfo
	store    map[string]map[string][]byte
}

func newVersionedFakeVault(name string) *versionedFakeVault {
	return &versionedFakeVault{
		fakeVault: &fakeVault{
			name:  name,
			blobs: make(map[string][]byte),
		},
		versions: make(map[string][]VersionInfo),
		store:    make(map[string]map[string][]byte),
	}
}

func (w *versionedFakeVault) recordVersion(key string, copied []byte) string {
	w.version++
	ver := fmt.Sprintf("v%d", w.version)
	w.versions[key] = append(w.versions[key], VersionInfo{ID: ver, CreatedAt: time.Now().UTC()})
	if w.store[key] == nil {
		w.store[key] = make(map[string][]byte)
	}
	w.store[key][ver] = copied
	w.fakeVault.mu.Lock()
	w.fakeVault.blobs[key] = copied
	w.fakeVault.mu.Unlock()
	return ver
}

func (w *versionedFakeVault) Put(_ context.Context, ref Ref, value *Buffer) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.putErr != nil {
		return w.putErr
	}
	var copied []byte
	if err := value.Reveal(func(raw []byte) error {
		copied = bytes.Clone(raw)
		return nil
	}); err != nil {
		return err
	}
	w.puts++
	w.recordVersion(ref.Key, copied)
	return nil
}

func (w *versionedFakeVault) Rotate(_ context.Context, ref Ref, value *Buffer) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.putErr != nil {
		return "", w.putErr
	}
	var copied []byte
	if err := value.Reveal(func(raw []byte) error {
		copied = bytes.Clone(raw)
		return nil
	}); err != nil {
		return "", err
	}
	w.rotates++
	return w.recordVersion(ref.Key, copied), nil
}

func (w *versionedFakeVault) ListVersions(_ context.Context, ref Ref) ([]VersionInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	infos := w.versions[ref.Key]
	if len(infos) == 0 {
		return nil, fmt.Errorf("%w: versionedFakeVault: unknown key", ErrSecretNotFound)
	}
	out := make([]VersionInfo, len(infos))
	copy(out, infos)
	return out, nil
}

func (w *versionedFakeVault) DeleteVersion(_ context.Context, ref Ref, version string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	infos := w.versions[ref.Key]
	for i, info := range infos {
		if info.ID == version {
			w.versions[ref.Key] = append(infos[:i], infos[i+1:]...)
			delete(w.store[ref.Key], version)
			return nil
		}
	}
	return errors.New("versionedFakeVault: unknown version")
}

func TestDefaultGeneratorProducesLockedBase64URLSecret(t *testing.T) {
	gen := DefaultGenerator()
	buf, err := gen(context.Background())
	if err != nil {
		t.Fatalf("DefaultGenerator: %v", err)
	}
	if buf == nil {
		t.Fatal("DefaultGenerator returned nil buffer")
	}
	defer func() { _ = buf.Destroy() }()

	wantLen := base64.RawURLEncoding.EncodedLen(defaultGeneratedEntropyBytes)
	if buf.Len() != wantLen {
		t.Fatalf("buffer len = %d, want %d", buf.Len(), wantLen)
	}

	var decoded []byte
	if err := buf.Reveal(func(raw []byte) error {
		var decErr error
		decoded, decErr = base64.RawURLEncoding.DecodeString(string(raw))
		return decErr
	}); err != nil {
		t.Fatalf("Reveal / base64url decode: %v", err)
	}
	if len(decoded) != defaultGeneratedEntropyBytes {
		t.Fatalf("decoded entropy len = %d, want %d", len(decoded), defaultGeneratedEntropyBytes)
	}
	allZero := true
	for _, b := range decoded {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("DefaultGenerator produced all-zero entropy")
	}
}

func TestHubRotateFanOutUpdatesCacheAndNotifies(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	primary := newVersionedFakeVault("primary")
	replica := newVersionedFakeVault("replica")
	if err := hub.Register(primary); err != nil {
		t.Fatalf("Register primary: %v", err)
	}
	if err := hub.Register(replica); err != nil {
		t.Fatalf("Register replica: %v", err)
	}
	if err := hub.SetDefault("primary"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	var events []Event
	var evMu sync.Mutex
	unsub := hub.Subscribe(Ref{Key: "db/password"}, func(ev Event) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	})
	defer unsub()

	customGen := func(_ context.Context) (*Buffer, error) {
		return NewBuffer([]byte("rotated-secret-2026"))
	}

	// Unowned ref may use Hub.Rotate with explicit generator and fan-out.
	ref := Ref{Key: "db/password"}
	if err := hub.Rotate(context.Background(), ref, customGen, "primary", "replica"); err != nil {
		t.Fatalf("Rotate (initial): %v", err)
	}
	if primary.puts != 1 || replica.puts != 1 || primary.rotates != 0 || replica.rotates != 0 {
		t.Fatalf("initial write should use Put: primary=(%d/%d) replica=(%d/%d)", primary.puts, primary.rotates, replica.puts, replica.rotates)
	}

	for _, v := range []*versionedFakeVault{primary, replica} {
		v.fakeVault.mu.Lock()
		stored := v.fakeVault.blobs["db/password"]
		v.fakeVault.mu.Unlock()
		if !bytes.HasPrefix(stored, []byte("spa1|")) {
			t.Fatalf("%s stored non-envelope payload: %q", v.name, stored)
		}
		if bytes.Contains(stored, []byte("rotated-secret-2026")) {
			t.Fatalf("%s stored raw plaintext!", v.name)
		}
	}

	// Second call: replacement version uses Rotate with Hub-sealed ciphertext.
	if err := hub.Rotate(context.Background(), ref, customGen, "primary", "replica"); err != nil {
		t.Fatalf("Rotate (replacement): %v", err)
	}
	if primary.rotates != 1 || replica.rotates != 1 {
		t.Fatalf("replacement write should use Rotate: primary=%d replica=%d", primary.rotates, replica.rotates)
	}

	// Register a module owning primary/db/password AFTER unowned Rotate:
	// now direct Hub.Rotate must fail closed with ErrDuplicateModuleRef,
	// and RotateFor + OpCall must consume from updated cache (0 backend Gets).
	op := &fakeOp{name: "echo", ref: Ref{Adaptor: "primary", Key: "db/password"}, out: []byte("val:")}
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := hub.Rotate(context.Background(), Ref{Adaptor: "primary", Key: "db/password"}, customGen); !errors.Is(err, ErrDuplicateModuleRef) {
		t.Fatalf("direct Rotate on module-owned ref = %v, want ErrDuplicateModuleRef", err)
	}

	primary.calls.Store(0)
	call := NewOpCall(context.Background(), nil)
	if err := runner.Exec(call); err != nil {
		t.Fatalf("Exec primary: %v", err)
	}
	call.WatchResult(func(res OpResult, err error) {
		if err != nil || string(res.Out) != "val:" {
			t.Fatalf("Exec primary result = (%q, %v), want (\"val:\", nil)", res.Out, err)
		}
	})
	if op.saw != "rotated-secret-2026" {
		t.Fatalf("op saw %q, want the rotated plaintext inside its scope", op.saw)
	}
	if got := primary.calls.Load(); got != 0 {
		t.Fatalf("primary Get calls = %d, want 0 (served from updated cache)", got)
	}

	evMu.Lock()
	defer evMu.Unlock()
	if len(events) != 4 {
		t.Fatalf("received %d events, want 4", len(events))
	}
	for _, ev := range events {
		if ev.Reason != EventRotatePush {
			t.Fatalf("event reason = %q, want %q", ev.Reason, EventRotatePush)
		}
		if ev.NewVersion == "" {
			t.Fatalf("event NewVersion must be non-empty: %+v", ev)
		}
	}
}

func TestHubRelayZeroPlaintextPassthrough(t *testing.T) {
	master := newTestMaster(t)
	srcRef := Ref{Adaptor: "src", Key: "api/token"}
	sealed := sealForTest(t, srcRef, master, "relay-secret-value")

	src := &fakeVault{name: "src", blobs: map[string][]byte{"api/token": bytes.Clone(sealed)}}
	dst := newVersionedFakeVault("dst")

	var keyLoads atomic.Int32
	countingProvider := &countingKeyProvider{
		keyID: "unrelated-key-id",
		key:   master,
		loads: &keyLoads,
	}

	hub, err := New(WithKeyProvider(countingProvider))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	if err := hub.Register(src); err != nil {
		t.Fatalf("Register src: %v", err)
	}
	if err := hub.Register(dst); err != nil {
		t.Fatalf("Register dst: %v", err)
	}

	if err := hub.Relay(context.Background(), srcRef, Ref{Adaptor: "dst", Key: "api/token"}); err != nil {
		t.Fatalf("Relay: %v", err)
	}
	if got := keyLoads.Load(); got != 0 {
		t.Fatalf("KeyProvider.Load called %d times during Relay, want 0", got)
	}

	dst.fakeVault.mu.Lock()
	relayedBlob := dst.fakeVault.blobs["api/token"]
	dst.fakeVault.mu.Unlock()
	if !bytes.Equal(relayedBlob, sealed) {
		t.Fatalf("relayed ciphertext %q != original sealed blob %q", relayedBlob, sealed)
	}

	err = hub.Relay(context.Background(), srcRef, Ref{Adaptor: "dst", Key: "other/token"})
	if !errors.Is(err, ErrAADVerifyFailed) {
		t.Fatalf("cross-key Relay: want ErrAADVerifyFailed, got %v", err)
	}
}

type countingKeyProvider struct {
	keyID string
	key   []byte
	loads *atomic.Int32
}

func (c *countingKeyProvider) KeyID() string { return c.keyID }
func (c *countingKeyProvider) Load(_ context.Context) (*Buffer, error) {
	c.loads.Add(1)
	return NewBuffer(bytes.Clone(c.key))
}
