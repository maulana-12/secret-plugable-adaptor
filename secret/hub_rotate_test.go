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
)

// writableFakeVault extends fakeVault with Writer and Versioner capabilities.
type writableFakeVault struct {
	*fakeVault
	mu      sync.Mutex
	version int
	puts    int
	putErr  error
}

func newWritableFakeVault(name string) *writableFakeVault {
	return &writableFakeVault{
		fakeVault: &fakeVault{
			name:  name,
			blobs: make(map[string][]byte),
		},
	}
}

func (w *writableFakeVault) Put(_ context.Context, ref Ref, value *Buffer) error {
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
	w.version++
	w.puts++
	w.fakeVault.mu.Lock()
	w.fakeVault.blobs[ref.Key] = copied
	w.fakeVault.mu.Unlock()
	return nil
}

func (w *writableFakeVault) Version(_ context.Context, _ Ref) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return fmt.Sprintf("v%d", w.version), nil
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

	primary := newWritableFakeVault("primary")
	replica := newWritableFakeVault("replica")
	op := &fakeOp{name: "echo", out: []byte("val:")}

	if err := hub.Register(primary); err != nil {
		t.Fatalf("Register primary: %v", err)
	}
	if err := hub.Register(replica); err != nil {
		t.Fatalf("Register replica: %v", err)
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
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

	ref := Ref{Key: "db/password"}
	if err := hub.Rotate(context.Background(), ref, customGen, "primary", "replica"); err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	// Both backends received spa1 sealed ciphertext (never plaintext).
	for _, v := range []*writableFakeVault{primary, replica} {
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

	// Execute consumes from cache (0 backend Get calls) and sees rotated plaintext.
	res, err := hub.Execute(context.Background(), Ref{Adaptor: "primary", Key: "db/password"}, "echo", nil)
	if err != nil {
		t.Fatalf("Execute primary: %v", err)
	}
	if string(res) != "val:" {
		t.Fatalf("Execute primary result = %q, want %q (op contract: finished result, no plaintext echo)", res, "val:")
	}
	if op.saw != "rotated-secret-2026" {
		t.Fatalf("op saw %q, want the rotated plaintext inside its scope", op.saw)
	}
	if got := primary.calls.Load(); got != 0 {
		t.Fatalf("primary Get calls = %d, want 0 (served from updated cache)", got)
	}

	resRep, err := hub.Execute(context.Background(), Ref{Adaptor: "replica", Key: "db/password"}, "echo", nil)
	if err != nil {
		t.Fatalf("Execute replica: %v", err)
	}
	if string(resRep) != "val:" {
		t.Fatalf("Execute replica result = %q, want %q (op contract: finished result, no plaintext echo)", resRep, "val:")
	}
	if op.saw != "rotated-secret-2026" {
		t.Fatalf("replica op saw %q, want the rotated plaintext inside its scope", op.saw)
	}
	if got := replica.calls.Load(); got != 0 {
		t.Fatalf("replica Get calls = %d, want 0 (served from updated cache)", got)
	}

	evMu.Lock()
	defer evMu.Unlock()
	if len(events) != 2 {
		t.Fatalf("received %d events, want 2", len(events))
	}
	for _, ev := range events {
		if ev.Reason != EventRotatePush {
			t.Fatalf("event reason = %q, want %q", ev.Reason, EventRotatePush)
		}
		if ev.NewVersion != "v1" {
			t.Fatalf("event NewVersion = %q, want %q", ev.NewVersion, "v1")
		}
	}
}

func TestHubRotateRejectsReadOnlyTarget(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	readOnly := &fakeVault{name: "ro", blobs: map[string][]byte{}}
	if err := hub.Register(readOnly); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("ro"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	err = hub.Rotate(context.Background(), Ref{Key: "db/password"}, nil)
	if !errors.Is(err, ErrWriterNotSupported) {
		t.Fatalf("want ErrWriterNotSupported, got %v", err)
	}
}

func TestHubRelayZeroPlaintextPassthrough(t *testing.T) {
	master := newTestMaster(t)
	srcRef := Ref{Adaptor: "src", Key: "api/token"}
	sealed := sealForTest(t, srcRef, master, "relay-secret-value")

	src := &fakeVault{name: "src", blobs: map[string][]byte{"api/token": bytes.Clone(sealed)}}
	dst := newWritableFakeVault("dst")

	// Use a KeyProvider with a DIFFERENT keyID so we prove Relay never opens
	// the envelope (KeyProvider is never consulted during Relay).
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
		t.Fatalf("KeyProvider.Load called %d times during Relay, want 0 (zero-plaintext passthrough)", got)
	}

	dst.fakeVault.mu.Lock()
	relayedBlob := dst.fakeVault.blobs["api/token"]
	dst.fakeVault.mu.Unlock()
	if !bytes.Equal(relayedBlob, sealed) {
		t.Fatalf("relayed ciphertext %q != original sealed blob %q", relayedBlob, sealed)
	}

	// Cross-key transplant must fail closed (AAD is bound to Key).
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
