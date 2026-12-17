package secret

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

const (
	testKeyID      = "k1"
	testMasterSize = 32
)

// fixedProvider is a minimal test KeyProvider: Load hands out a fresh
// copy so the source key survives NewBuffer's wipe.
type fixedProvider struct{ key []byte }

func (p fixedProvider) KeyID() string { return testKeyID }

func (p fixedProvider) Load(_ context.Context) (*Buffer, error) {
	return NewBuffer(bytes.Clone(p.key))
}

// fakeVault counts Get calls and serves canned blobs per key.
type fakeVault struct {
	name  string
	mu    sync.Mutex
	blobs map[string][]byte
	calls atomic.Int32
}

func (f *fakeVault) Name() string { return f.name }

func (f *fakeVault) Get(_ context.Context, ref Ref) ([]byte, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	blob, ok := f.blobs[ref.Key]
	if !ok {
		return nil, errors.New("fake: unknown key")
	}
	return bytes.Clone(blob), nil
}

// fakeOp records the plaintext it was scoped to see and returns a
// finished result derived from the non-secret input.
type fakeOp struct {
	name      string
	mu        sync.Mutex
	saw       string
	out       []byte
	panicFlag bool
	// echoPlain turns the op into a white-box probe that appends the
	// in-scope plaintext to its result. Internal tests only: production
	// ops must return finished results, never raw plaintext.
	echoPlain bool
}

func (f *fakeOp) Name() string { return f.name }

func (f *fakeOp) Run(_ context.Context, plain *Buffer, in []byte) ([]byte, error) {
	if f.panicFlag {
		panic("boom")
	}
	var echoed []byte
	if err := plain.Reveal(func(raw []byte) error {
		f.mu.Lock()
		f.saw = string(raw)
		if f.echoPlain {
			echoed = append(append([]byte(nil), f.out...), raw...)
		}
		f.mu.Unlock()
		return nil
	}); err != nil {
		return nil, err
	}
	if echoed != nil {
		return echoed, nil
	}
	return append(bytes.Clone(f.out), in...), nil
}

func newTestMaster(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, testMasterSize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func sealForTest(t *testing.T, ref Ref, master []byte, plaintext string) []byte {
	t.Helper()
	masterBuf, err := locked.NewFromBytes(bytes.Clone(master))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = masterBuf.Destroy() }()
	plainBuf, err := locked.NewFromBytes([]byte(plaintext))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = plainBuf.Destroy() }()
	blob, err := envelope.Seal(plainBuf, ref.Key, testKeyID, masterBuf)
	if err != nil {
		t.Fatalf("envelope.Seal: %v", err)
	}
	return blob
}

func newTestHub(t *testing.T, master []byte, opts ...Option) (*Hub, error) {
	t.Helper()
	return New(append([]Option{WithKeyProvider(fixedProvider{key: master})}, opts...)...)
}

func TestHubExecuteOpensEnvelopeAndCaches(t *testing.T) {
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"db/password": sealed}}
	op := &fakeOp{name: "noop", out: []byte("done:")}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := hub.SetDefault("fake"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	result, err := hub.Execute(context.Background(), ref, "noop", []byte("first"))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if string(result) != "done:first" {
		t.Fatalf("result = %q, want %q", result, "done:first")
	}
	if op.saw != "s3cret-value" {
		t.Fatalf("op saw %q, want the opened plaintext", op.saw)
	}
	if got := vault.calls.Load(); got != 1 {
		t.Fatalf("Get calls after miss = %d, want 1", got)
	}

	// Second execution must hit the ciphertext cache: no new backend call.
	if _, err := hub.Execute(context.Background(), ref, "noop", []byte("second")); err != nil {
		t.Fatalf("Execute #2: %v", err)
	}
	if got := vault.calls.Load(); got != 1 {
		t.Fatalf("Get calls after hit = %d, want still 1", got)
	}
}

func TestHubExecuteErrorPaths(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	if _, err := hub.Execute(context.Background(), Ref{Key: "k"}, "noop", nil); !errors.Is(err, ErrNoDefaultAdaptor) {
		t.Fatalf("want ErrNoDefaultAdaptor, got %v", err)
	}
	if err := hub.Register(&fakeVault{name: "fake"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.RegisterOp(&fakeOp{name: "noop"}); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := hub.Register(&fakeVault{name: "fake"}); !errors.Is(err, ErrDuplicateAdaptor) {
		t.Fatalf("want ErrDuplicateAdaptor, got %v", err)
	}
	if err := hub.RegisterOp(&fakeOp{name: "noop"}); !errors.Is(err, ErrDuplicateOp) {
		t.Fatalf("want ErrDuplicateOp, got %v", err)
	}
	if _, err := hub.Execute(context.Background(), Ref{Adaptor: "ghost", Key: "k"}, "noop", nil); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("want ErrAdaptorNotFound, got %v", err)
	}
	if _, err := hub.Execute(context.Background(), Ref{Adaptor: "fake", Key: "k"}, "ghost-op", nil); !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("want ErrOpNotFound, got %v", err)
	}
}

func TestHubOpPanicRecoveredAndWiped(t *testing.T) {
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"db/password": sealed}}
	boom := &fakeOp{name: "boom", panicFlag: true}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	_ = hub.Register(vault)
	_ = hub.RegisterOp(boom)
	_ = hub.SetDefault("fake")

	_, err = hub.Execute(context.Background(), ref, "boom", nil)
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("want recovered panic error, got %v", err)
	}

	ok := &fakeOp{name: "noop", out: []byte("ok:")}
	_ = hub.RegisterOp(ok)
	if _, err := hub.Execute(context.Background(), ref, "noop", nil); err != nil {
		t.Fatalf("hub must stay usable after op panic: %v", err)
	}
}

func TestHubRefreshForcesRefetch(t *testing.T) {
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"db/password": sealed}}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	_ = hub.Register(vault)
	_ = hub.SetDefault("fake")

	changed, err := hub.Refresh(context.Background(), ref)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if changed {
		t.Fatal("first Refresh with empty cache must report changed=false")
	}

	vault.mu.Lock()
	vault.blobs["db/password"] = sealForTest(t, ref, master, "rotated-value")
	vault.mu.Unlock()

	changed, err = hub.Refresh(context.Background(), ref)
	if err != nil {
		t.Fatalf("Refresh #2: %v", err)
	}
	if !changed {
		t.Fatal("Refresh after backend rotation must report changed=true")
	}

	op := &fakeOp{name: "noop"}
	_ = hub.RegisterOp(op)
	if _, err := hub.Execute(context.Background(), ref, "noop", nil); err != nil {
		t.Fatalf("Execute after Refresh: %v", err)
	}
	if op.saw != "rotated-value" {
		t.Fatalf("op saw %q, want refreshed value", op.saw)
	}
	if got := vault.calls.Load(); got != 2 {
		t.Fatalf("Get calls = %d, want 2 (refresh bypasses cache)", got)
	}
}

func TestHubSubscribeMetadataAndRecovery(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithSubscriberTimeout(50*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	var mu sync.Mutex
	received := 0
	slow := 0
	slowDone := make(chan struct{})
	unsubPanic := hub.Subscribe(Ref{Adaptor: "fake", Key: "db/password"}, func(Event) {
		panic("subscriber exploded")
	})
	unsubSlow := hub.Subscribe(Ref{Key: "db/password"}, func(Event) {
		defer close(slowDone)
		time.Sleep(250 * time.Millisecond)
		mu.Lock()
		slow++
		mu.Unlock()
	})
	var unsubFast func()
	unsubFast = hub.Subscribe(Ref{Key: "db/password"}, func(ev Event) {
		mu.Lock()
		received++
		mu.Unlock()
		if ev.NewVersion != "v2" || ev.Reason != EventNotify {
			t.Errorf("event metadata mismatch: %+v", ev)
		}
		if ev.Ref.Key != "db/password" {
			t.Errorf("event ref mismatch: %+v", ev.Ref)
		}
	})
	_ = unsubPanic
	_ = unsubSlow
	_ = unsubFast

	start := time.Now()
	hub.dispatchEvent(Event{
		Ref:        Ref{Adaptor: "fake", Key: "db/password"},
		OldVersion: "v1",
		NewVersion: "v2",
		Reason:     EventNotify,
	})
	elapsed := time.Since(start)
	if elapsed >= 200*time.Millisecond {
		t.Fatalf("dispatch blocked on slow subscriber for %v", elapsed)
	}

	select {
	case <-slowDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow subscriber goroutine to finish")
	}

	mu.Lock()
	defer mu.Unlock()
	if slow != 1 {
		t.Fatalf("slow subscriber ran %d times, want 1", slow)
	}
	if received != 1 {
		t.Fatalf("fast subscriber ran %d times, want 1", received)
	}
}

func TestHubUnsubscribe(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	var count atomic.Int32
	unsub := hub.Subscribe(Ref{Key: "db/password"}, func(Event) { count.Add(1) })
	unsub()
	hub.dispatchEvent(Event{Ref: Ref{Adaptor: "fake", Key: "db/password"}, NewVersion: "v2", Reason: EventNotify})
	if got := count.Load(); got != 0 {
		t.Fatalf("unsubscribed subscriber ran %d times", got)
	}
}

func TestHubCloseFailClosed(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = hub.Register(&fakeVault{name: "fake"})
	_ = hub.RegisterOp(&fakeOp{name: "noop"})
	_ = hub.SetDefault("fake")

	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("second Close must be a no-op, got %v", err)
	}
	if _, err := hub.Execute(context.Background(), Ref{Key: "k"}, "noop", nil); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if err := hub.Register(&fakeVault{name: "fake"}); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if err := hub.SetDefault("fake"); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	unsub := hub.Subscribe(Ref{Key: "k"}, func(Event) {})
	unsub() // no-op unsubscribe from a closed hub must not panic
}

func TestHubPlaintextBreakGlassPolicy(t *testing.T) {
	ref := Ref{Key: "legacy/password"}
	raw := []byte("raw-value-served-un-enveloped")

	// Without the explicit policy, a non-envelope payload must be rejected.
	strict := &fakeVault{name: "fake", blobs: map[string][]byte{"legacy/password": bytes.Clone(raw)}}
	hubNoPolicy, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = hubNoPolicy.Register(strict)
	_ = hubNoPolicy.RegisterOp(&fakeOp{name: "noop"})
	_ = hubNoPolicy.SetDefault("fake")
	if _, err := hubNoPolicy.Execute(context.Background(), ref, "noop", nil); err == nil {
		t.Fatal("non-envelope payload must fail closed without break-glass policy")
	}
	_ = hubNoPolicy.Close()

	// With the explicit policy, the raw payload is served and cached.
	policyHub, err := newTestHub(t, newTestMaster(t), WithPlaintextRefs(Ref{Adaptor: "fake", Key: "legacy/password"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = policyHub.Close() }()

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"legacy/password": bytes.Clone(raw)}}
	op := &fakeOp{name: "noop", out: []byte("done:")}
	_ = policyHub.Register(vault)
	_ = policyHub.RegisterOp(op)
	_ = policyHub.SetDefault("fake")

	if _, err := policyHub.Execute(context.Background(), ref, "noop", nil); err != nil {
		t.Fatalf("Execute with break-glass policy: %v", err)
	}
	if op.saw != string(raw) {
		t.Fatalf("op saw %q, want raw value", op.saw)
	}
	// Cached raw entry: no second backend call.
	if _, err := policyHub.Execute(context.Background(), ref, "noop", nil); err != nil {
		t.Fatalf("Execute #2: %v", err)
	}
	if got := vault.calls.Load(); got != 1 {
		t.Fatalf("Get calls = %d, want 1 (plaintext entry cached)", got)
	}
}

func TestHubOptionValidation(t *testing.T) {
	if _, err := New(WithKeyProvider(nil)); err == nil {
		t.Fatal("nil key provider must be rejected")
	}
	if _, err := New(WithMaxPayloadSize(-1)); err == nil {
		t.Fatal("negative max payload must be rejected")
	}
	if _, err := New(WithSubscriberTimeout(0)); err == nil {
		t.Fatal("zero subscriber timeout must be rejected")
	}
}

func TestHubEnvelopeReturnsOpaqueBlob(t *testing.T) {
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"db/password": sealed}}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("fake"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	// Envelope returns the exact backend bytes without opening them:
	// zero-plaintext holds even though a KeyProvider is configured.
	got, err := hub.Envelope(context.Background(), ref)
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	if !bytes.Equal(got, sealed) {
		t.Fatal("Envelope must return the exact backend bytes")
	}

	// Absent key fails closed.
	if _, err := hub.Envelope(context.Background(), Ref{Key: "absent"}); err == nil {
		t.Fatal("Envelope on absent key must fail")
	}

	// Unknown adaptor fails closed.
	if _, err := hub.Envelope(context.Background(), Ref{Adaptor: "nope", Key: "db/password"}); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("Envelope unknown adaptor = %v, want ErrAdaptorNotFound", err)
	}

	// Closed hub fails closed.
	_ = hub.Close()
	if _, err := hub.Envelope(context.Background(), ref); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("Envelope on closed hub = %v, want ErrHubClosed", err)
	}
}
