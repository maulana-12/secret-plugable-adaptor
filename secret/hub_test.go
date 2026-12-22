package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

type fixedProvider struct{ key []byte }

func (p fixedProvider) KeyID() string { return testKeyID }
func (p fixedProvider) Load(_ context.Context) (*Buffer, error) {
	return NewBuffer(bytes.Clone(p.key))
}

// fakeVault implements the 4-method Adaptor contract for unit tests.
type fakeVault struct {
	name  string
	mu    sync.Mutex
	blobs map[string][]byte
	seq   int
	calls atomic.Int32
}

func (f *fakeVault) Name() string { return f.name }

func (f *fakeVault) Get(_ context.Context, ref Ref) ([]byte, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	blob, ok := f.blobs[ref.Key]
	if !ok {
		return nil, fmt.Errorf("%w: fake: unknown key", ErrSecretNotFound)
	}
	return bytes.Clone(blob), nil
}

func (f *fakeVault) Put(_ context.Context, ref Ref, value *Buffer) error {
	if value == nil || value.IsDestroyed() {
		return ErrBufferDestroyed
	}
	var copied []byte
	if err := value.Reveal(func(raw []byte) error {
		copied = bytes.Clone(raw)
		return nil
	}); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.blobs == nil {
		f.blobs = make(map[string][]byte)
	}
	f.seq++
	f.blobs[ref.Key] = copied
	return nil
}

func (f *fakeVault) Rotate(_ context.Context, ref Ref, value *Buffer) (string, error) {
	if err := f.Put(context.Background(), ref, value); err != nil {
		return "", err
	}
	f.mu.Lock()
	ver := fmt.Sprintf("v%d", f.seq)
	f.mu.Unlock()
	return ver, nil
}

// fakeOp implements the M7 OpAdaptor contract for unit tests.
type fakeOp struct {
	name      string
	ref       Ref
	spec      SecretSpec
	lifecycle LifecyclePolicy

	mu        sync.Mutex
	saw       string
	out       []byte
	panicFlag bool
	echoPlain bool
}

func (f *fakeOp) Name() string { return f.name }

func (f *fakeOp) Ref() Ref {
	if f.ref.Key == "" {
		return Ref{Key: "svc/" + f.name}
	}
	return f.ref
}

func (f *fakeOp) SecretSpec() SecretSpec {
	if f.spec.isZero() {
		return SecretSpec{EntropyBits: 256, Format: SecretFormatRaw}
	}
	return f.spec
}

func (f *fakeOp) Lifecycle() LifecyclePolicy {
	if f.lifecycle.MaxKeep == 0 {
		return LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
	}
	return f.lifecycle
}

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

func TestHubOpCallOpensEnvelopeCachesAndSingleUse(t *testing.T) {
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"db/password": sealed}}
	op := &fakeOp{name: "noop", ref: ref, out: []byte("done:")}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := hub.SetDefault("fake"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	call1 := NewOpCall(context.Background(), []byte("first"))
	// Register WatchResult BEFORE Exec in a goroutine to verify no lost wakeups.
	var gotRes OpResult
	var gotErr error
	watched := make(chan struct{})
	go func() {
		call1.WatchResult(func(res OpResult, err error) {
			gotRes, gotErr = res, err
			close(watched)
		})
	}()

	if err := runner.Exec(call1); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	<-watched
	if gotErr != nil || string(gotRes.Out) != "done:first" {
		t.Fatalf("WatchResult = (%q, %v), want (\"done:first\", nil)", gotRes.Out, gotErr)
	}
	if op.saw != "s3cret-value" {
		t.Fatalf("op saw %q, want the opened plaintext", op.saw)
	}
	if got := vault.calls.Load(); got != 1 {
		t.Fatalf("Get calls after miss = %d, want 1", got)
	}

	// Reusing the same OpCall instance must fail closed.
	if err := runner.Exec(call1); !errors.Is(err, ErrCallAlreadyExecuted) {
		t.Fatalf("reused OpCall err = %v, want ErrCallAlreadyExecuted", err)
	}

	// Second distinct OpCall hits ciphertext cache (no new backend Get).
	call2 := NewOpCall(context.Background(), []byte("second"))
	if err := runner.Exec(call2); err != nil {
		t.Fatalf("Exec #2: %v", err)
	}
	call2.WatchResult(func(res OpResult, err error) {
		if err != nil || string(res.Out) != "done:second" {
			t.Fatalf("call2 WatchResult = (%q, %v), want (\"done:second\", nil)", res.Out, err)
		}
	})
	if got := vault.calls.Load(); got != 1 {
		t.Fatalf("Get calls after hit = %d, want still 1", got)
	}
}

func TestHubOpCall100ConcurrentNoMixup(t *testing.T) {
	ref := Ref{Key: "svc/jwt-key"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "jwt-secret")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"svc/jwt-key": sealed}}
	op := &fakeOp{name: "signer", ref: ref, out: []byte("sig:")}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	_ = hub.Register(vault)
	_ = hub.SetDefault("fake")
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}

	const n = 100
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Sprintf("claim-%d", idx)
			call := NewOpCall(context.Background(), []byte(payload))
			if err := runner.Exec(call); err != nil {
				t.Errorf("Exec %d: %v", idx, err)
				return
			}
			call.WatchResult(func(res OpResult, err error) {
				want := "sig:" + payload
				if err != nil || string(res.Out) != want {
					t.Errorf("call %d result = (%q, %v), want %q", idx, res.Out, err, want)
				}
			})
		}(i)
	}
	wg.Wait()
}

func TestHubRegisterAndExecErrorPaths(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	op := &fakeOp{name: "noop", ref: Ref{Key: "k"}}
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := runner.Exec(NewOpCall(context.Background(), nil)); !errors.Is(err, ErrNoDefaultAdaptor) {
		t.Fatalf("want ErrNoDefaultAdaptor, got %v", err)
	}
	if err := hub.Register(&fakeVault{name: "fake"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.Register(&fakeVault{name: "fake"}); !errors.Is(err, ErrDuplicateAdaptor) {
		t.Fatalf("want ErrDuplicateAdaptor, got %v", err)
	}
	if _, err := hub.RegisterOp(op); !errors.Is(err, ErrDuplicateOp) {
		t.Fatalf("want ErrDuplicateOp, got %v", err)
	}
	if _, err := hub.RegisterOp(&fakeOp{name: "dup-ref", ref: Ref{Key: "k"}}); !errors.Is(err, ErrDuplicateModuleRef) {
		t.Fatalf("want ErrDuplicateModuleRef, got %v", err)
	}
	ghostOp := &fakeOp{name: "ghost-vault", ref: Ref{Adaptor: "ghost", Key: "k2"}}
	ghostRunner, err := hub.RegisterOp(ghostOp)
	if err != nil {
		t.Fatalf("RegisterOp ghost-vault: %v", err)
	}
	if err := ghostRunner.Exec(NewOpCall(context.Background(), nil)); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("want ErrAdaptorNotFound, got %v", err)
	}
}

func TestHubOpPanicRecoveredAndWiped(t *testing.T) {
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"db/password": sealed}}
	boom := &fakeOp{name: "boom", ref: ref, panicFlag: true}
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	_ = hub.Register(vault)
	boomRunner, _ := hub.RegisterOp(boom)
	_ = hub.SetDefault("fake")

	call := NewOpCall(context.Background(), nil)
	err = boomRunner.Exec(call)
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("want recovered panic error, got %v", err)
	}
	call.WatchResult(func(_ OpResult, werr error) {
		if werr == nil || !strings.Contains(werr.Error(), "panicked") {
			t.Fatalf("WatchResult should see recovered panic error, got %v", werr)
		}
	})

	okOp := &fakeOp{name: "noop", ref: Ref{Key: "db/other"}, out: []byte("ok:")}
	vault.blobs["db/other"] = sealForTest(t, Ref{Key: "db/other"}, master, "other-secret")
	okRunner, err := hub.RegisterOp(okOp)
	if err != nil {
		t.Fatalf("RegisterOp noop: %v", err)
	}
	if err := okRunner.Exec(NewOpCall(context.Background(), nil)); err != nil {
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

	op := &fakeOp{name: "noop", ref: ref}
	runner, _ := hub.RegisterOp(op)
	if err := runner.Exec(NewOpCall(context.Background(), nil)); err != nil {
		t.Fatalf("Exec after Refresh: %v", err)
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
	_ = hub.Subscribe(Ref{Adaptor: "fake", Key: "db/password"}, func(Event) {
		panic("subscriber exploded")
	})
	_ = hub.Subscribe(Ref{Key: "db/password"}, func(Event) {
		defer close(slowDone)
		time.Sleep(250 * time.Millisecond)
		mu.Lock()
		slow++
		mu.Unlock()
	})
	_ = hub.Subscribe(Ref{Key: "db/password"}, func(ev Event) {
		mu.Lock()
		received++
		mu.Unlock()
		if ev.NewVersion != "v2" || ev.Reason != EventRotatePush {
			t.Errorf("event metadata mismatch: %+v", ev)
		}
		if ev.Ref.Key != "db/password" {
			t.Errorf("event ref mismatch: %+v", ev.Ref)
		}
	})

	start := time.Now()
	hub.dispatchEvent(Event{
		Ref:        Ref{Adaptor: "fake", Key: "db/password"},
		OldVersion: "v1",
		NewVersion: "v2",
		Reason:     EventRotatePush,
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
	hub.dispatchEvent(Event{Ref: Ref{Adaptor: "fake", Key: "db/password"}, NewVersion: "v2", Reason: EventRotatePush})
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
	runner, _ := hub.RegisterOp(&fakeOp{name: "noop", ref: Ref{Key: "k"}})
	_ = hub.SetDefault("fake")

	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("second Close must be a no-op, got %v", err)
	}
	if err := runner.Exec(NewOpCall(context.Background(), nil)); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if err := hub.Register(&fakeVault{name: "fake"}); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	if err := hub.SetDefault("fake"); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
	unsub := hub.Subscribe(Ref{Key: "k"}, func(Event) {})
	unsub()
}

func TestHubRejectsNonEnvelopePayload(t *testing.T) {
	ref := Ref{Key: "legacy/password"}
	raw := []byte("raw-value-served-un-enveloped")

	strict := &fakeVault{name: "fake", blobs: map[string][]byte{"legacy/password": bytes.Clone(raw)}}
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	_ = hub.Register(strict)
	runner, _ := hub.RegisterOp(&fakeOp{name: "noop", ref: ref})
	_ = hub.SetDefault("fake")
	if err := runner.Exec(NewOpCall(context.Background(), nil)); err == nil {
		t.Fatal("non-envelope payload must always fail closed (no plaintext break-glass)")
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
