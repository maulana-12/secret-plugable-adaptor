package secret

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type aliasOrPanicOp struct {
	name       string
	ref        Ref
	aliasPlain bool
	echoPlain  bool
	panicVal   string
}

func (o *aliasOrPanicOp) Name() string            { return o.name }
func (o *aliasOrPanicOp) Ref() Ref                { return o.ref }
func (o *aliasOrPanicOp) SecretSpec() SecretSpec  { return SecretSpec{EntropyBits: 256, Format: SecretFormatRaw} }
func (o *aliasOrPanicOp) Lifecycle() LifecyclePolicy {
	return LifecyclePolicy{MaxKeep: 2, TTL: time.Hour, GraceTTL: 30 * time.Minute}
}
func (o *aliasOrPanicOp) Run(_ context.Context, plain *Buffer, _ []byte) ([]byte, error) {
	if o.panicVal != "" {
		panic(o.panicVal)
	}
	var out []byte
	err := plain.Reveal(func(raw []byte) error {
		if o.aliasPlain {
			out = raw
		} else if o.echoPlain {
			out = append([]byte("prefix:"), raw...)
		}
		return nil
	})
	return out, err
}

func TestSetDefaultAfterRegisterOpRejectsDuplicateRef(t *testing.T) {
	reg := newRegistry()
	_ = reg.register(fakeCoreOnlyAdaptor{})
	if _, err := reg.registerOp(newFakeOpAdaptor("a", "shared/key")); err != nil {
		t.Fatalf("registerOp a (empty adaptor): %v", err)
	}
	opB := newFakeOpAdaptor("b", "shared/key")
	opB.ref.Adaptor = "core-only"
	if _, err := reg.registerOp(opB); err != nil {
		t.Fatalf("registerOp b (explicit core-only): %v", err)
	}
	if err := reg.setDefault("core-only"); !errors.Is(err, ErrDuplicateModuleRef) {
		t.Fatalf("setDefault collision = %v, want ErrDuplicateModuleRef", err)
	}
	if reg.Default() != "" {
		t.Fatalf("default must remain empty after rejected setDefault, got %q", reg.Default())
	}
}

func TestExecOpCallRejectsAliasPlaintextAndSanitizesPanic(t *testing.T) {
	master := newTestMaster(t)
	hub, _ := newTestHub(t, master)
	defer func() { _ = hub.Close() }()

	ref1 := Ref{Adaptor: "v", Key: "k1"}
	ref2 := Ref{Adaptor: "v", Key: "k2"}
	ref3 := Ref{Adaptor: "v", Key: "k3"}
	vault := &fakeVault{name: "v", blobs: map[string][]byte{
		"k1": sealForTest(t, ref1, master, "super-secret-value-1"),
		"k2": sealForTest(t, ref2, master, "super-secret-value-2"),
		"k3": sealForTest(t, ref3, master, "super-secret-value-3"),
	}}
	_ = hub.Register(vault)

	aliasRunner, _ := hub.RegisterOp(&aliasOrPanicOp{name: "alias", ref: ref1, aliasPlain: true})
	echoRunner, _ := hub.RegisterOp(&aliasOrPanicOp{name: "echo", ref: ref2, echoPlain: true})
	panicRunner, _ := hub.RegisterOp(&aliasOrPanicOp{name: "panic", ref: ref3, panicVal: "secret-in-panic"})

	if err := aliasRunner.Exec(NewOpCall(context.Background(), nil)); err == nil || !strings.Contains(err.Error(), "aliases plaintext") {
		t.Fatalf("alias return should fail closed without SIGSEGV, got %v", err)
	}
	if err := echoRunner.Exec(NewOpCall(context.Background(), nil)); err == nil || !strings.Contains(err.Error(), "leaked raw plaintext") {
		t.Fatalf("raw plaintext return should fail closed, got %v", err)
	}
	if err := panicRunner.Exec(NewOpCall(context.Background(), nil)); err == nil || strings.Contains(err.Error(), "secret-in-panic") {
		t.Fatalf("panic error must not leak raw panic value, got %v", err)
	}
}

func TestCacheAliasEmptyAdaptorSeesRotateNotify(t *testing.T) {
	master := newTestMaster(t)
	hub, _ := newTestHub(t, master)
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	op := &fakeOp{
		name:      "empty-adaptor-mod",
		ref:       Ref{Adaptor: "", Key: "svc/token"},
		spec:      SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: time.Hour, GraceTTL: 30 * time.Minute},
		out:       []byte("ok"),
	}
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := hub.RotateNotify(context.Background()); err != nil {
		t.Fatalf("RotateNotify initial: %v", err)
	}
	if err := runner.Exec(NewOpCall(context.Background(), nil)); err != nil {
		t.Fatalf("Exec v1: %v", err)
	}
	first := op.saw

	rv.mu.Lock()
	rv.keys["svc/token"][0].createdAt = time.Now().UTC().Add(-2 * time.Hour)
	rv.mu.Unlock()
	if err := hub.RotateNotify(context.Background()); err != nil {
		t.Fatalf("RotateNotify expired: %v", err)
	}
	if err := runner.Exec(NewOpCall(context.Background(), nil)); err != nil {
		t.Fatalf("Exec v2: %v", err)
	}
	if op.saw == first {
		t.Fatal("empty-adaptor module served stale pre-rotation secret from cache alias")
	}
}

func TestHasExistingSecretFailsClosedOnTransientError(t *testing.T) {
	master := newTestMaster(t)
	hub, _ := newTestHub(t, master)
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	outage := errors.New("timeout talking to vault")
	rv.listErr = outage
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	if err := hub.Rotate(context.Background(), Ref{Key: "unowned/k"}, nil); !errors.Is(err, outage) {
		t.Fatalf("Rotate must fail closed on ListVersions error, got %v", err)
	}
	if rv.putCalls != 0 || rv.rotCalls != 0 {
		t.Fatalf("Rotate must not call Put/Rotate on transient error: put=%d rot=%d", rv.putCalls, rv.rotCalls)
	}
}

func TestZeroOpRunnerFinishesCallWithoutDeadlock(t *testing.T) {
	var r opRunner
	call := NewOpCall(context.Background(), []byte("x"))
	done := make(chan error, 1)
	go func() {
		call.WatchResult(func(_ OpResult, err error) {
			done <- err
		})
	}()
	if err := r.Exec(call); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("zero opRunner.Exec = %v, want ErrHubClosed", err)
	}
	select {
	case werr := <-done:
		if !errors.Is(werr, ErrHubClosed) {
			t.Fatalf("WatchResult err = %v, want ErrHubClosed", werr)
		}
	case <-time.After(time.Second):
		t.Fatal("WatchResult deadlocked on zero opRunner")
	}
}
