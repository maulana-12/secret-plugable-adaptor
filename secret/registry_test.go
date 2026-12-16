package secret

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// fakeFullAdaptor implements Adaptor plus every capability except Writer
// (which requires the locked Buffer type from M1-06).
type fakeFullAdaptor struct{}

func (fakeFullAdaptor) Name() string { return "fake" }

func (fakeFullAdaptor) Get(_ context.Context, _ Ref) ([]byte, error) {
	return []byte("opaque-ciphertext"), nil
}

func (fakeFullAdaptor) Watch(_ context.Context, _ Ref) (<-chan Event, func() error, error) {
	ch := make(chan Event)
	return ch, func() error { close(ch); return nil }, nil
}

func (fakeFullAdaptor) Version(_ context.Context, _ Ref) (string, error) { return "v1", nil }

func (fakeFullAdaptor) Rotate(_ context.Context, _ Ref) (string, error) { return "v2", nil }

func (fakeFullAdaptor) WrapDEK(_ context.Context, dek []byte) ([]byte, error) { return dek, nil }

func (fakeFullAdaptor) UnwrapDEK(_ context.Context, wrapped []byte) ([]byte, error) {
	return wrapped, nil
}

func (fakeFullAdaptor) KDF(_ context.Context, _, _ []byte, length int) ([]byte, error) {
	return make([]byte, length), nil
}

// fakeOpAdaptor implements the module-adaptor role. Its Run signature
// references *Buffer (defined by M1-06); the package compiles fully once
// that ticket lands.
type fakeOpAdaptor struct{}

func (fakeOpAdaptor) Name() string { return "noop" }

func (fakeOpAdaptor) Run(_ context.Context, _ *Buffer, in []byte) ([]byte, error) {
	return in, nil
}

func TestRegistryRegisterDuplicate(t *testing.T) {
	reg := newRegistry()
	if err := reg.register(fakeFullAdaptor{}); err != nil {
		t.Fatalf("first register: %v", err)
	}
	err := reg.register(fakeFullAdaptor{})
	if !errors.Is(err, ErrDuplicateAdaptor) {
		t.Fatalf("want ErrDuplicateAdaptor, got %v", err)
	}
}

func TestRegistryRegisterOpDuplicate(t *testing.T) {
	reg := newRegistry()
	if err := reg.registerOp(fakeOpAdaptor{}); err != nil {
		t.Fatalf("first registerOp: %v", err)
	}
	err := reg.registerOp(fakeOpAdaptor{})
	if !errors.Is(err, ErrDuplicateOp) {
		t.Fatalf("want ErrDuplicateOp, got %v", err)
	}
}

func TestRegistryDefaultResolution(t *testing.T) {
	reg := newRegistry()

	if _, err := reg.resolve(Ref{Key: "db/password"}); !errors.Is(err, ErrNoDefaultAdaptor) {
		t.Fatalf("want ErrNoDefaultAdaptor before SetDefault, got %v", err)
	}
	if err := reg.setDefault("ghost"); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("want ErrAdaptorNotFound for unknown default, got %v", err)
	}
	if err := reg.register(fakeFullAdaptor{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := reg.setDefault("fake"); err != nil {
		t.Fatalf("setDefault: %v", err)
	}
	if got := reg.Default(); got != "fake" {
		t.Fatalf("Default() = %q, want %q", got, "fake")
	}

	a, err := reg.resolve(Ref{Key: "db/password"}) // empty Adaptor -> default
	if err != nil || a.Name() != "fake" {
		t.Fatalf("resolve via default: (%v, %v)", a, err)
	}
	a, err = reg.resolve(Ref{Adaptor: "fake", Key: "x"})
	if err != nil || a.Name() != "fake" {
		t.Fatalf("resolve explicit: (%v, %v)", a, err)
	}
	if _, err := reg.resolve(Ref{Adaptor: "ghost", Key: "x"}); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("want ErrAdaptorNotFound for unknown adaptor, got %v", err)
	}
}

func TestRegistryCapabilityDetection(t *testing.T) {
	reg := newRegistry()
	if err := reg.register(fakeFullAdaptor{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	cs, ok := reg.capabilitiesFor("fake")
	if !ok {
		t.Fatal("capability set missing for registered adaptor")
	}
	if cs.watcher == nil || cs.versioner == nil || cs.rotator == nil || cs.crypto == nil {
		t.Fatal("expected Watcher, Versioner, Rotator and CryptoAdaptor to be detected")
	}
	if cs.writer != nil {
		t.Fatal("Writer must not be detected on an adaptor that does not implement it")
	}
	if _, ok := reg.capabilitiesFor("ghost"); ok {
		t.Fatal("capability set must be absent for unknown adaptor")
	}
}

func TestRegistryResolveOp(t *testing.T) {
	reg := newRegistry()
	if err := reg.registerOp(fakeOpAdaptor{}); err != nil {
		t.Fatalf("registerOp: %v", err)
	}
	op, err := reg.resolveOp("noop")
	if err != nil || op.Name() != "noop" {
		t.Fatalf("resolveOp: (%v, %v)", op, err)
	}
	if _, err := reg.resolveOp("ghost"); !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("want ErrOpNotFound, got %v", err)
	}
}

func TestRegistryConcurrentRegister(t *testing.T) {
	reg := newRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = reg.register(fakeFullAdaptor{})
		}()
	}
	wg.Wait()
	if got := len(reg.adaptors); got != 1 {
		t.Fatalf("exactly one concurrent register must win, got %d", got)
	}
}
