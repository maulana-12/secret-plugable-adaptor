package secret

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeFullAdaptor implements the required 4-method Adaptor contract plus
// optional VersionStore.
type fakeFullAdaptor struct{}

func (fakeFullAdaptor) Name() string { return "fake" }

func (fakeFullAdaptor) Get(_ context.Context, _ Ref) ([]byte, error) {
	return []byte("opaque-ciphertext"), nil
}

func (fakeFullAdaptor) Put(_ context.Context, _ Ref, _ *Buffer) error { return nil }

func (fakeFullAdaptor) Rotate(_ context.Context, _ Ref, _ *Buffer) (string, error) {
	return "v2", nil
}

func (fakeFullAdaptor) ListVersions(_ context.Context, _ Ref) ([]VersionInfo, error) {
	return []VersionInfo{{ID: "v1", CreatedAt: time.Now().UTC()}}, nil
}

func (fakeFullAdaptor) DeleteVersion(_ context.Context, _ Ref, _ string) error { return nil }

// fakeCoreOnlyAdaptor implements strictly the 4 required Adaptor methods.
type fakeCoreOnlyAdaptor struct{}

func (fakeCoreOnlyAdaptor) Name() string                                             { return "core-only" }
func (fakeCoreOnlyAdaptor) Get(_ context.Context, _ Ref) ([]byte, error)             { return nil, nil }
func (fakeCoreOnlyAdaptor) Put(_ context.Context, _ Ref, _ *Buffer) error            { return nil }
func (fakeCoreOnlyAdaptor) Rotate(_ context.Context, _ Ref, _ *Buffer) (string, error) { return "v1", nil }

// fakeOpAdaptor implements the full M7 OpAdaptor contract.
type fakeOpAdaptor struct {
	name      string
	ref       Ref
	spec      SecretSpec
	lifecycle LifecyclePolicy
}

func newFakeOpAdaptor(name, key string) fakeOpAdaptor {
	if name == "" {
		name = "noop"
	}
	if key == "" {
		key = "svc/" + name
	}
	return fakeOpAdaptor{
		name: name,
		ref:  Ref{Key: key},
		spec: SecretSpec{EntropyBits: 256, Format: SecretFormatRaw},
		lifecycle: LifecyclePolicy{
			MaxKeep:  2,
			TTL:      24 * time.Hour,
			GraceTTL: time.Hour,
		},
	}
}

func (o fakeOpAdaptor) Name() string                                        { return o.name }
func (o fakeOpAdaptor) Ref() Ref                                            { return o.ref }
func (o fakeOpAdaptor) SecretSpec() SecretSpec                              { return o.spec }
func (o fakeOpAdaptor) Lifecycle() LifecyclePolicy                          { return o.lifecycle }
func (o fakeOpAdaptor) Run(_ context.Context, _ *Buffer, in []byte) ([]byte, error) { return in, nil }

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

func TestRegistryRegisterOpValidation(t *testing.T) {
	reg := newRegistry()
	op := newFakeOpAdaptor("noop", "svc/shared")
	if _, err := reg.registerOp(op); err != nil {
		t.Fatalf("first registerOp: %v", err)
	}
	if _, err := reg.registerOp(op); !errors.Is(err, ErrDuplicateOp) {
		t.Fatalf("want ErrDuplicateOp, got %v", err)
	}

	// Duplicate Ref across a DIFFERENT module name must fail closed.
	dupRef := newFakeOpAdaptor("other-op", "svc/shared")
	if _, err := reg.registerOp(dupRef); !errors.Is(err, ErrDuplicateModuleRef) {
		t.Fatalf("want ErrDuplicateModuleRef, got %v", err)
	}

	// Default adaptor equivalence collision ("" vs default adaptor name).
	_ = reg.register(fakeFullAdaptor{})
	_ = reg.setDefault("fake")
	dupDefault := newFakeOpAdaptor("explicit-default-op", "svc/shared")
	dupDefault.ref.Adaptor = "fake"
	if _, err := reg.registerOp(dupDefault); !errors.Is(err, ErrDuplicateModuleRef) {
		t.Fatalf("want ErrDuplicateModuleRef for explicit default collision, got %v", err)
	}

	// Missing SecretSpec fails closed.
	noSpec := newFakeOpAdaptor("no-spec", "svc/no-spec")
	noSpec.spec = SecretSpec{}
	if _, err := reg.registerOp(noSpec); !errors.Is(err, ErrInvalidSecretSpec) {
		t.Fatalf("want ErrInvalidSecretSpec for zero spec, got %v", err)
	}

	// Invalid LifecyclePolicy fails closed.
	cases := []struct {
		name string
		lc   LifecyclePolicy
	}{
		{name: "maxkeep zero", lc: LifecyclePolicy{MaxKeep: 0, TTL: time.Hour}},
		{name: "negative ttl", lc: LifecyclePolicy{MaxKeep: 1, TTL: -time.Second}},
		{name: "negative grace", lc: LifecyclePolicy{MaxKeep: 1, GraceTTL: -time.Second}},
		{name: "missing grace when maxkeep > 1", lc: LifecyclePolicy{MaxKeep: 2, TTL: time.Hour, GraceTTL: 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := newFakeOpAdaptor("bad-"+tc.name, "svc/bad-"+tc.name)
			bad.lifecycle = tc.lc
			if _, err := reg.registerOp(bad); !errors.Is(err, ErrInvalidLifecyclePolicy) {
				t.Fatalf("want ErrInvalidLifecyclePolicy, got %v", err)
			}
		})
	}

	// MaxKeep == 1 with GraceTTL == 0 and TTL == 0 (no expiry) is valid.
	minimal := newFakeOpAdaptor("minimal", "svc/minimal")
	minimal.lifecycle = LifecyclePolicy{MaxKeep: 1, TTL: 0, GraceTTL: 0}
	if _, err := reg.registerOp(minimal); err != nil {
		t.Fatalf("minimal lifecycle should be valid, got %v", err)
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

	a, err := reg.resolve(Ref{Key: "db/password"})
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
		t.Fatalf("register full: %v", err)
	}
	if err := reg.register(fakeCoreOnlyAdaptor{}); err != nil {
		t.Fatalf("register core-only: %v", err)
	}
	cs, ok := reg.capabilitiesFor("fake")
	if !ok || cs.versionStore == nil {
		t.Fatal("expected VersionStore to be detected on fakeFullAdaptor")
	}
	coreCS, ok := reg.capabilitiesFor("core-only")
	if !ok || coreCS.versionStore != nil {
		t.Fatal("VersionStore must not be detected on fakeCoreOnlyAdaptor")
	}
	if _, ok := reg.capabilitiesFor("ghost"); ok {
		t.Fatal("capability set must be absent for unknown adaptor")
	}
}

func TestRegistryResolveOp(t *testing.T) {
	reg := newRegistry()
	if _, err := reg.registerOp(newFakeOpAdaptor("noop", "svc/noop")); err != nil {
		t.Fatalf("registerOp: %v", err)
	}
	entry, err := reg.resolveOp("noop")
	if err != nil || entry.name != "noop" {
		t.Fatalf("resolveOp: (%+v, %v)", entry, err)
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
