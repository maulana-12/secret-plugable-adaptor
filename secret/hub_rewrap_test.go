package secret

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestHubRewrapDurationTransitionAndExpiryWipe(t *testing.T) {
	keyV1 := newTestMaster(t)
	keyV2 := make([]byte, testMasterSize)
	for i := range keyV2 {
		keyV2[i] = byte(100 + i)
	}

	provV1, err := NewStaticKeyProvider("k1", bytes.Clone(keyV1))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k1: %v", err)
	}
	defer func() { _ = provV1.Close() }()

	provV2, err := NewStaticKeyProvider("k2", bytes.Clone(keyV2))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k2: %v", err)
	}
	defer func() { _ = provV2.Close() }()

	ref := Ref{Key: "svc/signing-key"}
	sealedV1 := sealForTest(t, ref, keyV1, "envelope-secret-payload")

	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"svc/signing-key": bytes.Clone(sealedV1)}}
	op := &fakeOp{name: "echo", ref: ref, out: []byte("out:"), lifecycle: LifecyclePolicy{MaxKeep: 1}}

	hub, err := New(WithKeyProvider(provV1))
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

	// Deterministic clock for testing transition window & expiry wipe.
	currentTime := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	ring, err := hub.ensureKeyRing(context.Background())
	if err != nil {
		t.Fatalf("ensureKeyRing: %v", err)
	}
	ring.now = func() time.Time { return currentTime }

	// Rewrap under k2 with a 1h duration policy: the re-encrypted envelope is
	// persisted to the backend as a new version (value unchanged) while k1
	// stays dual-readable in the keyring for the transition window
	// (audit 2026-12-28 P0-1).
	if err := hub.Rewrap(context.Background(), ref, RewrapOptions{
		NewKeyID:       "k2",
		NewKeyProvider: provV2,
		Policy: TransitionPolicy{
			Mode:     TransitionDuration,
			Duration: time.Hour,
		},
		RetireOldKey: true,
	}); err != nil {
		t.Fatalf("Rewrap: %v", err)
	}

	// The backend now holds a k2-sealed envelope identical to the cached copy.
	backendBlob, err := vault.Get(context.Background(), ref)
	if err != nil {
		t.Fatalf("Get after Rewrap: %v", err)
	}
	if !bytes.Contains(backendBlob, []byte("|k2|")) {
		t.Fatalf("expected backend blob re-sealed under k2, got %q", backendBlob)
	}
	cached, ok := hub.cache.get(Ref{Adaptor: "fake", Key: ref.Key})
	if !ok {
		t.Fatal("expected cached entry after Rewrap")
	}
	if !bytes.Equal(cached.ciphertext, backendBlob) {
		t.Fatal("cache and backend must hold the same rewrapped envelope")
	}
	// Backend Get calls: 2 during Rewrap (fetch + existence probe) + 1 from
	// the explicit read above.
	if got := vault.calls.Load(); got != 3 {
		t.Fatalf("expected backend Get called 3 times (2 rewrap + 1 test read), got %d", got)
	}

	// Exec against cache (sealed with k2) succeeds.
	call1 := NewOpCall(context.Background(), nil)
	if err := runner.Exec(call1); err != nil {
		t.Fatalf("Exec after Rewrap: %v", err)
	}
	if op.saw != "envelope-secret-payload" {
		t.Fatalf("op saw %q, want %q", op.saw, "envelope-secret-payload")
	}
	call1.WatchResult(func(res OpResult, err error) {
		if err != nil || string(res.Out) != "out:" {
			t.Fatalf("result = (%q, %v), want %q", res.Out, err, "out:")
		}
	})

	// During the 1h transition window the retired k1 key stays dual-readable
	// in the keyring (needed to open any pinned old-version envelopes).
	currentTime = currentTime.Add(30 * time.Minute)
	if _, err := ring.resolveForOpen("k1"); err != nil {
		t.Fatalf("k1 must stay dual-readable during the transition window, got %v", err)
	}

	// After Rewrap, Rotate must seal under the keyring primary (k2), NOT k1.
	currentTime = currentTime.Add(90 * time.Minute) // 2h > 1h window
	unownedRef := Ref{Adaptor: "fake", Key: "svc/after-rewrap"}
	if err := hub.Rotate(context.Background(), unownedRef, nil); err != nil {
		t.Fatalf("Rotate after Rewrap: %v", err)
	}
	newBlob, err := vault.Get(context.Background(), unownedRef)
	if err != nil {
		t.Fatalf("Get rotated after Rewrap: %v", err)
	}
	if !bytes.Contains(newBlob, []byte("|k2|")) {
		t.Fatalf("expected Rotate after Rewrap to seal with k2, got %q", newBlob)
	}

	// After the window expires k1 is wiped from the keyring, but the secret
	// stays readable: the backend (and cache) hold the k2-sealed envelope —
	// durability no longer depends on retired keys (audit 2026-12-28 P0-1).
	_, err = hub.Refresh(context.Background(), ref)
	if err != nil {
		t.Fatalf("Refresh after window expiry: %v", err)
	}
	if err := runner.Exec(NewOpCall(context.Background(), nil)); err != nil {
		t.Fatalf("secret must remain readable after transition window expiry, got %v", err)
	}
	if _, err := ring.resolveForOpen("k1"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("want ErrKeyNotFound for expired retired key, got %v", err)
	}
}

func TestHubRewrapImmediatePolicyRetiresImmediately(t *testing.T) {
	keyV1 := newTestMaster(t)
	keyV2 := make([]byte, testMasterSize)
	for i := range keyV2 {
		keyV2[i] = byte(200 + i)
	}

	provV1, err := NewStaticKeyProvider("k1", bytes.Clone(keyV1))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k1: %v", err)
	}
	defer func() { _ = provV1.Close() }()

	provV2, err := NewStaticKeyProvider("k2", bytes.Clone(keyV2))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k2: %v", err)
	}
	defer func() { _ = provV2.Close() }()

	ref := Ref{Key: "ephemeral/token"}
	sealedV1 := sealForTest(t, ref, keyV1, "ephemeral-secret")
	vault := &fakeVault{name: "fake", blobs: map[string][]byte{"ephemeral/token": bytes.Clone(sealedV1)}}
	op := &fakeOp{name: "echo", ref: ref, out: []byte("out:"), lifecycle: LifecyclePolicy{MaxKeep: 1}}

	hub, err := New(WithKeyProvider(provV1))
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

	if err := hub.Rewrap(context.Background(), ref, RewrapOptions{
		NewKeyID:       "k2",
		NewKeyProvider: provV2,
		Policy:         TransitionPolicy{Mode: TransitionImmediate},
		RetireOldKey:   true,
	}); err != nil {
		t.Fatalf("Rewrap immediate: %v", err)
	}

	ring, err := hub.ensureKeyRing(context.Background())
	if err != nil {
		t.Fatalf("ensureKeyRing: %v", err)
	}
	if _, err := ring.resolveForOpen("k1"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("immediate policy must retire/wipe k1 immediately, got %v", err)
	}

	// The re-encrypted envelope is persisted even under the immediate policy:
	// the backend holds a k2-sealed blob and the secret stays readable after a
	// forced cache miss (audit 2026-12-28 P0-1).
	backendBlob, err := vault.Get(context.Background(), ref)
	if err != nil {
		t.Fatalf("Get after immediate rewrap: %v", err)
	}
	if !bytes.Contains(backendBlob, []byte("|k2|")) {
		t.Fatalf("expected backend blob re-sealed under k2, got %q", backendBlob)
	}
	if _, err := hub.Refresh(context.Background(), ref); err != nil {
		t.Fatalf("Refresh after immediate rewrap: %v", err)
	}
	call := NewOpCall(context.Background(), nil)
	if err := runner.Exec(call); err != nil {
		t.Fatalf("secret must stay readable after immediate rewrap, got %v", err)
	}
	call.WatchResult(func(res OpResult, err error) {
		if err != nil || op.saw != "ephemeral-secret" {
			t.Fatalf("op saw %q (err %v), want %q", op.saw, err, "ephemeral-secret")
		}
	})
}

// failingWriteVault injects Put/Rotate failures while Get keeps working.
type failingWriteVault struct {
	inner Adaptor
	fail  atomic.Bool
}

func (f *failingWriteVault) Name() string { return f.inner.Name() }
func (f *failingWriteVault) Get(ctx context.Context, ref Ref) ([]byte, error) {
	return f.inner.Get(ctx, ref)
}
func (f *failingWriteVault) Put(ctx context.Context, ref Ref, value *Buffer) error {
	if f.fail.Load() {
		return errors.New("simulated put outage")
	}
	return f.inner.Put(ctx, ref, value)
}
func (f *failingWriteVault) Rotate(_ context.Context, ref Ref, value *Buffer) (string, error) {
	if f.fail.Load() {
		return "", errors.New("simulated rotate outage")
	}
	return f.inner.Rotate(context.Background(), ref, value)
}

// TestHubRewrapBackendWriteFailureKeepsOldState proves the fail-closed
// ordering of Rewrap: when persisting the re-encrypted envelope fails, the
// new key is NOT promoted, the backend still holds the old-key envelope, and
// the secret remains fully readable (audit 2026-12-28 P0-1).
func TestHubRewrapBackendWriteFailureKeepsOldState(t *testing.T) {
	keyV1 := newTestMaster(t)
	keyV2 := make([]byte, testMasterSize)
	for i := range keyV2 {
		keyV2[i] = byte(50 + i)
	}

	provV1, err := NewStaticKeyProvider("k1", bytes.Clone(keyV1))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k1: %v", err)
	}
	defer func() { _ = provV1.Close() }()

	provV2, err := NewStaticKeyProvider("k2", bytes.Clone(keyV2))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k2: %v", err)
	}
	defer func() { _ = provV2.Close() }()

	ref := Ref{Key: "svc/keep"}
	sealedV1 := sealForTest(t, ref, keyV1, "stable-payload")
	inner := &fakeVault{name: "fake", blobs: map[string][]byte{ref.Key: bytes.Clone(sealedV1)}}
	vault := &failingWriteVault{inner: inner}
	op := &fakeOp{name: "echo", ref: ref, out: []byte("out:"), lifecycle: LifecyclePolicy{MaxKeep: 1}}

	hub, err := New(WithKeyProvider(provV1))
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
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}

	rewrapOpts := RewrapOptions{
		NewKeyID:       "k2",
		NewKeyProvider: provV2,
		Policy:         TransitionPolicy{Mode: TransitionDuration, Duration: time.Hour},
		RetireOldKey:   true,
	}

	// First attempt fails at the backend write.
	vault.fail.Store(true)
	if err := hub.Rewrap(context.Background(), ref, rewrapOpts); err == nil {
		t.Fatal("Rewrap must fail when persisting the re-encrypted envelope fails")
	}

	// Old key still primary; backend still holds the k1 envelope; secret readable.
	ring, err := hub.ensureKeyRing(context.Background())
	if err != nil {
		t.Fatalf("ensureKeyRing: %v", err)
	}
	if got := ring.primaryKeyID(); got != "k1" {
		t.Fatalf("primary key after failed rewrap = %q, want k1", got)
	}
	backendBlob, err := vault.Get(context.Background(), ref)
	if err != nil {
		t.Fatalf("Get after failed rewrap: %v", err)
	}
	if !bytes.Contains(backendBlob, []byte("|k1|")) {
		t.Fatalf("backend must still hold the k1 envelope, got %q", backendBlob)
	}
	if err := runner.Exec(NewOpCall(context.Background(), nil)); err != nil {
		t.Fatalf("secret must remain readable after failed rewrap, got %v", err)
	}

	// Recovery: with the backend healthy again, rewrap succeeds and persists.
	vault.fail.Store(false)
	if err := hub.Rewrap(context.Background(), ref, rewrapOpts); err != nil {
		t.Fatalf("Rewrap after recovery: %v", err)
	}
	backendBlob, err = vault.Get(context.Background(), ref)
	if err != nil {
		t.Fatalf("Get after recovered rewrap: %v", err)
	}
	if !bytes.Contains(backendBlob, []byte("|k2|")) {
		t.Fatalf("expected backend blob re-sealed under k2 after recovery, got %q", backendBlob)
	}
}

func TestHubCloseWipesKeyRingAndTranslatesRewrapErrors(t *testing.T) {
	keyV1 := newTestMaster(t)
	keyV2 := make([]byte, testMasterSize)
	for i := range keyV2 {
		keyV2[i] = byte(150 + i)
	}

	provV1, err := NewStaticKeyProvider("k1", bytes.Clone(keyV1))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k1: %v", err)
	}
	defer func() { _ = provV1.Close() }()

	provV2, err := NewStaticKeyProvider("k2", bytes.Clone(keyV2))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k2: %v", err)
	}
	defer func() { _ = provV2.Close() }()

	// Seed a ciphertext sealed under "other/key" under "target/key" to verify
	// Rewrap translates envelope.ErrAADVerifyFailed into secret.ErrAADVerifyFailed.
	transplanted := sealForTest(t, Ref{Key: "other/key"}, keyV1, "secret-payload")
	validRef := Ref{Key: "valid/key"}
	validBlob := sealForTest(t, validRef, keyV1, "valid-payload")

	vault := &fakeVault{
		name: "fake",
		blobs: map[string][]byte{
			"target/key": transplanted,
			"valid/key":  validBlob,
		},
	}

	hub, err := New(WithKeyProvider(provV1))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = hub.Register(vault)
	_ = hub.SetDefault("fake")

	if err := hub.Rewrap(context.Background(), Ref{Key: "target/key"}, RewrapOptions{
		NewKeyID:       "k2",
		NewKeyProvider: provV2,
	}); !errors.Is(err, ErrAADVerifyFailed) {
		t.Fatalf("want ErrAADVerifyFailed on transplanted ciphertext rewrap, got %v", err)
	}

	// Perform a valid duration rewrap so both primary (k2) and retired (k1) keys
	// occupy locked RAM in the keyring, then verify Hub.Close() closes the ring.
	if err := hub.Rewrap(context.Background(), validRef, RewrapOptions{
		NewKeyID:       "k2",
		NewKeyProvider: provV2,
		Policy:         TransitionPolicy{Mode: TransitionDuration, Duration: time.Hour},
		RetireOldKey:   true,
	}); err != nil {
		t.Fatalf("valid Rewrap: %v", err)
	}

	ring, err := hub.ensureKeyRing(context.Background())
	if err != nil {
		t.Fatalf("ensureKeyRing: %v", err)
	}

	if err := hub.Close(); err != nil {
		t.Fatalf("Hub.Close: %v", err)
	}
	if _, err := ring.resolveForOpen("k2"); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed from closed keyring after Hub.Close, got %v", err)
	}
	if _, err := ring.resolveForOpen("k1"); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed for retired key after Hub.Close, got %v", err)
	}
}
