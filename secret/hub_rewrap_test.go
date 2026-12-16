package secret

import (
	"bytes"
	"context"
	"errors"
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
	op := &fakeOp{name: "echo", out: []byte("out:"), echoPlain: true}

	hub, err := New(WithKeyProvider(provV1))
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

	// Deterministic clock for testing transition window & expiry wipe.
	currentTime := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	ring, err := hub.ensureKeyRing(context.Background())
	if err != nil {
		t.Fatalf("ensureKeyRing: %v", err)
	}
	ring.now = func() time.Time { return currentTime }

	// Rewrap under k2 with a 1h duration policy; vault blob is NOT mutated
	// by Rewrap itself, while cache now holds a blob sealed under k2.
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

	// Cached blob is now sealed under k2.
	cached, ok := hub.cache.get(ref)
	if !ok {
		t.Fatal("expected cached entry after Rewrap")
	}
	if !bytes.Contains(cached.ciphertext, []byte("|k2|")) {
		t.Fatalf("expected rewrapped ciphertext header to reference k2, got %q", cached.ciphertext)
	}
	if got := vault.calls.Load(); got != 1 {
		t.Fatalf("expected backend Get called once during Rewrap, got %d", got)
	}

	// Execute against cache (sealed with k2) succeeds.
	res, err := hub.Execute(context.Background(), ref, "echo", nil)
	if err != nil {
		t.Fatalf("Execute after Rewrap: %v", err)
	}
	if string(res) != "out:envelope-secret-payload" {
		t.Fatalf("result = %q, want %q", res, "out:envelope-secret-payload")
	}

	// During the 1h transition window, dual-read can still open the older k1
	// envelope from the backend vault via Refresh + Execute.
	currentTime = currentTime.Add(30 * time.Minute)
	changed, err := hub.Refresh(context.Background(), ref)
	if err != nil {
		t.Fatalf("Refresh during transition window: %v", err)
	}
	if !changed {
		t.Fatal("expected Refresh to detect backend k1 blob as different from cached k2 blob")
	}
	resDual, err := hub.Execute(context.Background(), ref, "echo", nil)
	if err != nil {
		t.Fatalf("Execute during transition window (dual-read k1): %v", err)
	}
	if string(resDual) != "out:envelope-secret-payload" {
		t.Fatalf("dual-read result = %q, want %q", resDual, "out:envelope-secret-payload")
	}

	// After transition window expires (2h > 1h), k1 is wiped from keyring and
	// opening a k1-sealed envelope fails with ErrKeyNotFound.
	currentTime = currentTime.Add(90 * time.Minute)
	_, err = hub.Refresh(context.Background(), ref)
	if err != nil {
		t.Fatalf("Refresh after window expiry: %v", err)
	}
	_, err = hub.Execute(context.Background(), ref, "echo", nil)
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("want ErrKeyNotFound after retired key expiry, got %v", err)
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

	hub, err := New(WithKeyProvider(provV1))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	_ = hub.Register(vault)
	_ = hub.SetDefault("fake")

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
