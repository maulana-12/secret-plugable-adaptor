package secret

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

// fakeCryptoAdaptor implements Adaptor + CryptoAdaptor; the registry's
// capability detection classifies it at Register time.
type fakeCryptoAdaptor struct {
	name     string
	mu       sync.Mutex
	kdfCalls int
}

func (f *fakeCryptoAdaptor) Name() string { return f.name }

func (f *fakeCryptoAdaptor) Get(_ context.Context, ref Ref) ([]byte, error) {
	return nil, errors.New("fakeCrypto: not a secret store")
}

func (f *fakeCryptoAdaptor) WrapDEK(_ context.Context, dek []byte) ([]byte, error) {
	return append([]byte("wrap:"), dek...), nil
}

func (f *fakeCryptoAdaptor) UnwrapDEK(_ context.Context, wrapped []byte) ([]byte, error) {
	if !bytes.HasPrefix(wrapped, []byte("wrap:")) {
		return nil, errors.New("fakeCrypto: unknown wrap format")
	}
	out := bytes.Clone(wrapped[5:])
	if len(out) != 32 {
		return nil, errors.New("fakeCrypto: wrapped payload is not a DEK")
	}
	return out, nil
}

func (f *fakeCryptoAdaptor) KDF(_ context.Context, salt, ikm []byte, length int) ([]byte, error) {
	f.mu.Lock()
	f.kdfCalls++
	f.mu.Unlock()
	out := make([]byte, length)
	for i := range out {
		out[i] = ikm[i%len(ikm)] ^ salt[i%len(salt)]
	}
	return out, nil
}

func newCryptoAdaptorFixture(t *testing.T) (*Hub, *fakeCryptoAdaptor, Ref) {
	t.Helper()
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	ca := &fakeCryptoAdaptor{name: "argon-fake"}
	if err := hub.Register(ca); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("argon-fake"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	return hub, ca, Ref{Key: "kdf/key"}
}

func TestClaimedKDFRoutesThroughCapability(t *testing.T) {
	hub, ca, ref := newCryptoAdaptorFixture(t)
	ctx := context.Background()

	out, err := hub.ClaimedKDF(ctx, ref, []byte("salt-salt-salt"), []byte("input-material"), 32)
	if err != nil {
		t.Fatalf("ClaimedKDF: %v", err)
	}
	if len(out) != 32 {
		t.Fatalf("KDF output = %d bytes, want 32", len(out))
	}
	if ca.kdfCalls != 1 {
		t.Fatalf("KDF calls = %d, want 1", ca.kdfCalls)
	}

	// Deterministic: same inputs, same output.
	out2, err := hub.ClaimedKDF(ctx, ref, []byte("salt-salt-salt"), []byte("input-material"), 32)
	if err != nil || !bytes.Equal(out, out2) {
		t.Fatalf("KDF not deterministic: (%q vs %q, %v)", out, out2, err)
	}

	// The derivation ran inside an accounted Spot grant.
	if snap := spotPoolMetrics(t, hub); snap.GrantInteractive < 1 {
		t.Fatalf("KDF spot grants = %d, want at least 1", snap.GrantInteractive)
	}
}

func TestClaimedDEKRoundTrip(t *testing.T) {
	hub, _, ref := newCryptoAdaptorFixture(t)
	ctx := context.Background()

	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(11 * i)
	}
	wrapped, err := hub.ClaimedWrapDEK(ctx, ref, dek)
	if err != nil {
		t.Fatalf("ClaimedWrapDEK: %v", err)
	}
	if !bytes.HasPrefix(wrapped, []byte("wrap:")) {
		t.Fatalf("wrapped DEK = %q, want provider prefix", wrapped)
	}
	recovered, err := hub.ClaimedUnwrapDEK(ctx, ref, wrapped)
	if err != nil {
		t.Fatalf("ClaimedUnwrapDEK: %v", err)
	}
	if !bytes.Equal(recovered, dek) {
		t.Fatal("DEK round trip mismatch")
	}
	if _, err := hub.ClaimedWrapDEK(ctx, ref, make([]byte, 16)); err == nil {
		t.Fatal("short DEK must be rejected")
	}
}

func TestClaimedKDFGuards(t *testing.T) {
	hub, _, ref := newCryptoAdaptorFixture(t)
	ctx := context.Background()

	if _, err := hub.ClaimedKDF(ctx, ref, []byte("s"), []byte("i"), 0); err == nil {
		t.Fatal("zero length must be rejected")
	}
	if _, err := hub.ClaimedKDF(ctx, Ref{Adaptor: "ghost", Key: "k"}, []byte("s"), []byte("i"), 32); err == nil {
		t.Fatal("unknown adaptor must be rejected")
	}

	// A hub without any CryptoAdaptor capability fails closed.
	plainHub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = plainHub.Close() }()
	if err := plainHub.Register(&fakeVault{name: "plain", blobs: map[string][]byte{}}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := plainHub.SetDefault("plain"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	if _, err := plainHub.ClaimedKDF(ctx, Ref{Key: "k"}, []byte("s"), []byte("i"), 32); err == nil {
		t.Fatal("ClaimedKDF without a CryptoAdaptor must fail closed")
	}
}

func TestDeriveDataKey32FallsBackToStdlib(t *testing.T) {
	// Without a CryptoAdaptor the stdlib SHA-256 default applies
	// (keyfile + HKDF posture), so generic ops keep working.
	hub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	ref := Ref{Key: "k"}
	out, err := hub.deriveDataKey32(context.Background(), ref, []byte("any-length-secret"))
	if err != nil {
		t.Fatalf("deriveDataKey32: %v", err)
	}
	if len(out) != 32 {
		t.Fatalf("data key = %d bytes, want 32", len(out))
	}
	out2, err := hub.deriveDataKey32(context.Background(), ref, []byte("any-length-secret"))
	if err != nil || !bytes.Equal(out, out2) {
		t.Fatal("stdlib derivation must be deterministic")
	}

	// With a CryptoAdaptor, derivation routes through it; a failing
	// adaptor falls back instead of breaking the core path.
	hubCA, ca, ref2 := newCryptoAdaptorFixture(t)
	outCA, err := hubCA.deriveDataKey32(context.Background(), ref2, []byte("routed"))
	if err != nil || len(outCA) != 32 {
		t.Fatalf("capability-routed derivation failed: %v", err)
	}
	if ca.kdfCalls != 1 {
		t.Fatalf("routed KDF calls = %d, want 1", ca.kdfCalls)
	}
}
