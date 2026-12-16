package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

func sealTestEnvelope(t *testing.T, keyName, keyID string, plaintext []byte) []byte {
	t.Helper()
	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	masterBuf, err := locked.NewFromBytes(rawKey)
	if err != nil {
		t.Fatalf("locked.NewFromBytes master: %v", err)
	}
	defer func() { _ = masterBuf.Destroy() }()

	plainBuf, err := locked.NewFromBytes(bytes.Clone(plaintext))
	if err != nil {
		t.Fatalf("locked.NewFromBytes plain: %v", err)
	}
	defer func() { _ = plainBuf.Destroy() }()

	blob, err := envelope.Seal(plainBuf, keyName, keyID, masterBuf)
	if err != nil {
		t.Fatalf("envelope.Seal: %v", err)
	}
	return blob
}

func TestSecretValue_LifecycleRevealAndPanicSafeDestroy(t *testing.T) {
	raw := []byte("super-secret-db-password")
	orig := bytes.Clone(raw)
	ref := Ref{Adaptor: "gsm", Key: "db/password", Version: "v4"}

	sv, err := newSecretValueFromBytes(raw, ref, "v4", "k1")
	if err != nil {
		t.Fatalf("newSecretValueFromBytes: %v", err)
	}
	// Caller slice must be wiped immediately.
	for i, b := range raw {
		if b != 0x00 {
			t.Fatalf("caller raw[%d] = %#x, want 0x00", i, b)
		}
	}

	gotRef, gotVer, gotKeyID := sv.meta()
	if gotRef != ref || gotVer != "v4" || gotKeyID != "k1" {
		t.Fatalf("meta = (%+v, %q, %q)", gotRef, gotVer, gotKeyID)
	}

	if err := sv.revealBytes(func(plain []byte) error {
		if !bytes.Equal(plain, orig) {
			t.Fatalf("revealBytes = %q, want %q", plain, orig)
		}
		return nil
	}); err != nil {
		t.Fatalf("revealBytes: %v", err)
	}

	// Ensure secretValue exposes no String/GoString/Bytes/Marshal methods.
	typ := reflect.TypeOf(sv)
	for _, forbidden := range []string{"String", "GoString", "Bytes", "MarshalJSON", "MarshalText", "MarshalBinary"} {
		if _, exists := typ.MethodByName(forbidden); exists {
			t.Fatalf("security violation: secretValue exposes forbidden method %s", forbidden)
		}
	}

	if err := sv.destroy(); err != nil {
		t.Fatalf("destroy 1: %v", err)
	}
	if err := sv.destroy(); err != nil {
		t.Fatalf("destroy 2: %v", err)
	}
	if !sv.isDestroyed() {
		t.Fatal("expected isDestroyed() == true after destroy")
	}
	if err := sv.reveal(func(*Buffer) error { return nil }); !errors.Is(err, ErrBufferDestroyed) {
		t.Fatalf("reveal after destroy = %v, want ErrBufferDestroyed", err)
	}
}

func TestCiphertextCache_RejectsPlaintextUnlessBreakGlass(t *testing.T) {
	c := newCiphertextCache(16, 5*time.Minute)
	ref := Ref{Adaptor: "gsm", Key: "api/key"}
	plaintext := []byte("raw-unencrypted-secret-value")

	// Default policy must reject non-envelope plaintext.
	if err := c.put(ref, "v1", "k1", plaintext, false); !errors.Is(err, ErrPlaintextCacheRejected) {
		t.Fatalf("put(plaintext, allowPlaintext=false) = %v, want ErrPlaintextCacheRejected", err)
	}
	if c.len() != 0 {
		t.Fatalf("cache len = %d, want 0 after rejected plaintext", c.len())
	}

	// Valid spa1 ciphertext succeeds and never contains plaintext.
	blob := sealTestEnvelope(t, ref.Key, "k1", plaintext)
	if err := c.put(ref, "v1", "k1", blob, false); err != nil {
		t.Fatalf("put(ciphertext): %v", err)
	}
	got, ok := c.get(ref)
	if !ok {
		t.Fatal("expected cache hit for ciphertext entry")
	}
	if got.version != "v1" || got.keyID != "k1" || !bytes.Equal(got.ciphertext, blob) {
		t.Fatalf("unexpected cached entry: %+v", got)
	}
	if bytes.Contains(got.ciphertext, plaintext) {
		t.Fatal("cached ciphertext must never contain raw plaintext")
	}

	// Mutating returned slice must not corrupt cached bytes.
	got.ciphertext[0] ^= 0xFF
	got2, ok := c.get(ref)
	if !ok || !bytes.Equal(got2.ciphertext, blob) {
		t.Fatal("cache entry was mutated through returned slice")
	}

	// Explicit break-glass allowPlaintext=true is permitted when configured.
	bgRef := Ref{Adaptor: "vault", Key: "legacy/plaintext"}
	if err := c.put(bgRef, "v1", "", plaintext, true); err != nil {
		t.Fatalf("put(break-glass plaintext): %v", err)
	}
	if _, ok := c.get(bgRef); !ok {
		t.Fatal("expected cache hit for explicit break-glass plaintext ref")
	}
}

func TestCiphertextCache_TTLExpiryAndLRUEviction(t *testing.T) {
	c := newCiphertextCache(2, 10*time.Second)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	refA := Ref{Adaptor: "gsm", Key: "k/a"}
	refB := Ref{Adaptor: "gsm", Key: "k/b"}
	refC := Ref{Adaptor: "gsm", Key: "k/c"}

	blobA := sealTestEnvelope(t, refA.Key, "k1", []byte("val-a"))
	blobB := sealTestEnvelope(t, refB.Key, "k1", []byte("val-b"))
	blobC := sealTestEnvelope(t, refC.Key, "k1", []byte("val-c"))

	if err := c.put(refA, "v1", "k1", blobA, false); err != nil {
		t.Fatalf("put A: %v", err)
	}
	if err := c.put(refB, "v1", "k1", blobB, false); err != nil {
		t.Fatalf("put B: %v", err)
	}

	// Access refA so refB becomes the least-recently-used item.
	if _, ok := c.get(refA); !ok {
		t.Fatal("expected hit on refA")
	}

	// Inserting refC at capacity=2 must evict refB, retaining refA and refC.
	if err := c.put(refC, "v1", "k1", blobC, false); err != nil {
		t.Fatalf("put C: %v", err)
	}
	if c.len() != 2 {
		t.Fatalf("len = %d, want 2", c.len())
	}
	if _, ok := c.get(refB); ok {
		t.Fatal("expected refB to be LRU-evicted")
	}
	if _, ok := c.get(refA); !ok {
		t.Fatal("expected refA to remain in cache")
	}

	// Advance clock past TTL (10s) -> entries expire lazily on get.
	now = now.Add(10 * time.Second)
	if _, ok := c.get(refA); ok {
		t.Fatal("expected refA to expire at TTL boundary")
	}
	if _, ok := c.get(refC); ok {
		t.Fatal("expected refC to expire at TTL boundary")
	}
	if c.len() != 0 {
		t.Fatalf("expected expired entries to be removed, len = %d", c.len())
	}
}

func TestCiphertextCache_ReplaceAndInvalidationPaths(t *testing.T) {
	c := newCiphertextCache(8, 5*time.Minute)

	latestRef := Ref{Adaptor: "gsm", Key: "db/pass"}
	v1Ref := Ref{Adaptor: "gsm", Key: "db/pass", Version: "v1"}
	v2Ref := Ref{Adaptor: "gsm", Key: "db/pass", Version: "v2"}
	otherRef := Ref{Adaptor: "vault", Key: "db/pass"}

	blobV1 := sealTestEnvelope(t, "db/pass", "k1", []byte("pass-v1"))
	blobV2 := sealTestEnvelope(t, "db/pass", "k2", []byte("pass-v2"))
	blobVault := sealTestEnvelope(t, "db/pass", "k1", []byte("pass-vault"))

	_ = c.put(latestRef, "v1", "k1", blobV1, false)
	_ = c.put(v1Ref, "v1", "k1", blobV1, false)
	_ = c.put(otherRef, "v1", "k1", blobVault, false)

	// replace on pinned v2Ref also invalidates stale latestRef alias.
	if err := c.replace(v2Ref, "v2", "k2", blobV2, false); err != nil {
		t.Fatalf("replace v2: %v", err)
	}
	if _, ok := c.get(latestRef); ok {
		t.Fatal("expected stale latestRef entry to be invalidated when pinned version replaced")
	}
	gotV2, ok := c.get(v2Ref)
	if !ok || gotV2.keyID != "k2" {
		t.Fatalf("expected v2Ref hit with keyID=k2, got ok=%v entry=%+v", ok, gotV2)
	}

	// invalidateKey removes all gsm:db/pass entries without touching vault:db/pass.
	if removed := c.invalidateKey("gsm", "db/pass"); removed != 2 {
		t.Fatalf("invalidateKey removed %d, want 2", removed)
	}
	if _, ok := c.get(otherRef); !ok {
		t.Fatal("expected vault:db/pass to remain unaffected by gsm invalidation")
	}

	// Concurrent get/put/invalidate under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			r := Ref{Adaptor: "gsm", Key: fmt.Sprintf("concurrent/%d", id%3)}
			for i := 0; i < 20; i++ {
				_ = c.put(r, "v1", "k1", blobV1, false)
				_, _ = c.get(r)
				if i%5 == 0 {
					c.invalidate(r)
				}
			}
		}(g)
	}
	wg.Wait()
}
