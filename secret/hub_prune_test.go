package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type retentionEntry struct {
	version   string
	createdAt time.Time
	payload   []byte
}

// retentionVault is an in-memory vault implementing Adaptor + VersionStore
// (lifecycle policies live exclusively on module adaptors).
type retentionVault struct {
	name           string
	mu             sync.Mutex
	keys           map[string][]retentionEntry
	seq            int
	reportZeroTime bool

	listErr   error
	deleteErr error
	listCalls int
	putCalls  int
	rotCalls  int
	deletes   []string
}

func newRetentionVault(name string) *retentionVault {
	return &retentionVault{name: name, keys: make(map[string][]retentionEntry)}
}

func (r *retentionVault) Name() string { return r.name }

func (r *retentionVault) seed(key, version string, payload []byte) string {
	return r.seedAt(key, version, time.Now().UTC(), payload)
}

func (r *retentionVault) seedAt(key, version string, createdAt time.Time, payload []byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if version == "" {
		r.seq++
		version = "v" + strconv.Itoa(r.seq)
	}
	r.keys[key] = append(r.keys[key], retentionEntry{
		version:   version,
		createdAt: createdAt,
		payload:   bytes.Clone(payload),
	})
	return version
}

func (r *retentionVault) Get(_ context.Context, ref Ref) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries := r.keys[ref.Key]
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: retentionvault: unknown key", ErrSecretNotFound)
	}
	if ref.Version == "" {
		return bytes.Clone(entries[len(entries)-1].payload), nil
	}
	for _, e := range entries {
		if e.version == ref.Version {
			return bytes.Clone(e.payload), nil
		}
	}
	return nil, errors.New("retentionvault: unknown version")
}

func (r *retentionVault) appendLocked(key, explicitVer string, value *Buffer) (string, error) {
	if value == nil || value.IsDestroyed() {
		return "", ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		payload = bytes.Clone(raw)
		return nil
	}); err != nil {
		return "", err
	}
	ver := explicitVer
	if ver == "" {
		r.seq++
		ver = "v" + strconv.Itoa(r.seq)
	}
	r.keys[key] = append(r.keys[key], retentionEntry{
		version:   ver,
		createdAt: time.Now().UTC(),
		payload:   payload,
	})
	return ver, nil
}

func (r *retentionVault) Put(_ context.Context, ref Ref, value *Buffer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.putCalls++
	_, err := r.appendLocked(ref.Key, ref.Version, value)
	return err
}

func (r *retentionVault) Rotate(_ context.Context, ref Ref, value *Buffer) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rotCalls++
	return r.appendLocked(ref.Key, "", value)
}

func (r *retentionVault) ListVersions(_ context.Context, ref Ref) ([]VersionInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listCalls++
	if r.listErr != nil {
		return nil, r.listErr
	}
	entries := r.keys[ref.Key]
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: retentionvault: unknown key", ErrSecretNotFound)
	}
	out := make([]VersionInfo, 0, len(entries))
	for _, e := range entries {
		createdAt := e.createdAt
		if r.reportZeroTime {
			createdAt = time.Time{}
		}
		out = append(out, VersionInfo{ID: e.version, CreatedAt: createdAt})
	}
	return out, nil
}

func (r *retentionVault) DeleteVersion(_ context.Context, ref Ref, version string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.deleteErr != nil {
		return r.deleteErr
	}
	entries := r.keys[ref.Key]
	for i, e := range entries {
		if e.version == version {
			r.keys[ref.Key] = append(entries[:i], entries[i+1:]...)
			r.deletes = append(r.deletes, version)
			return nil
		}
	}
	return errors.New("retentionvault: unknown version")
}

func (r *retentionVault) versionCount(key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.keys[key])
}

func (r *retentionVault) listCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listCalls
}

func TestRotateNotifyInitialPutAndExpiredRotate(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	ref := Ref{Adaptor: "rv", Key: "db/password"}
	mod := &fakeOp{
		name:      "db-mod",
		ref:       ref,
		spec:      SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: time.Hour, GraceTTL: 30 * time.Minute},
	}
	if _, err := hub.RegisterOp(mod); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}

	if err := hub.RotateNotify(context.Background()); err != nil {
		t.Fatalf("RotateNotify initial: %v", err)
	}
	if rv.putCalls != 1 || rv.rotCalls != 0 {
		t.Fatalf("initial RotateNotify: put=%d rot=%d, want 1/0", rv.putCalls, rv.rotCalls)
	}

	if err := hub.RotateNotify(context.Background()); err != nil {
		t.Fatalf("RotateNotify fresh: %v", err)
	}
	if rv.rotCalls != 0 {
		t.Fatalf("fresh version should not rotate, rot=%d", rv.rotCalls)
	}

	rv.mu.Lock()
	rv.keys[ref.Key][0].createdAt = time.Now().UTC().Add(-2 * time.Hour)
	rv.mu.Unlock()
	if err := hub.RotateNotify(context.Background()); err != nil {
		t.Fatalf("RotateNotify expired: %v", err)
	}
	if rv.rotCalls != 1 {
		t.Fatalf("expired version should call Rotate once, got %d", rv.rotCalls)
	}
}

func TestRotateNotifyFailsClosedOnErrorsAndUnknownAge(t *testing.T) {
	master := newTestMaster(t)

	// Case 1: vault lacks VersionStore while module declares TTL > 0.
	hub1, _ := newTestHub(t, master)
	defer func() { _ = hub1.Close() }()
	_ = hub1.Register(&fakeVault{name: "novs"})
	_, _ = hub1.RegisterOp(&fakeOp{
		name:      "ttl-mod",
		ref:       Ref{Adaptor: "novs", Key: "k"},
		lifecycle: LifecyclePolicy{MaxKeep: 1, TTL: time.Hour},
	})
	if err := hub1.RotateNotify(context.Background()); !errors.Is(err, ErrVersionStoreNotSupported) {
		t.Fatalf("want ErrVersionStoreNotSupported, got %v", err)
	}

	// Case 2: vault reports zero CreatedAt while module declares TTL > 0.
	hub2, _ := newTestHub(t, master)
	defer func() { _ = hub2.Close() }()
	rv := newRetentionVault("rv")
	rv.reportZeroTime = true
	rv.seed("k", "v1", sealForTest(t, Ref{Adaptor: "rv", Key: "k"}, master, "sec"))
	_ = hub2.Register(rv)
	_, _ = hub2.RegisterOp(&fakeOp{
		name:      "ttl-mod",
		ref:       Ref{Adaptor: "rv", Key: "k"},
		lifecycle: LifecyclePolicy{MaxKeep: 1, TTL: time.Hour},
	})
	if err := hub2.RotateNotify(context.Background()); !errors.Is(err, ErrUnknownVersionAge) {
		t.Fatalf("want ErrUnknownVersionAge, got %v", err)
	}

	// Case 3 (P0-1 regression): non-ErrSecretNotFound ListVersions error must
	// fail closed without calling Put.
	hub3, _ := newTestHub(t, master)
	defer func() { _ = hub3.Close() }()
	rvOutage := newRetentionVault("rv")
	outageErr := errors.New("backend 503 unavailable")
	rvOutage.listErr = outageErr
	_ = hub3.Register(rvOutage)
	_, _ = hub3.RegisterOp(&fakeOp{
		name:      "ttl-mod",
		ref:       Ref{Adaptor: "rv", Key: "k"},
		lifecycle: LifecyclePolicy{MaxKeep: 1, TTL: time.Hour},
	})
	if err := hub3.RotateNotify(context.Background()); !errors.Is(err, outageErr) {
		t.Fatalf("want outage error from RotateNotify, got %v", err)
	}
	if rvOutage.putCalls != 0 || rvOutage.rotCalls != 0 {
		t.Fatalf("RotateNotify must not write on transient ListVersions failure: put=%d rot=%d", rvOutage.putCalls, rvOutage.rotCalls)
	}
}

func TestRotateForEnforcesMaxKeepAndReportsRetentionFailure(t *testing.T) {
	master := newTestMaster(t)
	ring := NewRingAuditLogger(32)
	hub, err := newTestHub(t, master, WithAuditLogger(ring))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	ref := Ref{Adaptor: "rv", Key: "db/password"}
	_, err = hub.RegisterOp(&fakeOp{
		name:      "db",
		ref:       ref,
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: 0, GraceTTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}

	for i := range 3 {
		if err := hub.RotateFor(context.Background(), "db"); err != nil {
			t.Fatalf("RotateFor %d: %v", i+1, err)
		}
	}
	if got := rv.versionCount(ref.Key); got != 2 {
		t.Fatalf("backend holds %d versions, want 2", got)
	}
	if len(rv.deletes) != 1 || rv.deletes[0] != "v1" {
		t.Fatalf("deleted = %v, want [v1]", rv.deletes)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest unreadable after prune: %v", err)
	}
	foundPruneAudit := false
	for _, ev := range ring.Events() {
		if ev.Action == AuditActionPrune && ev.Outcome == AuditOutcomeSuccess && ev.Version == "v1" {
			foundPruneAudit = true
		}
	}
	if !foundPruneAudit {
		t.Fatalf("expected AuditActionPrune success audit for v1, got %+v", ring.Events())
	}

	// Failure to delete stale version is reported while keeping latest readable.
	rv.deleteErr = errors.New("backend refuses deletion")
	if err := hub.RotateFor(context.Background(), "db"); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("expected retention error, got %v", err)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest unreadable after failed prune: %v", err)
	}
}

func TestRelayEnforcesRetentionOnDestination(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	src := newRetentionVault("src")
	dst := newRetentionVault("dst")
	_ = hub.Register(src)
	_ = hub.Register(dst)

	refKey := "svc/shared"
	srcRef := Ref{Adaptor: "src", Key: refKey}
	dstRef := Ref{Adaptor: "dst", Key: refKey}
	_, err = hub.RegisterOp(&fakeOp{
		name:      "shared",
		ref:       srcRef,
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: 0, GraceTTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	sealed := sealForTest(t, srcRef, master, "relay-val")
	src.seed(refKey, "s1", sealed)
	dst.seed(refKey, "d1", sealed)
	dst.seed(refKey, "d2", sealed)

	// Relaying to unowned dst applies no policy unless dst has an owner.
	if err := hub.Relay(context.Background(), srcRef, dstRef); err != nil {
		t.Fatalf("Relay unowned dst: %v", err)
	}
	// If dst is owned by a DIFFERENT module, Relay must fail closed.
	_, err = hub.RegisterOp(&fakeOp{
		name:      "other",
		ref:       dstRef,
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: 0, GraceTTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("RegisterOp other: %v", err)
	}
	if err := hub.Relay(context.Background(), srcRef, dstRef); !errors.Is(err, ErrDuplicateModuleRef) {
		t.Fatalf("cross-module Relay err = %v, want ErrDuplicateModuleRef", err)
	}
}

func TestPruneEnforcesModuleLifecyclePolicyAndAudits(t *testing.T) {
	master := newTestMaster(t)
	ring := NewRingAuditLogger(16)
	hub, err := newTestHub(t, master, WithAuditLogger(ring))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	ref := Ref{Key: "db/password"}
	_, err = hub.RegisterOp(&fakeOp{
		name:      "db",
		ref:       ref,
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: 0, GraceTTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}

	now := time.Now().UTC()
	rv.seedAt(ref.Key, "v1", now.Add(-3*time.Hour), []byte("old-1"))
	rv.seedAt(ref.Key, "v2", now.Add(-2*time.Hour), []byte("old-2"))
	rv.seedAt(ref.Key, "v3", now.Add(-10*time.Minute), []byte("fresh"))

	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(deleted) != 2 || deleted[0] != "v1" || deleted[1] != "v2" {
		t.Fatalf("deleted = %v, want [v1 v2]", deleted)
	}
	if got := rv.versionCount(ref.Key); got != 1 {
		t.Fatalf("remaining count = %d, want 1", got)
	}
	// Registry/config events (register, register-op, set-default) are audited
	// too since the 2026-12-28 audit; assert on prune events specifically.
	pruneEvents := 0
	for _, ev := range ring.Events() {
		if ev.Action == AuditActionPrune && ev.Outcome == AuditOutcomeSuccess && ev.Ref == ref.Key {
			pruneEvents++
		}
	}
	if pruneEvents != 2 {
		t.Fatalf("prune audit events = %d, want 2", pruneEvents)
	}
}

func TestPruneNeverRetiresLatestVersionAndFailsClosedOnBadOrder(t *testing.T) {
	master := newTestMaster(t)
	hub, _ := newTestHub(t, master)
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	ref := Ref{Key: "db/password"}
	_, _ = hub.RegisterOp(&fakeOp{
		name:      "db",
		ref:       ref,
		lifecycle: LifecyclePolicy{MaxKeep: 1, TTL: 0, GraceTTL: time.Minute},
	})

	now := time.Now().UTC()
	rv.seedAt(ref.Key, "only", now.Add(-5*time.Hour), []byte("sole"))
	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil || len(deleted) != 0 {
		t.Fatalf("sole latest must survive: deleted=%v err=%v", deleted, err)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("sole latest unreadable: %v", err)
	}

	// Multiple versions all older than GraceTTL: older retired, latest survives.
	rv.seedAt(ref.Key, "v2", now.Add(-4*time.Hour), []byte("old-2"))
	rv.seedAt(ref.Key, "v3", now.Add(-3*time.Hour), []byte("old-3"))
	deleted, err = hub.Prune(context.Background(), ref)
	if err != nil || len(deleted) != 2 || deleted[0] != "only" || deleted[1] != "v2" {
		t.Fatalf("all-old prune: deleted=%v err=%v, want [only v2]", deleted, err)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest unreadable after all-old prune: %v", err)
	}

	// Misordered timestamps must fail closed with zero deletions.
	rv.keys[ref.Key] = []retentionEntry{
		{version: "newer", createdAt: now.Add(-time.Hour), payload: []byte("a")},
		{version: "older", createdAt: now.Add(-2 * time.Hour), payload: []byte("b")},
	}
	deleted, err = hub.Prune(context.Background(), ref)
	if !errors.Is(err, ErrInvalidVersionOrder) || len(deleted) != 0 {
		t.Fatalf("misordered list: deleted=%v err=%v, want ErrInvalidVersionOrder", deleted, err)
	}
}

func TestGraceTTLNeverDeletesUnknownAge(t *testing.T) {
	master := newTestMaster(t)
	hub, _ := newTestHub(t, master)
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.reportZeroTime = true
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	ref := Ref{Key: "db/password"}
	_, _ = hub.RegisterOp(&fakeOp{
		name:      "db",
		ref:       ref,
		lifecycle: LifecyclePolicy{MaxKeep: 5, TTL: 0, GraceTTL: time.Minute},
	})
	for range 3 {
		rv.seed(ref.Key, "", []byte("v"))
	}

	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(deleted) != 0 || rv.versionCount(ref.Key) != 3 {
		t.Fatalf("unknown-age versions must not be deleted by GraceTTL: deleted=%v count=%d", deleted, rv.versionCount(ref.Key))
	}
}

func TestPruneValidatesModuleTargetsAndVersionStore(t *testing.T) {
	master := newTestMaster(t)
	hub, _ := newTestHub(t, master)
	defer func() { _ = hub.Close() }()

	_ = hub.Register(&fakeVault{name: "novs"})
	if _, err := hub.Prune(context.Background(), Ref{Adaptor: "novs", Key: "  "}); err == nil {
		t.Fatal("Prune with empty ref.Key must fail")
	}
	if _, err := hub.Prune(context.Background(), Ref{Adaptor: "novs", Key: "k"}, "ghost"); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("want ErrAdaptorNotFound for unknown target, got %v", err)
	}
	if _, err := hub.Prune(context.Background(), Ref{Adaptor: "novs", Key: "unregistered"}); !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("want ErrOpNotFound for unregistered ref, got %v", err)
	}
	_, _ = hub.RegisterOp(&fakeOp{
		name:      "mod",
		ref:       Ref{Adaptor: "novs", Key: "k"},
		lifecycle: LifecyclePolicy{MaxKeep: 1},
	})
	if _, err := hub.Prune(context.Background(), Ref{Adaptor: "novs", Key: "k"}); !errors.Is(err, ErrVersionStoreNotSupported) {
		t.Fatalf("want ErrVersionStoreNotSupported, got %v", err)
	}

	// P1-2 regression: Prune must resolve policy per target, not apply mod A's
	// policy to mod B's vault when passed as an explicit target.
	rv1 := newRetentionVault("rv1")
	rv2 := newRetentionVault("rv2")
	_ = hub.Register(rv1)
	_ = hub.Register(rv2)
	_, _ = hub.RegisterOp(&fakeOp{
		name:      "mod1",
		ref:       Ref{Adaptor: "rv1", Key: "shared"},
		lifecycle: LifecyclePolicy{MaxKeep: 1, TTL: 0, GraceTTL: time.Minute},
	})
	_, _ = hub.RegisterOp(&fakeOp{
		name:      "mod2",
		ref:       Ref{Adaptor: "rv2", Key: "shared"},
		lifecycle: LifecyclePolicy{MaxKeep: 3, TTL: 0, GraceTTL: 24 * time.Hour},
	})
	now := time.Now().UTC()
	for i := range 3 {
		rv2.seedAt("shared", fmt.Sprintf("v%d", i+1), now.Add(-time.Minute), []byte("x"))
	}
	deleted, err := hub.Prune(context.Background(), Ref{Adaptor: "rv1", Key: "shared"}, "rv2")
	if err != nil {
		t.Fatalf("Prune rv2: %v", err)
	}
	if len(deleted) != 0 || rv2.versionCount("shared") != 3 {
		t.Fatalf("rv2 should use mod2 policy (keep 3), got deleted=%v count=%d", deleted, rv2.versionCount("shared"))
	}
}

func TestPruneIntervalOptionValidation(t *testing.T) {
	master := newTestMaster(t)
	if _, err := newTestHub(t, master, WithPruneInterval(0)); err == nil {
		t.Fatal("WithPruneInterval(0) must fail")
	}
	if _, err := newTestHub(t, master, WithPruneInterval(-time.Second)); err == nil {
		t.Fatal("WithPruneInterval(-1s) must fail")
	}
	hub, err := newTestHub(t, master, WithPruneInterval(time.Hour))
	if err != nil {
		t.Fatalf("New with interval: %v", err)
	}
	_ = hub.Close()
}

func TestPruneIntervalRetiresAndStopsOnClose(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithPruneInterval(10*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rv := newRetentionVault("rv")
	_ = hub.Register(rv)
	_ = hub.SetDefault("rv")

	ref := Ref{Key: "db/password"}
	untracked := Ref{Key: "db/untracked"}
	_, _ = hub.RegisterOp(&fakeOp{
		name:      "db",
		ref:       ref,
		lifecycle: LifecyclePolicy{MaxKeep: 2, TTL: 0, GraceTTL: time.Minute},
	})
	now := time.Now().UTC()
	rv.seedAt(ref.Key, "old", now.Add(-time.Hour), sealForTest(t, ref, master, "old"))
	rv.seedAt(ref.Key, "fresh", now, sealForTest(t, ref, master, "fresh"))
	rv.seedAt(untracked.Key, "old", now.Add(-time.Hour), sealForTest(t, untracked, master, "old"))

	if _, err := hub.Refresh(context.Background(), ref); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for rv.versionCount(ref.Key) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("background prune did not retire stale version: count=%d", rv.versionCount(ref.Key))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := rv.versionCount(untracked.Key); got != 1 {
		t.Fatalf("untracked key count = %d, want 1", got)
	}

	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	calls := rv.listCount()
	time.Sleep(50 * time.Millisecond)
	if got := rv.listCount(); got != calls {
		t.Fatalf("background prune kept running after Close: %d -> %d", calls, got)
	}
	if _, err := hub.Prune(context.Background(), ref); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("Prune after Close = %v, want ErrHubClosed", err)
	}
}

func TestRefTrackerBounded(t *testing.T) {
	tracker := newRefTracker(2)
	tracker.add(Ref{Adaptor: "a", Key: "k1", Version: "v1"})
	tracker.add(Ref{Adaptor: "a", Key: "k2"})
	tracker.add(Ref{Adaptor: "a", Key: "k1"})
	tracker.add(Ref{Adaptor: "a", Key: "k3"})

	got := tracker.snapshot()
	want := []Ref{{Adaptor: "a", Key: "k1"}, {Adaptor: "a", Key: "k3"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("snapshot = %v, want %v", got, want)
	}
}
