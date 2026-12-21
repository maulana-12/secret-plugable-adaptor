package secret

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// retentionVault is an in-memory versioned backend implementing the Pruner
// capability so tests can observe Hub-enforced deletion. Versions are named
// v1, v2, ... in insertion order (oldest first), matching the Pruner list
// contract. reportZeroTime simulates backends that do not expose creation
// times.
type retentionVault struct {
	name           string
	mu             sync.Mutex
	keys           map[string][]retentionEntry
	seq            int
	reportZeroTime bool
	policy         RetentionPolicy

	listErr   error
	deleteErr error
	listCalls int
	deletes   []string
}

type retentionEntry struct {
	version   string
	createdAt time.Time
	payload   []byte
}

func newRetentionVault(name string) *retentionVault {
	return &retentionVault{name: name, keys: make(map[string][]retentionEntry)}
}

func (r *retentionVault) Name() string { return r.name }

// setRetentionPolicy configures the module-declared policy before Register.
func (r *retentionVault) setRetentionPolicy(policy RetentionPolicy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policy = policy
}

// RetentionPolicy implements Pruner, declaring this module's retention policy.
func (r *retentionVault) RetentionPolicy() RetentionPolicy {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.policy
}

// seed stores a payload under key as an explicit or auto-generated version.
func (r *retentionVault) seed(key, version string, payload []byte) string {
	return r.seedAt(key, version, time.Now().UTC(), payload)
}

// seedAt stores a payload under key with an explicit creation time.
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
		return nil, errors.New("retentionvault: unknown key")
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

func (r *retentionVault) Put(_ context.Context, ref Ref, value *Buffer) error {
	if value == nil || value.IsDestroyed() {
		return ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		payload = bytes.Clone(raw)
		return nil
	}); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	version := ref.Version
	if version == "" {
		r.seq++
		version = "v" + strconv.Itoa(r.seq)
	}
	r.keys[ref.Key] = append(r.keys[ref.Key], retentionEntry{
		version:   version,
		createdAt: time.Now().UTC(),
		payload:   payload,
	})
	return nil
}

func (r *retentionVault) Version(_ context.Context, ref Ref) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries := r.keys[ref.Key]
	if len(entries) == 0 {
		return "", errors.New("retentionvault: unknown key")
	}
	return entries[len(entries)-1].version, nil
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
		return nil, errors.New("retentionvault: unknown key")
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

// bareWriter is a Writer-only adaptor without the Pruner capability.
type bareWriter struct {
	name string
}

func (b *bareWriter) Name() string { return b.name }

func (b *bareWriter) Get(_ context.Context, _ Ref) ([]byte, error) {
	return nil, errors.New("barewriter: read-only stub")
}

func (b *bareWriter) Put(_ context.Context, _ Ref, _ *Buffer) error { return nil }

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

func TestRotateEnforcesMaxVersions(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{KeepVersions: 2})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	for i := 0; i < 3; i++ {
		if err := hub.Rotate(context.Background(), ref, nil); err != nil {
			t.Fatalf("Rotate %d: %v", i+1, err)
		}
	}

	// Three rotations under a keep-2 policy: only the newest two survive,
	// the oldest (transition) version is deleted first.
	if got := rv.versionCount(ref.Key); got != 2 {
		t.Fatalf("backend holds %d versions, want 2", got)
	}
	if len(rv.deletes) != 1 || rv.deletes[0] != "v1" {
		t.Fatalf("deleted versions = %v, want [v1]", rv.deletes)
	}

	// The latest value remains readable on the backend after pruning.
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest value unreadable after pruning: %v", err)
	}
}

func TestRotateWithoutPolicyNeverDeletes(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	for i := 0; i < 3; i++ {
		if err := hub.Rotate(context.Background(), ref, nil); err != nil {
			t.Fatalf("Rotate %d: %v", i+1, err)
		}
	}
	if got := rv.versionCount(ref.Key); got != 3 {
		t.Fatalf("backend holds %d versions without a policy, want 3", got)
	}
	if len(rv.deletes) != 0 {
		t.Fatalf("versions deleted without a policy: %v", rv.deletes)
	}
}

func TestRotateRetentionFailureIsReported(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{KeepVersions: 2})
	rv.deleteErr = errors.New("backend refuses deletion")
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	var rotateErr error
	for i := 0; i < 3; i++ {
		// Retention only triggers once the backend holds more versions
		// than the policy keeps: the third rotation is the first delete.
		rotateErr = hub.Rotate(context.Background(), ref, nil)
	}
	if rotateErr == nil {
		t.Fatal("Rotate must report a retention failure")
	}
	if !strings.Contains(rotateErr.Error(), "retention") {
		t.Fatalf("error %q does not identify the retention failure", rotateErr)
	}
	// The new version is committed regardless; nothing was deleted.
	if got := rv.versionCount(ref.Key); got != 3 {
		t.Fatalf("backend holds %d versions, want 3 (no deletion attempted)", got)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest value unreadable after failed pruning: %v", err)
	}
}

func TestPruneValidatesPolicyAndCapability(t *testing.T) {
	master := newTestMaster(t)

	// No active policy declared: deletion must not even be attempted.
	noPolicy, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = noPolicy.Close() }()
	rv := newRetentionVault("rv")
	if err := noPolicy.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := noPolicy.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	deleted, err := noPolicy.Prune(context.Background(), Ref{Key: "db/password"})
	if !errors.Is(err, ErrRetentionPolicyNotConfigured) {
		t.Fatalf("Prune without policy err = %v, want ErrRetentionPolicyNotConfigured", err)
	}
	if deleted != nil {
		t.Fatalf("Prune without policy deleted %v", deleted)
	}

	// Policy configured but the target lacks the Pruner capability.
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if err := hub.Register(&bareWriter{name: "bare"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := hub.Prune(context.Background(), Ref{Adaptor: "bare", Key: "db/password"}); !errors.Is(err, ErrPrunerNotSupported) {
		t.Fatalf("Prune on non-pruner target err = %v, want ErrPrunerNotSupported", err)
	}

	// Unknown target names fail like Rotate targets do.
	if _, err := hub.Prune(context.Background(), Ref{Key: "db/password"}, "ghost"); !errors.Is(err, ErrAdaptorNotFound) {
		t.Fatalf("Prune with unknown target err = %v, want ErrAdaptorNotFound", err)
	}

	// Empty ref.Key is rejected before any backend call.
	if _, err := hub.Prune(context.Background(), Ref{Key: "  "}); err == nil {
		t.Fatal("Prune with an empty ref.Key must fail")
	}

	// A TTL-only module policy is a valid configuration too.
	rv.setRetentionPolicy(RetentionPolicy{MaxAge: time.Hour})
	ttlHub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New TTL hub: %v", err)
	}
	defer func() { _ = ttlHub.Close() }()
	if err := ttlHub.Register(rv); err != nil {
		t.Fatalf("Register on TTL hub: %v", err)
	}
	if err := ttlHub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault on TTL hub: %v", err)
	}
	rv.seed("db/password", "v1", []byte("seeded"))
	if _, err := ttlHub.Prune(context.Background(), Ref{Key: "db/password"}); err != nil {
		t.Fatalf("Prune with TTL-only policy: %v", err)
	}
}

func TestRegisterRejectsInvalidRetentionPolicy(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	for _, policy := range []RetentionPolicy{
		{KeepVersions: -1},
		{MaxAge: -time.Second},
	} {
		rv := newRetentionVault("bad")
		rv.setRetentionPolicy(policy)
		if err := hub.Register(rv); err == nil {
			t.Fatalf("Register with invalid policy %+v must fail", policy)
		}
	}
}

func TestPerAdaptorRetentionPolicy(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	gsm := newRetentionVault("gsm")
	gsm.setRetentionPolicy(RetentionPolicy{KeepVersions: 2})
	vault := newRetentionVault("vault")
	vault.setRetentionPolicy(RetentionPolicy{KeepVersions: 3})
	for _, a := range []*retentionVault{gsm, vault} {
		if err := hub.Register(a); err != nil {
			t.Fatalf("Register %q: %v", a.Name(), err)
		}
	}

	ref := Ref{Key: "db/password"}
	for i := 0; i < 4; i++ {
		if err := hub.Rotate(context.Background(), ref, nil, "gsm", "vault"); err != nil {
			t.Fatalf("Rotate %d: %v", i+1, err)
		}
	}
	if got := gsm.versionCount(ref.Key); got != 2 {
		t.Fatalf("gsm holds %d versions under keep-2, want 2", got)
	}
	if got := vault.versionCount(ref.Key); got != 3 {
		t.Fatalf("vault holds %d versions under keep-3, want 3", got)
	}
}

func TestPruneEnforcesConfiguredRetention(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{KeepVersions: 2})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	for i := 0; i < 4; i++ {
		rv.seed(ref.Key, "", []byte{byte(i)})
	}

	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(deleted) != 2 || deleted[0] != "v1" || deleted[1] != "v2" {
		t.Fatalf("deleted versions = %v, want [v1 v2]", deleted)
	}
	if got := rv.versionCount(ref.Key); got != 2 {
		t.Fatalf("backend holds %d versions, want 2", got)
	}
	// The newest two survived.
	versions, err := rv.ListVersions(context.Background(), ref)
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != 2 || versions[0].ID != "v3" || versions[1].ID != "v4" {
		t.Fatalf("remaining versions = %v, want [v3 v4]", versions)
	}
}

func TestPruneVersionTTLRetiresExpiredVersions(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{MaxAge: 90 * time.Minute})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	now := time.Now().UTC()
	rv.seedAt(ref.Key, "v1", now.Add(-3*time.Hour), []byte("old-1"))
	rv.seedAt(ref.Key, "v2", now.Add(-2*time.Hour), []byte("old-2"))
	rv.seedAt(ref.Key, "v3", now.Add(-30*time.Minute), []byte("fresh"))

	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(deleted) != 2 || deleted[0] != "v1" || deleted[1] != "v2" {
		t.Fatalf("deleted versions = %v, want [v1 v2]", deleted)
	}
	if got := rv.versionCount(ref.Key); got != 1 {
		t.Fatalf("backend holds %d versions, want 1", got)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest value unreadable after TTL pruning: %v", err)
	}
}

func TestPruneNeverRetiresLatestVersionForAge(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{MaxAge: time.Hour})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	now := time.Now().UTC()

	// Sole version older than MaxAge: latest must survive (no rotation has
	// happened, so it is the only readable value).
	rv.seedAt(ref.Key, "v1", now.Add(-3*time.Hour), []byte("only"))
	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune (sole stale version): %v", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("deleted versions = %v, want none (latest is protected)", deleted)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest sole version unreadable after TTL prune: %v", err)
	}

	// Multiple versions all older than MaxAge: stale older versions are
	// retired, but the latest stays readable.
	rv.seedAt(ref.Key, "v2", now.Add(-2*time.Hour), []byte("old"))
	rv.seedAt(ref.Key, "v3", now.Add(-90*time.Minute), []byte("also-old"))
	deleted, err = hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune (all old): %v", err)
	}
	wantDeleted := []string{"v1", "v2"}
	if len(deleted) != len(wantDeleted) || deleted[0] != wantDeleted[0] || deleted[1] != wantDeleted[1] {
		t.Fatalf("deleted versions = %v, want %v", deleted, wantDeleted)
	}
	if _, err := rv.Get(context.Background(), ref); err != nil {
		t.Fatalf("latest version unreadable after TTL prune: %v", err)
	}
}

func TestPruneFailsClosedOnMisorderedVersionList(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{KeepVersions: 1})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	now := time.Now().UTC()
	// Violates the oldest-first contract: newer timestamp listed first.
	rv.seedAt(ref.Key, "newer-first", now.Add(-time.Hour), []byte("a"))
	rv.seedAt(ref.Key, "older-last", now.Add(-2*time.Hour), []byte("b"))

	deleted, err := hub.Prune(context.Background(), ref)
	if !errors.Is(err, ErrInvalidVersionOrder) {
		t.Fatalf("Prune error = %v, want ErrInvalidVersionOrder", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("deleted versions = %v, want none on misordered list", deleted)
	}
	if got := rv.versionCount(ref.Key); got != 2 {
		t.Fatalf("backend holds %d versions, want 2 (fail-closed)", got)
	}
}

func TestVersionTTLOverridesKeepWindowForExpiredVersions(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{KeepVersions: 3, MaxAge: 30 * time.Minute})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	now := time.Now().UTC()
	rv.seedAt(ref.Key, "v1", now.Add(-2*time.Hour), []byte("stale"))
	rv.seedAt(ref.Key, "v2", now.Add(-20*time.Minute), []byte("mid"))
	rv.seedAt(ref.Key, "v3", now.Add(-10*time.Minute), []byte("fresh"))

	// All three fit the keep-3 window, but the TTL retires the stale one:
	// MaxAge is authoritative even inside the count window.
	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "v1" {
		t.Fatalf("deleted versions = %v, want [v1]", deleted)
	}
	if got := rv.versionCount(ref.Key); got != 2 {
		t.Fatalf("backend holds %d versions, want 2", got)
	}
}

func TestPruneIntervalOptionValidation(t *testing.T) {
	master := newTestMaster(t)

	if _, err := newTestHub(t, master, WithPruneInterval(0)); err == nil {
		t.Fatal("WithPruneInterval(0) must fail")
	}
	if _, err := newTestHub(t, master, WithPruneInterval(-time.Second)); err == nil {
		t.Fatal("WithPruneInterval with a negative interval must fail")
	}

	// Module policies register after New, so an interval without a policy is
	// accepted and simply a no-op until a Pruner with an active policy is
	// registered.
	hub, err := newTestHub(t, master, WithPruneInterval(time.Hour))
	if err != nil {
		t.Fatalf("New with interval: %v", err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestPruneIntervalRetiresTrackedExpiredVersions(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithPruneInterval(10*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{MaxAge: 5 * time.Second})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	untracked := Ref{Key: "db/untracked"}
	now := time.Now().UTC()
	rv.seedAt(ref.Key, "old", now.Add(-time.Hour), []byte("stale"))
	rv.seedAt(ref.Key, "fresh", now, []byte("fresh"))
	rv.seedAt(untracked.Key, "old", now.Add(-time.Hour), []byte("never-tracked"))

	// Reading through the Hub records the ref for the background prune loop;
	// the untracked key is never seen and must stay untouched.
	if _, err := hub.Envelope(context.Background(), ref); err != nil {
		t.Fatalf("Envelope: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for rv.versionCount(ref.Key) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("background prune did not retire stale version: count=%d", rv.versionCount(ref.Key))
		}
		time.Sleep(5 * time.Millisecond)
	}
	versions, err := rv.ListVersions(context.Background(), ref)
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != 1 || versions[0].ID != "fresh" {
		t.Fatalf("remaining versions = %v, want [fresh]", versions)
	}
	if got := rv.versionCount(untracked.Key); got != 1 {
		t.Fatalf("untracked ref holds %d versions, want 1", got)
	}
}

func TestPruneIntervalStopsOnClose(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithPruneInterval(10*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{MaxAge: time.Minute})
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	rv.seedAt(ref.Key, "old", time.Now().UTC().Add(-time.Hour), []byte("stale"))
	if _, err := hub.Envelope(context.Background(), ref); err != nil {
		t.Fatalf("Envelope: %v", err)
	}

	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	calls := rv.listCount()
	time.Sleep(50 * time.Millisecond)
	if got := rv.listCount(); got != calls {
		t.Fatalf("background prune kept running after Close: list calls %d -> %d", calls, got)
	}
	if _, err := hub.Prune(context.Background(), ref); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("Prune after Close err = %v, want ErrHubClosed", err)
	}
}

func TestRefTrackerBounded(t *testing.T) {
	tracker := newRefTracker(2)
	tracker.add(Ref{Adaptor: "a", Key: "k1", Version: "v1"})
	tracker.add(Ref{Adaptor: "a", Key: "k2"})
	tracker.add(Ref{Adaptor: "a", Key: "k1"}) // touch k1: k2 becomes oldest
	tracker.add(Ref{Adaptor: "a", Key: "k3"})

	got := tracker.snapshot()
	want := []Ref{
		{Adaptor: "a", Key: "k1"},
		{Adaptor: "a", Key: "k3"},
	}
	if len(got) != len(want) {
		t.Fatalf("snapshot = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("snapshot[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestVersionTTLNeverDeletesUnknownAge(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	rv := newRetentionVault("rv")
	rv.setRetentionPolicy(RetentionPolicy{MaxAge: time.Minute})
	rv.reportZeroTime = true // backend that does not expose creation times
	if err := hub.Register(rv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("rv"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	ref := Ref{Key: "db/password"}
	for i := 0; i < 3; i++ {
		rv.seed(ref.Key, "", []byte{byte(i)})
	}

	deleted, err := hub.Prune(context.Background(), ref)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("TTL deleted versions with unknown age: %v", deleted)
	}
	if got := rv.versionCount(ref.Key); got != 3 {
		t.Fatalf("backend holds %d versions, want 3 (fail-safe)", got)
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
	dst.setRetentionPolicy(RetentionPolicy{KeepVersions: 2})
	for _, v := range []*retentionVault{src, dst} {
		if err := hub.Register(v); err != nil {
			t.Fatalf("Register %q: %v", v.Name(), err)
		}
	}

	from := Ref{Adaptor: "src", Key: "db/password"}
	to := Ref{Adaptor: "dst", Key: "db/password"}
	blob := sealForTest(t, from, master, "relay-value")
	src.seed(from.Key, "v1", blob)
	// Destination already holds two stale versions.
	dst.seed(to.Key, "old-1", []byte("stale-1"))
	dst.seed(to.Key, "old-2", []byte("stale-2"))

	if err := hub.Relay(context.Background(), from, to); err != nil {
		t.Fatalf("Relay: %v", err)
	}

	// Relay added one version (3 total) and retention kept only the newest
	// two: the copied envelope plus the last transition version.
	if got := dst.versionCount(to.Key); got != 2 {
		t.Fatalf("destination holds %d versions, want 2", got)
	}
	versions, err := dst.ListVersions(context.Background(), to)
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != 2 || versions[0].ID != "old-2" {
		t.Fatalf("remaining destination versions = %v, want [old-2 <new>]", versions)
	}
}
