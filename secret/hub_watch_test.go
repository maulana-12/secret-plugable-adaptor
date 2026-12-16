package secret

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// watchFake is a local backend with Watcher + Versioner + Writer for
// driving the four event doors in tests.
type watchFake struct {
	name     string
	mu       sync.Mutex
	blobs    map[string][]byte
	versions map[string]string
	subs     map[string][]chan Event
	getCalls atomic.Int32
}

func newWatchFake(name string, blobs map[string][]byte) *watchFake {
	return &watchFake{name: name, blobs: blobs, versions: map[string]string{}, subs: map[string][]chan Event{}}
}

func (f *watchFake) Name() string { return f.name }

func (f *watchFake) Get(_ context.Context, ref Ref) ([]byte, error) {
	f.getCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	blob, ok := f.blobs[ref.Key]
	if !ok {
		return nil, errors.New("watchFake: unknown key")
	}
	return append([]byte(nil), blob...), nil
}

func (f *watchFake) Put(_ context.Context, ref Ref, value *Buffer) error {
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		payload = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		return err
	}
	f.mu.Lock()
	f.blobs[ref.Key] = payload
	newVersion := bumpVersion(f.versions[ref.Key])
	f.versions[ref.Key] = newVersion
	subs := append([]chan Event(nil), f.subs[ref.Key]...)
	f.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- Event{Ref: Ref{Adaptor: f.name, Key: ref.Key}, NewVersion: newVersion, Reason: EventNotify}:
		default:
		}
	}
	return nil
}

func (f *watchFake) Version(_ context.Context, ref Ref) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.versions[ref.Key], nil
}

func (f *watchFake) Watch(ctx context.Context, ref Ref) (<-chan Event, func() error, error) {
	ch := make(chan Event, 16)
	f.mu.Lock()
	f.subs[ref.Key] = append(f.subs[ref.Key], ch)
	f.mu.Unlock()
	return ch, func() error {
		f.mu.Lock()
		defer f.mu.Unlock()
		all := f.subs[ref.Key]
		for i, c := range all {
			if c == ch {
				f.subs[ref.Key] = append(all[:i], all[i+1:]...)
				break
			}
		}
		return nil
	}, nil
}

// bump records a new backend version natively and pushes the event to
// native watchers (simulating a self-rotating manager).
func (f *watchFake) bump(key, newVersion string) {
	f.mu.Lock()
	f.versions[key] = newVersion
	subs := append([]chan Event(nil), f.subs[key]...)
	f.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- Event{Ref: Ref{Adaptor: f.name, Key: key}, OldVersion: "prev", NewVersion: newVersion, Reason: EventNotify}:
		default:
		}
	}
}

func bumpVersion(current string) string {
	return current + "+1"
}

func newWatcherFixture(t *testing.T) (*Hub, *RotationWatcher, *watchFake, Ref) {
	t.Helper()
	ref := Ref{Key: "db/password"}
	master := newTestMaster(t)
	sealed := sealForTest(t, ref, master, "s3cret-value")
	backend := newWatchFake("fake", map[string][]byte{"db/password": sealed})

	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	if err := hub.Register(backend); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault("fake"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	rw, err := NewRotationWatcher(hub)
	if err != nil {
		t.Fatalf("NewRotationWatcher: %v", err)
	}
	return hub, rw, backend, ref
}

func collectEvents(t *testing.T, hub *Hub, ref Ref) (*sync.Mutex, *[]Event, func()) {
	t.Helper()
	var mu sync.Mutex
	var got []Event
	unsub := hub.Subscribe(ref, func(ev Event) {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	})
	return &mu, &got, func() { unsub() }
}

func TestNotifyDoorDedupesAndFansOut(t *testing.T) {
	hub, rw, backend, ref := newWatcherFixture(t)
	mu, got, _ := collectEvents(t, hub, ref)
	ctx := context.Background()

	if err := rw.Notify(ctx, ref, "v2"); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	mu.Lock()
	if len(*got) != 1 || (*got)[0].NewVersion != "v2" {
		t.Fatalf("events after first notify: %+v", *got)
	}
	mu.Unlock()
	if got2 := backend.getCalls.Load(); got2 != 1 {
		t.Fatalf("Get calls = %d, want 1", got2)
	}

	// Duplicate notification: deduped, no re-fetch, no event.
	if err := rw.Notify(ctx, ref, "v2"); err != nil {
		t.Fatalf("Notify duplicate: %v", err)
	}
	mu.Lock()
	count := len(*got)
	mu.Unlock()
	if count != 1 {
		t.Fatalf("duplicate notification produced events (%d)", count)
	}
	if got2 := backend.getCalls.Load(); got2 != 1 {
		t.Fatalf("Get calls after duplicate = %d, want 1", got2)
	}

	// New version: full pipeline with Old -> New metadata.
	if err := rw.Notify(ctx, ref, "v3"); err != nil {
		t.Fatalf("Notify v3: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*got) != 2 || (*got)[1].OldVersion != "v2" || (*got)[1].NewVersion != "v3" {
		t.Fatalf("events after v3: %+v", *got)
	}
	if (*got)[1].Reason != EventNotify {
		t.Fatalf("reason = %q, want notify", (*got)[1].Reason)
	}
}

func TestPollingDoorWithJitter(t *testing.T) {
	hub, rw, backend, ref := newWatcherFixture(t)
	mu, got, _ := collectEvents(t, hub, ref)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := rw.Poll(ctx, ref, 20*time.Millisecond); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	events := len(*got)
	mu.Unlock()
	if events < 1 {
		t.Fatal("polling produced no events")
	}
	backend.bump("db/password", "poll-v2")
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		mu.Lock()
		found := false
		for _, ev := range *got {
			if ev.NewVersion == "poll-v2" {
				found = true
			}
		}
		mu.Unlock()
		if found || time.Now().After(deadline) {
			if !found {
				t.Fatal("bumped version never surfaced through polling")
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestWebhookDoor(t *testing.T) {
	hub, rw, _, ref := newWatcherFixture(t)
	mu, got, _ := collectEvents(t, hub, ref)

	server := httptest.NewServer(rw.NotifyHandler())
	defer server.Close()

	body := `{"adaptor":"fake","key":"` + ref.Key + `","version":"wh-1"}`
	resp, err := http.Post(server.URL, "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("webhook status = %d, want 204", resp.StatusCode)
	}
	mu.Lock()
	if len(*got) != 1 || (*got)[0].NewVersion != "wh-1" {
		t.Fatalf("events after webhook: %+v", *got)
	}
	mu.Unlock()

	bad, _ := http.Post(server.URL, "application/json", bytes.NewBufferString("{invalid"))
	bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid payload status = %d, want 400", bad.StatusCode)
	}
	getResp, _ := http.Get(server.URL)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getResp.StatusCode)
	}
}

func TestNativeDoorPumpsWatcherEvents(t *testing.T) {
	hub, rw, backend, ref := newWatcherFixture(t)
	mu, got, _ := collectEvents(t, hub, ref)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := rw.WatchNative(ctx, ref); err != nil {
		t.Fatalf("WatchNative: %v", err)
	}

	// The backend's native push (simulated by bump) flows into the pipeline.
	backend.bump("db/password", "native-v2")
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		mu.Lock()
		found := false
		for _, ev := range *got {
			if ev.NewVersion == "native-v2" {
				found = true
			}
		}
		mu.Unlock()
		if found || time.Now().After(deadline) {
			if !found {
				t.Fatal("native watcher event never reached subscribers")
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got2 := backend.getCalls.Load(); got2 < 1 {
		t.Fatalf("re-fetch calls = %d, want at least 1", got2)
	}

	// A hub whose adaptor lacks Watch capability is rejected cleanly.
	plainHub, err := newTestHub(t, newTestMaster(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = plainHub.Close() }()
	rw2, err := NewRotationWatcher(plainHub)
	if err != nil {
		t.Fatalf("NewRotationWatcher: %v", err)
	}
	if err := rw2.WatchNative(ctx, Ref{Key: "absent"}); err == nil {
		t.Fatal("WatchNative without a registered adaptor must fail")
	}
}

func TestRotationWatcherGuards(t *testing.T) {
	hub, rw, _, ref := newWatcherFixture(t)
	ctx := context.Background()

	if _, err := NewRotationWatcher(nil); err == nil {
		t.Fatal("nil hub must be rejected")
	}
	if err := rw.Poll(ctx, ref, 0); err == nil {
		t.Fatal("zero poll interval must be rejected")
	}
	if err := rw.Notify(ctx, Ref{Adaptor: "ghost", Key: "k"}, "v1"); err == nil {
		t.Fatal("notify for unknown adaptor must fail")
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := rw.Notify(ctx, ref, "v9"); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("want ErrHubClosed, got %v", err)
	}
}

func TestNotifyDoorRollsBackDedupeOnFailureAndRejectsInvalidEnvelope(t *testing.T) {
	hub, rw, backend, ref := newWatcherFixture(t)
	mu, got, _ := collectEvents(t, hub, ref)
	ctx := context.Background()

	// 1. Transient backend Get error must roll back dedupe so retry succeeds.
	backend.mu.Lock()
	delete(backend.blobs, ref.Key)
	backend.mu.Unlock()

	if err := rw.Notify(ctx, ref, "v2"); err == nil {
		t.Fatal("Notify with failing backend Get must return an error")
	}
	mu.Lock()
	if len(*got) != 0 {
		t.Fatalf("failed Notify must not emit events, got %+v", *got)
	}
	mu.Unlock()

	// Restore valid envelope and retry the exact same version "v2".
	master := newTestMaster(t)
	sealedV2 := sealForTest(t, ref, master, "rotated-v2")
	backend.mu.Lock()
	backend.blobs[ref.Key] = sealedV2
	backend.mu.Unlock()

	if err := rw.Notify(ctx, ref, "v2"); err != nil {
		t.Fatalf("retry Notify v2 after transient failure: %v", err)
	}
	mu.Lock()
	if len(*got) != 1 || (*got)[0].NewVersion != "v2" {
		t.Fatalf("expected retry Notify v2 to emit event, got %+v", *got)
	}
	mu.Unlock()

	// 2. Malformed / un-enveloped payload on non-plaintext ref must fail closed
	// and roll back dedupe without poisoning the cache.
	backend.mu.Lock()
	backend.blobs[ref.Key] = []byte("raw-plaintext-not-spa1")
	backend.mu.Unlock()

	if err := rw.Notify(ctx, ref, "v3"); err == nil {
		t.Fatal("Notify with non-envelope payload must fail closed")
	}
	mu.Lock()
	if len(*got) != 1 {
		t.Fatalf("malformed envelope Notify must not emit event, got %+v", *got)
	}
	mu.Unlock()
}
