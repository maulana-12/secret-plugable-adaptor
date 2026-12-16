package secret

import (
	"sync"
	"testing"
)

func TestVersionTrackerTransitions(t *testing.T) {
	tr := newVersionTracker()
	ref := Ref{Adaptor: "fake", Key: "db/password"}

	old, changed := tr.observe(ref, "v1")
	if !changed || old != "" {
		t.Fatalf("first observation: old=%q changed=%v, want fresh change", old, changed)
	}
	old, changed = tr.observe(ref, "v2")
	if !changed || old != "v1" {
		t.Fatalf("transition: old=%q changed=%v, want v1 and change", old, changed)
	}
	old, changed = tr.observe(ref, "v2")
	if changed || old != "v2" {
		t.Fatalf("duplicate: old=%q changed=%v, want unchanged", old, changed)
	}
	if v, ok := tr.current(ref); !ok || v != "v2" {
		t.Fatalf("current: version=%q ok=%v, want v2", v, ok)
	}
	if tr.size() != 1 {
		t.Fatalf("size = %d, want 1", tr.size())
	}
}

func TestVersionTrackerPerRefIsolation(t *testing.T) {
	tr := newVersionTracker()
	a := Ref{Adaptor: "fake", Key: "a"}
	b := Ref{Adaptor: "fake", Key: "b"}

	tr.observe(a, "v1")
	if old, changed := tr.observe(b, "v1"); !changed || old != "" {
		t.Fatalf("other ref with same version must be independent: old=%q changed=%v", old, changed)
	}
	// Same key on a different adaptor tracks separately.
	c := Ref{Adaptor: "other", Key: "a"}
	if old, changed := tr.observe(c, "v1"); !changed || old != "" {
		t.Fatalf("other adaptor with same key must be independent: old=%q changed=%v", old, changed)
	}
	if tr.size() != 3 {
		t.Fatalf("size = %d, want 3", tr.size())
	}
}

func TestVersionTrackerEmptyVersionAlwaysAccepted(t *testing.T) {
	tr := newVersionTracker()
	ref := Ref{Key: "k"}
	tr.observe(ref, "v1")
	if old, changed := tr.observe(ref, ""); !changed {
		t.Fatalf("empty version must be accepted: old=%q changed=%v", old, changed)
	}
	if _, ok := tr.current(ref); !ok || tr.size() != 1 {
		t.Fatal("empty version must not overwrite the tracked value")
	}
}

func TestVersionTrackerForget(t *testing.T) {
	tr := newVersionTracker()
	ref := Ref{Key: "db/password"}
	tr.observe(ref, "v1")
	tr.forget(ref)
	if _, ok := tr.current(ref); ok {
		t.Fatal("state must be gone after forget")
	}
	old, changed := tr.observe(ref, "v1")
	if !changed || old != "" {
		t.Fatalf("post-forget observation must be fresh: old=%q changed=%v", old, changed)
	}
	tr.forget(ref) // idempotent
}

func TestEventDeduperGate(t *testing.T) {
	d := newEventDeduper()
	ref := Ref{Adaptor: "fake", Key: "db/password"}

	// Pub/Sub double-fire: first accepted, duplicate dropped.
	if _, changed := d.accept(ref, "v7"); !changed {
		t.Fatal("first notification must pass")
	}
	if _, changed := d.accept(ref, "v7"); changed {
		t.Fatal("duplicate notification must be dropped")
	}
	// Real rotation passes with the old version attached.
	old, changed := d.accept(ref, "v8")
	if !changed || old != "v7" {
		t.Fatalf("rotation: old=%q changed=%v, want v7 and change", old, changed)
	}
	// Invalidation makes the next event fresh again.
	d.forget(ref)
	if _, changed := d.accept(ref, "v8"); !changed {
		t.Fatal("post-forget notification must pass")
	}
}

func TestVersionTrackerConcurrentObserve(t *testing.T) {
	tr := newVersionTracker()
	ref := Ref{Adaptor: "fake", Key: "contended"}

	var wg sync.WaitGroup
	accepted := make(chan string, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			version := "v1"
			if n%2 == 0 {
				version = "v2"
			}
			if _, changed := tr.observe(ref, version); changed {
				accepted <- version
			}
		}(i)
	}
	wg.Wait()
	close(accepted)
	if len(accepted) == 0 {
		t.Fatal("at least one concurrent observation must be accepted")
	}
	if got := tr.size(); got != 1 {
		t.Fatalf("size = %d, want 1", got)
	}
}
