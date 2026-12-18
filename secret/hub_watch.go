package secret

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// RotationWatcher unifies the four rotation-event doors inside the hub
// (DEC-20261216-134000): (1) native Watcher goroutine per ref, (2)
// Versioner polling with jitter, (3) external Notify injection, (4) a
// net/http push webhook helper. Every door feeds the same pipeline:
// dedupe version -> re-fetch ciphertext -> update cache -> fan-out
// metadata-only Event to subscribers.
//
// The watcher owns no secret material: it moves opaque envelopes and
// metadata exactly like the rest of the core.
type RotationWatcher struct {
	hub    *Hub
	dedupe *eventDeduper
}

// NewRotationWatcher builds a rotation watcher driving the given hub.
func NewRotationWatcher(h *Hub) (*RotationWatcher, error) {
	if h == nil {
		return nil, fmt.Errorf("secret: rotation watcher requires a hub")
	}
	return &RotationWatcher{hub: h, dedupe: newEventDeduper()}, nil
}

// Notify is door 3: external metadata injection (e.g. a backend relays
// Pub/Sub messages to the application). The pipeline dedupes, re-fetches
// the ciphertext from the backend, refreshes the cache entry, and
// fans the Event out to subscribers.
func (w *RotationWatcher) Notify(ctx context.Context, ref Ref, newVersion string) error {
	return w.process(ctx, ref, newVersion, EventNotify)
}

// process runs the shared rotation pipeline for one event. Errors mean
// the event was not applied; duplicates are silently dropped.
func (w *RotationWatcher) process(ctx context.Context, ref Ref, newVersion string, reason EventReason) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.hub.closedErr(); err != nil {
		return err
	}
	adaptor, err := w.hub.reg.resolve(ref)
	if err != nil {
		return err
	}

	old, changed := w.dedupe.accept(ref, newVersion)
	if !changed {
		return nil
	}

	blob, err := adaptor.Get(ctx, ref)
	if err != nil {
		w.dedupe.forget(ref)
		return fmt.Errorf("secret: %s: watcher re-fetch: %w", formatRef(ref), err)
	}

	breakGlass := w.hub.isPlaintextRef(adaptor.Name(), ref)
	keyID := ""
	if !breakGlass {
		hdr, herr := envelope.ParseHeader(blob, envelope.WithMaxPayloadSize(w.hub.cfg.maxPayload))
		if herr != nil {
			w.dedupe.forget(ref)
			return fmt.Errorf("secret: %s: watcher header: %w", formatRef(ref), translateEnvelopeError(herr))
		}
		keyID = hdr.KeyID
	}
	if err := w.hub.cache.put(ref, newVersion, keyID, blob, breakGlass); err != nil {
		w.dedupe.forget(ref)
		return fmt.Errorf("secret: %s: watcher cache: %w", formatRef(ref), err)
	}
	w.hub.trackRef(adaptor.Name(), ref.Key)

	w.hub.dispatchEvent(Event{
		Ref:        ref,
		OldVersion: old,
		NewVersion: newVersion,
		Reason:     reason,
	})
	return nil
}

// WatchNative is door 1: attach to the adaptor's native push channel
// (GSM Pub/Sub subscriber, webhook client) and pump events into the
// pipeline until the context is cancelled.
func (w *RotationWatcher) WatchNative(ctx context.Context, ref Ref) error {
	adaptor, err := w.hub.reg.resolve(ref)
	if err != nil {
		return err
	}
	cs, ok := w.hub.reg.capabilitiesFor(adaptor.Name())
	if !ok || cs.watcher == nil {
		return fmt.Errorf("secret: %s: adaptor %q has no Watcher capability", formatRef(ref), adaptor.Name())
	}
	events, stop, err := cs.watcher.Watch(ctx, ref)
	if err != nil {
		return fmt.Errorf("secret: %s: watch: %w", formatRef(ref), err)
	}

	go func() {
		for ev := range events {
			_ = w.process(ctx, ev.Ref, ev.NewVersion, ev.Reason)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = stop()
	}()
	return nil
}

// Poll is door 2: polling fallback for backends without native push. The
// Versioner metadata is compared through the same dedupe pipeline at a
// jittered interval so a fleet of pollers never aligns into a spike.
func (w *RotationWatcher) Poll(ctx context.Context, ref Ref, interval time.Duration) error {
	if interval <= 0 {
		return fmt.Errorf("secret: %s: poll interval must be positive", formatRef(ref))
	}
	adaptor, err := w.hub.reg.resolve(ref)
	if err != nil {
		return err
	}
	cs, ok := w.hub.reg.capabilitiesFor(adaptor.Name())
	if !ok || cs.versioner == nil {
		return fmt.Errorf("secret: %s: adaptor %q has no Versioner capability", formatRef(ref), adaptor.Name())
	}

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(jittered(interval)):
			}
			version, err := cs.versioner.Version(ctx, ref)
			if err != nil {
				continue // transient backend failure; retry next tick
			}
			_ = w.process(ctx, ref, version, EventPoll)
		}
	}()
	return nil
}

// jittered spreads an interval over [1x, 1.2x) to de-synchronize
// polling fleets.
func jittered(base time.Duration) time.Duration {
	spread := base / 5
	if spread <= 0 {
		return base
	}
	return base + spread/2
}

// notifyPayload is the webhook request body for door 4.
type notifyPayload struct {
	Adaptor string `json:"adaptor"`
	Key     string `json:"key"`
	Version string `json:"version"`
}

// NotifyHandler is door 4: an http.Handler receiving push notifications
// (POST JSON {adaptor, key, version}). Mount it behind the integrator's
// own net/http server; the hub owns no ports and reads no env.
func (w *RotationWatcher) NotifyHandler() http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var p notifyPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.Key == "" {
			http.Error(rw, "invalid notification payload", http.StatusBadRequest)
			return
		}
		if err := w.Notify(r.Context(), Ref{Adaptor: p.Adaptor, Key: p.Key}, p.Version); err != nil {
			http.Error(rw, "notification rejected", http.StatusInternalServerError)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	}
}
