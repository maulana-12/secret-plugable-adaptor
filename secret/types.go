package secret

import "time"

// Ref identifies a secret inside a backend adaptor. Every field is
// metadata: a Ref never carries secret values.
type Ref struct {
	// Adaptor selects the backend; "" means the default adaptor.
	Adaptor string
	// Key is the logical secret name inside the backend.
	Key string
	// Version pins a backend version; "" means latest.
	Version string
}

// EventReason describes why an Event was emitted.
type EventReason string

const (
	// EventNotify is emitted for backend-native push notifications
	// (e.g. GSM Pub/Sub, webhook).
	EventNotify EventReason = "notify"

	// EventPoll is emitted by the Versioner polling fallback loop.
	EventPoll EventReason = "poll"

	// EventRotatePush is emitted by hub.Rotate after a new version has
	// been sealed and written to every Writer backend.
	EventRotatePush EventReason = "rotate-push"
)

// Event is a metadata-only rotation notification. It never carries
// secret values or keys: subscribers act on ref + version identity and
// consume fresh material through Execute.
type Event struct {
	Ref        Ref
	OldVersion string
	NewVersion string
	Reason     EventReason
}

// TransitionMode selects how an envelope key transition is applied
// during rewrap.
type TransitionMode string

const (
	// TransitionImmediate retires the old key as soon as rewrap finishes.
	TransitionImmediate TransitionMode = "immediate"

	// TransitionDuration keeps the previous key for a bounded overlap
	// window so two-way rollouts can read values sealed with it.
	TransitionDuration TransitionMode = "duration"
)

// TransitionPolicy controls envelope key transition semantics
// (precedence: ref > adaptor > global).
type TransitionPolicy struct {
	// Mode selects immediate retirement or a bounded overlap window.
	Mode TransitionMode
	// Duration is the overlap window; only meaningful when Mode is
	// TransitionDuration.
	Duration time.Duration
}

// RefPolicy is the per-ref policy override. Every field is opt-in and
// must come from explicit configuration, never from the environment.
type RefPolicy struct {
	// Plaintext is the break-glass escape hatch: store and serve the
	// value un-enveloped so legacy readers can consume it directly.
	Plaintext bool
	// Transition overrides the envelope key transition for this ref.
	Transition TransitionPolicy
}
