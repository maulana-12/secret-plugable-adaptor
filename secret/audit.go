package secret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"
)

// AuditAction identifies the security-relevant Hub operation being recorded.
type AuditAction string

const (
	AuditActionRegister    AuditAction = "register"
	AuditActionRegisterOp  AuditAction = "register-op"
	AuditActionSetDefault  AuditAction = "set-default"
	AuditActionExecute     AuditAction = "execute"
	AuditActionEncrypt     AuditAction = "encrypt"
	AuditActionDecrypt     AuditAction = "decrypt"
	AuditActionSign        AuditAction = "sign"
	AuditActionHMAC        AuditAction = "hmac"
	AuditActionVerify      AuditAction = "verify"
	AuditActionRefresh     AuditAction = "refresh"
	AuditActionRotate      AuditAction = "rotate"
	AuditActionRelay       AuditAction = "relay"
	AuditActionRewrap      AuditAction = "rewrap"
	AuditActionWatchNotify AuditAction = "watch-notify"
	AuditActionSpotClaim   AuditAction = "spot-claim"
	AuditActionClose       AuditAction = "close"
)

// AuditOutcome reports whether an audited operation succeeded, failed, or was
// denied by policy/capacity controls.
type AuditOutcome string

const (
	AuditOutcomeSuccess AuditOutcome = "success"
	AuditOutcomeFailure AuditOutcome = "failure"
	AuditOutcomeDenied  AuditOutcome = "denied"
)

const (
	defaultAuditRingCapacity = 256
	maxAuditFieldLen         = 256
)

// AuditEvent is a structured, strictly value-free security audit record.
// By construction it contains only metadata identifiers (timestamp, action,
// ref, adaptor, keyID, version, outcome, and canonical error code) and never
// carries plaintext secrets, ciphertext envelopes, or key material.
type AuditEvent struct {
	Timestamp time.Time    `json:"timestamp"`
	Action    AuditAction  `json:"action"`
	Ref       string       `json:"ref,omitempty"`
	Adaptor   string       `json:"adaptor,omitempty"`
	KeyID     string       `json:"key_id,omitempty"`
	Version   string       `json:"version,omitempty"`
	Outcome   AuditOutcome `json:"outcome"`
	Op        string       `json:"op,omitempty"`
	ErrorCode string       `json:"error_code,omitempty"`
}

// AuditLogger receives structured, value-free AuditEvents emitted by the Hub.
// Implementations must be safe for concurrent use by multiple goroutines.
type AuditLogger interface {
	Log(ctx context.Context, event AuditEvent)
}

// AuditLoggerFunc adapts a plain function to the AuditLogger interface.
type AuditLoggerFunc func(ctx context.Context, event AuditEvent)

// Log implements AuditLogger.
func (f AuditLoggerFunc) Log(ctx context.Context, event AuditEvent) {
	if f != nil {
		f(ctx, event)
	}
}

// NopAuditLogger discards all audit events. It is used when no AuditLogger is
// configured on the Hub.
type NopAuditLogger struct{}

// Log implements AuditLogger as a no-op.
func (NopAuditLogger) Log(context.Context, AuditEvent) {}

// JSONAuditLogger writes sanitized, value-free AuditEvents as newline-delimited
// JSON objects to an io.Writer in a thread-safe manner.
type JSONAuditLogger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// NewJSONAuditLogger validates w and returns a thread-safe JSONAuditLogger.
func NewJSONAuditLogger(w io.Writer) (*JSONAuditLogger, error) {
	if w == nil {
		return nil, fmt.Errorf("secret: audit logger writer cannot be nil")
	}
	return &JSONAuditLogger{
		w:   w,
		now: time.Now,
	}, nil
}

// Log sanitizes event and encodes it as a single JSON line. Audit logging still
// records canceled/timed-out operations regardless of ctx state and recovers
// panics from underlying writers so logging never disrupts secret operations.
func (l *JSONAuditLogger) Log(_ context.Context, event AuditEvent) {
	if l == nil || l.w == nil {
		return
	}
	clean := sanitizeAuditEvent(event, l.now())

	l.mu.Lock()
	defer l.mu.Unlock()
	defer func() {
		_ = recover()
	}()

	enc := json.NewEncoder(l.w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(clean)
}

// RingAuditLogger is a thread-safe, bounded in-memory ring buffer storing the
// most recent sanitized AuditEvents for programmatic inspection and tests.
type RingAuditLogger struct {
	mu       sync.Mutex
	cap      int
	events   []AuditEvent
	next     int
	full     bool
	now      func() time.Time
	recorded uint64
}

// NewRingAuditLogger constructs a bounded RingAuditLogger (defaults to 256
// entries when capacity <= 0).
func NewRingAuditLogger(capacity int) *RingAuditLogger {
	if capacity <= 0 {
		capacity = defaultAuditRingCapacity
	}
	return &RingAuditLogger{
		cap:    capacity,
		events: make([]AuditEvent, capacity),
		now:    time.Now,
	}
}

// Log sanitizes event and appends it to the bounded ring buffer.
func (r *RingAuditLogger) Log(_ context.Context, event AuditEvent) {
	if r == nil {
		return
	}
	clean := sanitizeAuditEvent(event, r.now())

	r.mu.Lock()
	defer r.mu.Unlock()

	r.events[r.next] = clean
	r.next = (r.next + 1) % r.cap
	if r.next == 0 {
		r.full = true
	}
	r.recorded++
}

// Events returns a chronological snapshot of retained AuditEvents.
func (r *RingAuditLogger) Events() []AuditEvent {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.full {
		out := make([]AuditEvent, r.next)
		copy(out, r.events[:r.next])
		return out
	}

	out := make([]AuditEvent, r.cap)
	n := copy(out, r.events[r.next:])
	copy(out[n:], r.events[:r.next])
	return out
}

// Len returns the number of events currently retained in the ring buffer.
func (r *RingAuditLogger) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.full {
		return r.cap
	}
	return r.next
}

// Clear resets the ring buffer, removing all stored audit records.
func (r *RingAuditLogger) Clear() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.events)
	r.next = 0
	r.full = false
}

// NewAuditEvent constructs a sanitized, value-free AuditEvent from Ref metadata
// and maps any error onto a fixed sentinel error code (never raw error text).
func NewAuditEvent(action AuditAction, ref Ref, keyID string, outcome AuditOutcome, err error) AuditEvent {
	ev := AuditEvent{
		Timestamp: time.Now().UTC(),
		Action:    action,
		Ref:       ref.Key,
		Adaptor:   ref.Adaptor,
		KeyID:     keyID,
		Version:   ref.Version,
		Outcome:   outcome,
	}
	if err != nil {
		if ev.Outcome == "" || ev.Outcome == AuditOutcomeSuccess {
			if errors.Is(err, ErrCapacityExceeded) || errors.Is(err, ErrAADVerifyFailed) || errors.Is(err, ErrMlockFailed) {
				ev.Outcome = AuditOutcomeDenied
			} else {
				ev.Outcome = AuditOutcomeFailure
			}
		}
		ev.ErrorCode = auditErrorCode(err)
	} else if ev.Outcome == "" {
		ev.Outcome = AuditOutcomeSuccess
	}
	return sanitizeAuditEvent(ev, ev.Timestamp)
}

func sanitizeAuditEvent(ev AuditEvent, fallbackNow time.Time) AuditEvent {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = fallbackNow.UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	ev.Action = AuditAction(sanitizeAuditToken(string(ev.Action)))
	ev.Ref = sanitizeAuditToken(ev.Ref)
	ev.Adaptor = sanitizeAuditToken(ev.Adaptor)
	ev.KeyID = sanitizeAuditToken(ev.KeyID)
	ev.Version = sanitizeAuditToken(ev.Version)
	ev.Op = sanitizeAuditToken(ev.Op)
	ev.ErrorCode = sanitizeAuditToken(ev.ErrorCode)

	switch ev.Outcome {
	case AuditOutcomeSuccess, AuditOutcomeFailure, AuditOutcomeDenied:
	default:
		if ev.ErrorCode != "" {
			ev.Outcome = AuditOutcomeFailure
		} else {
			ev.Outcome = AuditOutcomeSuccess
		}
	}
	return ev
}

// sanitizeAuditToken strips control/newline characters to prevent log injection
// and bounds field length.
func sanitizeAuditToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxAuditFieldLen))
	count := 0
	for _, r := range s {
		if count >= maxAuditFieldLen {
			break
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// auditErrorCode maps sentinel errors to fixed static identifiers so arbitrary
// backend or caller error messages can never leak sensitive text into audit logs.
func auditErrorCode(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrNoDefaultAdaptor):
		return "no_default_adaptor"
	case errors.Is(err, ErrDuplicateAdaptor):
		return "duplicate_adaptor"
	case errors.Is(err, ErrAdaptorNotFound):
		return "adaptor_not_found"
	case errors.Is(err, ErrOpNotFound):
		return "op_not_found"
	case errors.Is(err, ErrDuplicateOp):
		return "duplicate_op"
	case errors.Is(err, ErrBufferDestroyed):
		return "buffer_destroyed"
	case errors.Is(err, ErrMlockFailed):
		return "mlock_failed"
	case errors.Is(err, ErrCapacityExceeded):
		return "capacity_exceeded"
	case errors.Is(err, ErrPayloadTooLarge):
		return "payload_too_large"
	case errors.Is(err, ErrKeyNotFound):
		return "key_not_found"
	case errors.Is(err, ErrAADVerifyFailed):
		return "aad_verify_failed"
	case errors.Is(err, ErrHubClosed):
		return "hub_closed"
	case errors.Is(err, ErrWriterNotSupported):
		return "writer_not_supported"
	case errors.Is(err, ErrPlaintextCacheRejected):
		return "plaintext_cache_rejected"
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context_deadline_exceeded"
	default:
		return "operation_error"
	}
}

type auditLoggerCarrier interface {
	auditLogger() AuditLogger
}

type auditedKeyProvider struct {
	KeyProvider
	logger AuditLogger
}

func (a auditedKeyProvider) auditLogger() AuditLogger {
	return a.logger
}

var auditLoggerByMap sync.Map // map[uintptr]AuditLogger

func plaintextRefsPtr(m map[string]struct{}) uintptr {
	if m == nil {
		return 0
	}
	return reflect.ValueOf(m).Pointer()
}

// WithAuditLogger configures a value-free AuditLogger on the Hub.
// Fails closed if logger is nil.
func WithAuditLogger(logger AuditLogger) Option {
	return func(c *hubConfig) error {
		if logger == nil {
			return fmt.Errorf("secret: nil audit logger")
		}
		if c.keyProvider != nil {
			c.keyProvider = auditedKeyProvider{
				KeyProvider: c.keyProvider,
				logger:      logger,
			}
		}
		if c.plaintextRefs == nil {
			c.plaintextRefs = make(map[string]struct{})
		}
		if ptr := plaintextRefsPtr(c.plaintextRefs); ptr != 0 {
			auditLoggerByMap.Store(ptr, logger)
		}
		return nil
	}
}

// AuditLogger returns the configured AuditLogger for the Hub, or NopAuditLogger
// if none was configured.
func (h *Hub) AuditLogger() AuditLogger {
	if h == nil {
		return NopAuditLogger{}
	}
	if carrier, ok := h.cfg.keyProvider.(auditLoggerCarrier); ok && carrier.auditLogger() != nil {
		return carrier.auditLogger()
	}
	if ptr := plaintextRefsPtr(h.cfg.plaintextRefs); ptr != 0 {
		if v, ok := auditLoggerByMap.Load(ptr); ok {
			if l, ok := v.(AuditLogger); ok && l != nil {
				return l
			}
		}
	}
	return NopAuditLogger{}
}

// RecordAudit sanitizes event and emits it to the Hub's configured AuditLogger,
// recovering any panic so audit logging never interrupts secret operations.
func (h *Hub) RecordAudit(ctx context.Context, event AuditEvent) {
	logger := h.AuditLogger()
	if _, isNop := logger.(NopAuditLogger); isNop {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	clean := sanitizeAuditEvent(event, time.Now().UTC())
	defer func() {
		_ = recover()
	}()
	logger.Log(ctx, clean)
}
