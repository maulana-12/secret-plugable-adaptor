package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWithAuditLoggerOptionAndOrdering(t *testing.T) {
	if _, err := New(WithAuditLogger(nil)); err == nil {
		t.Fatal("WithAuditLogger(nil) must fail closed")
	}

	// Default Hub without WithAuditLogger returns NopAuditLogger.
	defaultHub, err := New()
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	defer func() { _ = defaultHub.Close() }()
	if _, ok := defaultHub.AuditLogger().(NopAuditLogger); !ok {
		t.Fatalf("expected NopAuditLogger by default, got %T", defaultHub.AuditLogger())
	}

	master := newTestMaster(t)

	// Case 1: WithKeyProvider before WithAuditLogger.
	ring1 := NewRingAuditLogger(16)
	hub1, err := New(
		WithKeyProvider(fixedProvider{key: master}),
		WithAuditLogger(ring1),
	)
	if err != nil {
		t.Fatalf("New(kp, audit): %v", err)
	}
	defer func() { _ = hub1.Close() }()

	hub1.RecordAudit(context.Background(), NewAuditEvent(
		AuditActionExecute,
		Ref{Adaptor: "vault", Key: "db/password", Version: "v3"},
		"k1",
		AuditOutcomeSuccess,
		nil,
	))
	if got := ring1.Len(); got != 1 {
		t.Fatalf("ring1 len = %d, want 1", got)
	}

	// Case 2: WithAuditLogger before WithKeyProvider.
	ring2 := NewRingAuditLogger(16)
	hub2, err := New(
		WithAuditLogger(ring2),
		WithKeyProvider(fixedProvider{key: master}),
	)
	if err != nil {
		t.Fatalf("New(audit, kp): %v", err)
	}
	defer func() { _ = hub2.Close() }()

	hub2.RecordAudit(context.Background(), NewAuditEvent(
		AuditActionRotate,
		Ref{Adaptor: "gsm", Key: "api/token", Version: "v2"},
		"k1",
		AuditOutcomeSuccess,
		nil,
	))
	if got := ring2.Len(); got != 1 {
		t.Fatalf("ring2 len = %d, want 1", got)
	}
}

func TestJSONAuditLoggerValueFreeAndSanitized(t *testing.T) {
	if _, err := NewJSONAuditLogger(nil); err == nil {
		t.Fatal("NewJSONAuditLogger(nil) must fail closed")
	}

	var buf bytes.Buffer
	logger, err := NewJSONAuditLogger(&buf)
	if err != nil {
		t.Fatalf("NewJSONAuditLogger: %v", err)
	}
	fixedNow := time.Date(2026, 12, 16, 15, 30, 0, 0, time.UTC)
	logger.now = func() time.Time { return fixedNow }

	// Simulate an error containing sensitive text; audit logger must map to a
	// static sentinel ErrorCode and strip control characters (no log injection).
	leakyErr := fmt.Errorf("%w: raw-secret-hunter2\ninjected-line", ErrAADVerifyFailed)
	ev := NewAuditEvent(
		AuditActionDecrypt,
		Ref{Adaptor: "vault\nforged", Key: "payments/hmac\r\nkey", Version: "v9"},
		"k2\x00evil",
		"",
		leakyErr,
	)
	ev.Op = "verify-jwt\n"

	logger.Log(context.Background(), ev)

	rawOutput := buf.String()
	if strings.Contains(rawOutput, "hunter2") || strings.Contains(rawOutput, "injected-line") {
		t.Fatalf("audit output leaked error details or newline injection: %s", rawOutput)
	}
	lines := strings.Split(strings.TrimSuffix(rawOutput, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected single NDJSON line, got %d: %q", len(lines), rawOutput)
	}

	var decoded AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("json.Unmarshal audit line: %v", err)
	}
	if decoded.Action != AuditActionDecrypt {
		t.Fatalf("Action = %q, want %q", decoded.Action, AuditActionDecrypt)
	}
	if decoded.Adaptor != "vaultforged" {
		t.Fatalf("sanitized Adaptor = %q, want %q", decoded.Adaptor, "vaultforged")
	}
	if decoded.Ref != "payments/hmackey" {
		t.Fatalf("sanitized Ref = %q, want %q", decoded.Ref, "payments/hmackey")
	}
	if decoded.KeyID != "k2evil" {
		t.Fatalf("sanitized KeyID = %q, want %q", decoded.KeyID, "k2evil")
	}
	if decoded.Outcome != AuditOutcomeDenied {
		t.Fatalf("Outcome = %q, want %q", decoded.Outcome, AuditOutcomeDenied)
	}
	if decoded.ErrorCode != "aad_verify_failed" {
		t.Fatalf("ErrorCode = %q, want %q", decoded.ErrorCode, "aad_verify_failed")
	}
}

func TestRingAuditLoggerBoundsAndConcurrency(t *testing.T) {
	ring := NewRingAuditLogger(3)
	for i := 1; i <= 5; i++ {
		ring.Log(context.Background(), AuditEvent{
			Action:  AuditActionRefresh,
			Ref:     "db/password",
			Version: fmt.Sprintf("v%d", i),
			Outcome: AuditOutcomeSuccess,
		})
	}

	if got := ring.Len(); got != 3 {
		t.Fatalf("Len() = %d, want 3", got)
	}
	events := ring.Events()
	if len(events) != 3 {
		t.Fatalf("len(Events()) = %d, want 3", len(events))
	}
	if events[0].Version != "v3" || events[1].Version != "v4" || events[2].Version != "v5" {
		t.Fatalf("unexpected ring order: %+v", events)
	}

	// Concurrent logging under -race must remain clean.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 20 {
				ring.Log(context.Background(), AuditEvent{
					Action:  AuditActionExecute,
					Ref:     fmt.Sprintf("svc/key-%d", id),
					Version: fmt.Sprintf("v%d", j),
					Outcome: AuditOutcomeSuccess,
				})
			}
		}(g)
	}
	wg.Wait()

	if got := ring.Len(); got != 3 {
		t.Fatalf("Len() after concurrent writes = %d, want 3", got)
	}
	ring.Clear()
	if got := ring.Len(); got != 0 {
		t.Fatalf("Len() after Clear() = %d, want 0", got)
	}
}

func TestAuditEventContractHasNoSecretFieldsOrValueMethods(t *testing.T) {
	typ := reflect.TypeOf(AuditEvent{})
	forbiddenFields := map[string]bool{
		"Secret": true, "Plaintext": true, "Ciphertext": true,
		"Key": true, "MasterKey": true, "Payload": true, "Value": true,
	}
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if forbiddenFields[name] {
			t.Fatalf("AuditEvent must not define sensitive field %q", name)
		}
	}
	for _, m := range []string{"String", "GoString", "Bytes", "RawBytes", "Payload"} {
		if _, ok := typ.MethodByName(m); ok {
			t.Fatalf("AuditEvent must not define method %q", m)
		}
	}
	if _, ok := errors.New("test"), (*Hub)(nil); !ok {
		t.Fatal("unreachable")
	}
}
