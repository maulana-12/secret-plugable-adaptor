package adaptortest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func TestFakeAdaptor_GetPutVersioningAndPayloadRecording(t *testing.T) {
	fa := NewFakeAdaptor("gsm-fake")
	ctx := context.Background()

	// Missing secret fails closed with ErrSecretNotFound.
	if _, err := fa.Get(ctx, secret.Ref{Key: "missing/key"}); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("Get missing = %v, want ErrSecretNotFound", err)
	}

	// Put records exact envelope bytes and assigns monotonically increasing versions.
	env1 := []byte("spa1|1|k1||nonce1|ciphertext1|tag1")
	buf1, err := secret.NewBuffer(bytes.Clone(env1))
	if err != nil {
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf1.Destroy() }()

	if err := fa.Put(ctx, secret.Ref{Key: "db/password"}, buf1); err != nil {
		t.Fatalf("Put v1: %v", err)
	}

	env2 := []byte("spa1|1|k1||nonce2|ciphertext2|tag2")
	buf2, err := secret.NewBuffer(bytes.Clone(env2))
	if err != nil {
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf2.Destroy() }()

	if err := fa.Put(ctx, secret.Ref{Key: "db/password"}, buf2); err != nil {
		t.Fatalf("Put v2: %v", err)
	}

	if fa.PutCalls() != 2 {
		t.Fatalf("PutCalls = %d, want 2", fa.PutCalls())
	}
	if !fa.AllPutPayloadsAreEnvelopes("db/password") {
		t.Fatal("expected all recorded Put payloads to be spa1 envelopes")
	}

	// Latest Get returns v2; pinned Version="v1" returns v1.
	gotLatest, err := fa.Get(ctx, secret.Ref{Key: "db/password"})
	if err != nil || !bytes.Equal(gotLatest, env2) {
		t.Fatalf("Get latest = (%q, %v), want (%q, nil)", gotLatest, err, env2)
	}
	gotV1, err := fa.Get(ctx, secret.Ref{Key: "db/password", Version: "v1"})
	if err != nil || !bytes.Equal(gotV1, env1) {
		t.Fatalf("Get v1 = (%q, %v), want (%q, nil)", gotV1, err, env1)
	}

	// Mutating returned slice must not corrupt backend state.
	gotV1[0] = 'X'
	gotV1Again, err := fa.Get(ctx, secret.Ref{Key: "db/password", Version: "v1"})
	if err != nil || !bytes.Equal(gotV1Again, env1) {
		t.Fatalf("defensive copy check failed: got %q, want %q", gotV1Again, env1)
	}

	if fa.GetCalls() != 4 || fa.GetCallsFor("db/password") != 3 {
		t.Fatalf("GetCalls=%d GetCallsFor=%d, want GetCalls=4 GetCallsFor=3", fa.GetCalls(), fa.GetCallsFor("db/password"))
	}

	ver, err := fa.Version(ctx, secret.Ref{Key: "db/password"})
	if err != nil || ver != "v2" {
		t.Fatalf("Version = (%q, %v), want (\"v2\", nil)", ver, err)
	}
}

func TestFakeAdaptor_WatchAndRotateNotifications(t *testing.T) {
	fa := NewFakeAdaptor("vault-fake")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	v1 := fa.Seed("api/token", "", []byte("spa1|1|k1||n|c1|t"))
	if v1 != "v1" {
		t.Fatalf("Seed version = %q, want v1", v1)
	}

	events, stop, err := fa.Watch(ctx, secret.Ref{Key: "api/token"})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer func() { _ = stop() }()

	newVer, err := fa.Rotate(ctx, secret.Ref{Key: "api/token"})
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newVer != "v2" {
		t.Fatalf("Rotate newVer = %q, want v2", newVer)
	}

	select {
	case ev := <-events:
		if ev.Ref.Key != "api/token" || ev.OldVersion != "v1" || ev.NewVersion != "v2" || ev.Reason != secret.EventNotify {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Watch event after Rotate")
	}

	// Idempotent stop closes channel cleanly.
	if err := stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
}

func TestFakeAdaptor_ReadOnlyWrapperAndErrorInjection(t *testing.T) {
	fa := NewFakeAdaptor("ro")
	fa.Seed("k", "v1", []byte("spa1|1|k1||n|c|t"))

	ro := NewReadOnlyAdaptor(fa)
	if _, ok := any(ro).(secret.Writer); ok {
		t.Fatal("ReadOnlyAdaptor must not implement secret.Writer")
	}
	if _, ok := any(ro).(secret.Watcher); ok {
		t.Fatal("ReadOnlyAdaptor must not implement secret.Watcher")
	}
	if _, ok := any(ro).(secret.Versioner); ok {
		t.Fatal("ReadOnlyAdaptor must not implement secret.Versioner")
	}

	got, err := ro.Get(context.Background(), secret.Ref{Key: "k"})
	if err != nil || len(got) == 0 {
		t.Fatalf("ReadOnlyAdaptor.Get = (%q, %v)", got, err)
	}

	fa.SetGetError(errors.New("network timeout"))
	if _, err := ro.Get(context.Background(), secret.Ref{Key: "k"}); !errors.Is(err, ErrSimulatedFailure) {
		t.Fatalf("injected Get error = %v, want ErrSimulatedFailure", err)
	}
}

func TestFakeOpAdaptor_ScopedExecutionAndConcurrentAccess(t *testing.T) {
	op := NewFakeOpAdaptor("", nil)
	ctx := context.Background()

	plainBuf, err := secret.NewBuffer([]byte("hmac-signing-key"))
	if err != nil {
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = plainBuf.Destroy() }()

	res, err := op.Run(ctx, plainBuf, []byte("payload-to-sign"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res) != 64 || bytes.Contains(res, []byte("hmac-signing-key")) {
		t.Fatalf("unexpected finished result %q", res)
	}
	if op.LastPlaintext() != nil {
		t.Fatal("LastPlaintext must remain nil when RecordPlaintext is false")
	}

	// Concurrent Get/Put stress under -race.
	fa := NewFakeAdaptor("concurrent")
	fa.Seed("shared", "", []byte("spa1|1|k1||n|init|t"))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = fa.Get(ctx, secret.Ref{Key: "shared"})
				_, _ = fa.Version(ctx, secret.Ref{Key: "shared"})
			} else {
				b, err := secret.NewBuffer([]byte("spa1|1|k1||n|next|t"))
				if err == nil {
					_ = fa.Put(ctx, secret.Ref{Key: "shared"}, b)
					_ = b.Destroy()
				}
			}
		}(i)
	}
	wg.Wait()
}
