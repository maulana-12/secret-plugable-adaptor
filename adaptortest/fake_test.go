package adaptortest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func TestFakeAdaptor_GetPutRotateAndPayloadRecording(t *testing.T) {
	fa := NewFakeAdaptor("gsm-fake")
	ctx := context.Background()

	if _, err := fa.Get(ctx, secret.Ref{Key: "missing/key"}); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("Get missing = %v, want ErrSecretNotFound", err)
	}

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

	newVer, err := fa.Rotate(ctx, secret.Ref{Key: "db/password"}, buf2)
	if err != nil || newVer != "v2" {
		t.Fatalf("Rotate v2 = (%q, %v), want (\"v2\", nil)", newVer, err)
	}

	if fa.PutCalls() != 1 || fa.RotateCalls() != 1 {
		t.Fatalf("PutCalls=%d RotateCalls=%d, want 1/1", fa.PutCalls(), fa.RotateCalls())
	}
	if !fa.AllPutPayloadsAreEnvelopes("db/password") {
		t.Fatal("expected all recorded payloads to be spa1 envelopes")
	}

	gotLatest, err := fa.Get(ctx, secret.Ref{Key: "db/password"})
	if err != nil || !bytes.Equal(gotLatest, env2) {
		t.Fatalf("Get latest = (%q, %v), want (%q, nil)", gotLatest, err, env2)
	}
	gotV1, err := fa.Get(ctx, secret.Ref{Key: "db/password", Version: "v1"})
	if err != nil || !bytes.Equal(gotV1, env1) {
		t.Fatalf("Get v1 = (%q, %v), want (%q, nil)", gotV1, err, env1)
	}

	gotV1[0] = 'X'
	gotV1Again, err := fa.Get(ctx, secret.Ref{Key: "db/password", Version: "v1"})
	if err != nil || !bytes.Equal(gotV1Again, env1) {
		t.Fatalf("defensive copy check failed: got %q, want %q", gotV1Again, env1)
	}

	versions, err := fa.ListVersions(ctx, secret.Ref{Key: "db/password"})
	if err != nil || len(versions) != 2 || versions[1].ID != "v2" {
		t.Fatalf("ListVersions = (%+v, %v), want 2 versions ending v2", versions, err)
	}
}

func TestFakeAdaptor_CoreWrapperAndErrorInjection(t *testing.T) {
	fa := NewFakeAdaptor("core")
	fa.Seed("k", "v1", []byte("spa1|1|k1||n|c|t"))

	core := NewCoreAdaptor(fa)
	if _, ok := any(core).(secret.VersionStore); ok {
		t.Fatal("CoreAdaptor must not implement secret.VersionStore")
	}

	got, err := core.Get(context.Background(), secret.Ref{Key: "k"})
	if err != nil || len(got) == 0 {
		t.Fatalf("CoreAdaptor.Get = (%q, %v)", got, err)
	}

	fa.SetGetError(errors.New("network timeout"))
	if _, err := core.Get(context.Background(), secret.Ref{Key: "k"}); !errors.Is(err, ErrSimulatedFailure) {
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

	fa := NewFakeAdaptor("concurrent")
	fa.Seed("shared", "", []byte("spa1|1|k1||n|init|t"))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = fa.Get(ctx, secret.Ref{Key: "shared"})
				_, _ = fa.ListVersions(ctx, secret.Ref{Key: "shared"})
			} else {
				b, err := secret.NewBuffer([]byte("spa1|1|k1||n|next|t"))
				if err == nil {
					_, _ = fa.Rotate(ctx, secret.Ref{Key: "shared"}, b)
					_ = b.Destroy()
				}
			}
		}(i)
	}
	wg.Wait()
}
