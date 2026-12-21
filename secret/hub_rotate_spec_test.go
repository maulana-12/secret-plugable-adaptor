package secret

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

type specOp struct {
	*fakeOp
	spec SecretSpec
}

func (s *specOp) SecretSpec() SecretSpec { return s.spec }

func TestGeneratorForSpecFormats(t *testing.T) {
	tests := []struct {
		name    string
		spec    SecretSpec
		wantLen int
		decode  func(t *testing.T, raw []byte) []byte
	}{
		{
			name:    "raw 128 bits",
			spec:    SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
			wantLen: 16,
			decode:  func(_ *testing.T, raw []byte) []byte { return raw },
		},
		{
			name:    "hex 256 bits",
			spec:    SecretSpec{EntropyBits: 256, Format: SecretFormatHex},
			wantLen: 64,
			decode: func(t *testing.T, raw []byte) []byte {
				t.Helper()
				dec, err := hex.DecodeString(string(raw))
				if err != nil {
					t.Fatalf("hex decode: %v", err)
				}
				return dec
			},
		},
		{
			name:    "base64url 256 bits",
			spec:    SecretSpec{EntropyBits: 256, Format: SecretFormatBase64URL},
			wantLen: base64.RawURLEncoding.EncodedLen(32),
			decode: func(t *testing.T, raw []byte) []byte {
				t.Helper()
				dec, err := base64.RawURLEncoding.DecodeString(string(raw))
				if err != nil {
					t.Fatalf("base64url decode: %v", err)
				}
				return dec
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gen, err := GeneratorForSpec(tc.spec)
			if err != nil {
				t.Fatalf("GeneratorForSpec: %v", err)
			}
			buf, err := gen(context.Background())
			if err != nil {
				t.Fatalf("gen: %v", err)
			}
			defer func() { _ = buf.Destroy() }()

			if buf.Len() != tc.wantLen {
				t.Fatalf("buffer len = %d, want %d", buf.Len(), tc.wantLen)
			}
			if err := buf.Reveal(func(raw []byte) error {
				decoded := tc.decode(t, raw)
				if len(decoded) != tc.spec.EntropyBits/8 {
					t.Fatalf("decoded entropy len = %d, want %d", len(decoded), tc.spec.EntropyBits/8)
				}
				allZero := true
				for _, b := range decoded {
					if b != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					t.Fatal("generator produced all-zero entropy")
				}
				return nil
			}); err != nil {
				t.Fatalf("Reveal: %v", err)
			}
		})
	}
}

func TestGeneratorForSpecInvalid(t *testing.T) {
	cases := []struct {
		name string
		spec SecretSpec
	}{
		{name: "zero spec", spec: SecretSpec{}},
		{name: "negative bits", spec: SecretSpec{EntropyBits: -8, Format: SecretFormatRaw}},
		{name: "non-multiple of 8", spec: SecretSpec{EntropyBits: 12, Format: SecretFormatRaw}},
		{name: "missing format", spec: SecretSpec{EntropyBits: 128}},
		{name: "unknown format", spec: SecretSpec{EntropyBits: 128, Format: "yaml"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gen, err := GeneratorForSpec(tc.spec)
			if gen != nil {
				t.Fatal("expected nil generator")
			}
			if !errors.Is(err, ErrInvalidSecretSpec) {
				t.Fatalf("want ErrInvalidSecretSpec, got %v", err)
			}
		})
	}
}

func TestRegisterOpValidatesSecretSpec(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	bad := &specOp{
		fakeOp: &fakeOp{name: "bad-op"},
		spec:   SecretSpec{EntropyBits: 100, Format: SecretFormatRaw},
	}
	if err := hub.RegisterOp(bad); !errors.Is(err, ErrInvalidSecretSpec) {
		t.Fatalf("want ErrInvalidSecretSpec, got %v", err)
	}
	// A rejected registration must not leave the name registered.
	if _, err := hub.reg.resolveOp("bad-op"); !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("rejected op should not be registered, got %v", err)
	}
	// A well-formed op with the same name can still register afterwards.
	if err := hub.RegisterOp(&specOp{
		fakeOp: &fakeOp{name: "bad-op"},
		spec:   SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
	}); err != nil {
		t.Fatalf("RegisterOp valid: %v", err)
	}
}

func TestRotateForUsesModuleSecretSpec(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newWritableFakeVault("vault")
	op := &specOp{
		fakeOp: &fakeOp{name: "hmac-128"},
		spec:   SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
	}
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	ref := Ref{Adaptor: "vault", Key: "svc/hmac-key"}
	if err := hub.RotateFor(context.Background(), ref, "hmac-128"); err != nil {
		t.Fatalf("RotateFor: %v", err)
	}
	if _, err := hub.Execute(context.Background(), ref, "hmac-128", []byte("payload")); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(op.saw) != 16 {
		t.Fatalf("stored secret len = %d, want 16 (128-bit raw)", len(op.saw))
	}
}

func TestRotateForFallsBackToDefault(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newWritableFakeVault("vault")
	op := &fakeOp{name: "no-spec"}
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	ref := Ref{Adaptor: "vault", Key: "svc/default-key"}
	if err := hub.RotateFor(context.Background(), ref, "no-spec"); err != nil {
		t.Fatalf("RotateFor: %v", err)
	}
	if _, err := hub.Execute(context.Background(), ref, "no-spec", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	wantLen := base64.RawURLEncoding.EncodedLen(defaultGeneratedEntropyBytes)
	if len(op.saw) != wantLen {
		t.Fatalf("stored secret len = %d, want default %d", len(op.saw), wantLen)
	}
}

func TestRotateForUnknownOp(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	err = hub.RotateFor(context.Background(), Ref{Adaptor: "vault", Key: "k"}, "ghost")
	if !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("want ErrOpNotFound, got %v", err)
	}
	// The error must name the offending op so multi-op callers can tell
	// which entry was unknown.
	if !strings.Contains(err.Error(), `"ghost"`) {
		t.Fatalf("error should name the unknown op, got %v", err)
	}
}

func TestRotateForOpsReconcilesSpecs(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newWritableFakeVault("vault")
	op128 := &specOp{fakeOp: &fakeOp{name: "op128"}, spec: SecretSpec{EntropyBits: 128, Format: SecretFormatRaw}}
	op256 := &specOp{fakeOp: &fakeOp{name: "op256"}, spec: SecretSpec{EntropyBits: 256, Format: SecretFormatRaw}}
	opB64 := &specOp{fakeOp: &fakeOp{name: "op-b64"}, spec: SecretSpec{EntropyBits: 256, Format: SecretFormatBase64URL}}
	for _, a := range []Adaptor{vault} {
		if err := hub.Register(a); err != nil {
			t.Fatalf("Register: %v", err)
		}
	}
	for _, o := range []OpAdaptor{op128, op256, opB64} {
		if err := hub.RegisterOp(o); err != nil {
			t.Fatalf("RegisterOp: %v", err)
		}
	}

	ref := Ref{Adaptor: "vault", Key: "svc/shared"}
	if err := hub.RotateForOps(context.Background(), ref, []string{"op128", "op256"}); err != nil {
		t.Fatalf("RotateForOps compatible: %v", err)
	}
	if _, err := hub.Execute(context.Background(), ref, "op128", nil); err != nil {
		t.Fatalf("Execute op128: %v", err)
	}
	if _, err := hub.Execute(context.Background(), ref, "op256", nil); err != nil {
		t.Fatalf("Execute op256: %v", err)
	}
	if len(op128.saw) != 32 || len(op256.saw) != 32 {
		t.Fatalf("stored secret lens = %d/%d, want 32/32 (max 256-bit raw)", len(op128.saw), len(op256.saw))
	}

	err = hub.RotateForOps(context.Background(), ref, []string{"op128", "op-b64"})
	if !errors.Is(err, ErrSecretSpecConflict) {
		t.Fatalf("want ErrSecretSpecConflict, got %v", err)
	}
}

func TestRotateForRejectsOversizeDeclaredSpec(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithMaxPayloadSize(16))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newWritableFakeVault("vault")
	op := &specOp{
		fakeOp: &fakeOp{name: "big"},
		spec:   SecretSpec{EntropyBits: 256, Format: SecretFormatRaw},
	}
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	err = hub.RotateFor(context.Background(), Ref{Adaptor: "vault", Key: "k"}, "big")
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("want ErrPayloadTooLarge, got %v", err)
	}
}

// Encoded formats expand the raw entropy (hex 2x, base64url ~1.33x), so a
// spec that fits as raw can still exceed maxPayload after encoding. The
// pre-check in RotateForOps must reject them before generation.
func TestRotateForRejectsOversizeEncodedFormats(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithMaxPayloadSize(16))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newWritableFakeVault("vault")
	opHex := &specOp{
		fakeOp: &fakeOp{name: "op-hex"},
		spec:   SecretSpec{EntropyBits: 128, Format: SecretFormatHex},
	}
	opB64 := &specOp{
		fakeOp: &fakeOp{name: "op-b64"},
		spec:   SecretSpec{EntropyBits: 128, Format: SecretFormatBase64URL},
	}
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	for _, o := range []OpAdaptor{opHex, opB64} {
		if err := hub.RegisterOp(o); err != nil {
			t.Fatalf("RegisterOp: %v", err)
		}
	}

	// 128-bit entropy encodes to 32 bytes (hex) and 22 bytes (base64url);
	// both must trip the pre-check against maxPayload=16 without generating.
	cases := []struct {
		name string
		op   string
	}{
		{name: "hex", op: "op-hex"},
		{name: "base64url", op: "op-b64"},
	}
	for _, tc := range cases {
		err := hub.RotateFor(context.Background(), Ref{Adaptor: "vault", Key: "svc/k"}, tc.op)
		if !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("%s: want ErrPayloadTooLarge, got %v", tc.name, err)
		}
	}
}

// RotateForOps must fan out to every explicitly named Writer target, not
// just ref.Adaptor or the default.
func TestRotateForOpsFanOutToTargets(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	primary := newWritableFakeVault("primary")
	replica := newWritableFakeVault("replica")
	op := &specOp{
		fakeOp: &fakeOp{name: "shared", out: []byte("ok")},
		spec:   SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
	}
	for _, a := range []Adaptor{primary, replica} {
		if err := hub.Register(a); err != nil {
			t.Fatalf("Register %s: %v", a.Name(), err)
		}
	}
	if err := hub.RegisterOp(op); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}

	ref := Ref{Key: "svc/shared"}
	if err := hub.RotateForOps(context.Background(), ref, []string{"shared"}, "primary", "replica"); err != nil {
		t.Fatalf("RotateForOps: %v", err)
	}

	// Both targets received the sealed envelope (never plaintext).
	for _, v := range []*writableFakeVault{primary, replica} {
		v.fakeVault.mu.Lock()
		stored := v.fakeVault.blobs["svc/shared"]
		v.fakeVault.mu.Unlock()
		if !bytes.HasPrefix(stored, []byte("spa1|")) {
			t.Fatalf("%s: expected sealed spa1 envelope, got %q", v.name, stored)
		}
	}

	if _, err := hub.Execute(context.Background(), Ref{Adaptor: "primary", Key: "svc/shared"}, "shared", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(op.saw) != 16 {
		t.Fatalf("stored secret len = %d, want 16 (128-bit raw spec)", len(op.saw))
	}
}
