package secret

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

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

	bad := &fakeOp{
		name: "bad-op",
		ref:  Ref{Key: "svc/bad"},
		spec: SecretSpec{EntropyBits: 100, Format: SecretFormatRaw},
	}
	if _, err := hub.RegisterOp(bad); !errors.Is(err, ErrInvalidSecretSpec) {
		t.Fatalf("want ErrInvalidSecretSpec, got %v", err)
	}
	if _, err := hub.reg.resolveOp("bad-op"); !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("rejected op should not be registered, got %v", err)
	}
	valid := &fakeOp{
		name: "bad-op",
		ref:  Ref{Key: "svc/bad"},
		spec: SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
	}
	if _, err := hub.RegisterOp(valid); err != nil {
		t.Fatalf("RegisterOp valid: %v", err)
	}
}

func TestRotateForUsesModuleRefAndSecretSpec(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newVersionedFakeVault("vault")
	op := &fakeOp{
		name: "hmac-128",
		ref:  Ref{Adaptor: "vault", Key: "svc/hmac-key"},
		spec: SecretSpec{EntropyBits: 128, Format: SecretFormatRaw},
	}
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	if err := hub.RotateFor(context.Background(), "hmac-128"); err != nil {
		t.Fatalf("RotateFor: %v", err)
	}
	if err := runner.Exec(NewOpCall(context.Background(), []byte("payload"))); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if len(op.saw) != 16 {
		t.Fatalf("stored secret len = %d, want 16 (128-bit raw)", len(op.saw))
	}
}

func TestRotateForUnknownOp(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	err = hub.RotateFor(context.Background(), "ghost")
	if !errors.Is(err, ErrOpNotFound) {
		t.Fatalf("want ErrOpNotFound, got %v", err)
	}
	if !strings.Contains(err.Error(), `"ghost"`) {
		t.Fatalf("error should name the unknown op, got %v", err)
	}
}

func TestRotateForRejectsOversizeDeclaredSpec(t *testing.T) {
	master := newTestMaster(t)
	hub, err := newTestHub(t, master, WithMaxPayloadSize(16))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = hub.Close() }()

	vault := newVersionedFakeVault("vault")
	opHex := &fakeOp{
		name: "op-hex",
		ref:  Ref{Adaptor: "vault", Key: "svc/hex"},
		spec: SecretSpec{EntropyBits: 128, Format: SecretFormatHex},
	}
	opB64 := &fakeOp{
		name: "op-b64",
		ref:  Ref{Adaptor: "vault", Key: "svc/b64"},
		spec: SecretSpec{EntropyBits: 128, Format: SecretFormatBase64URL},
	}
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	for _, o := range []OpAdaptor{opHex, opB64} {
		if _, err := hub.RegisterOp(o); err != nil {
			t.Fatalf("RegisterOp: %v", err)
		}
	}
	for _, name := range []string{"op-hex", "op-b64"} {
		if err := hub.RotateFor(context.Background(), name); !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("%s: want ErrPayloadTooLarge, got %v", name, err)
		}
	}
}
