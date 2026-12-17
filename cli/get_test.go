package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// newGetTestOptions builds a minimal Options for get subcommand tests: one
// fake vault served by the "fake" factory and a static key provider.
func newGetTestOptions(t *testing.T, vault *cliTestVault, stdout, stderr *bytes.Buffer) Options {
	t.Helper()
	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(21))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	t.Cleanup(func() { _ = kp.Close() })
	return Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
				return vault, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		Stdout: stdout,
		Stderr: stderr,
	}
}

func TestCLIGetCiphertextOnly(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "src",
		"adaptors": { "src": { "type": "fake" } }
	}`)
	src := newCLITestVault("src")

	var stdout, stderr bytes.Buffer
	opts := newGetTestOptions(t, src, &stdout, &stderr)

	// Seed via rotate: the backend now holds an opaque spa1 envelope.
	if code := Run(context.Background(), []string{
		"rotate", "--config", cfgPath, "--ref", "src:api/token",
	}, opts); code != ExitOK {
		t.Fatalf("seed rotate failed (%d): %s", code, stderr.String())
	}
	blob, ok := src.latestBlob("api/token")
	if !ok || !bytes.HasPrefix(blob, []byte("spa1|")) {
		t.Fatalf("seed did not store an spa1 envelope (ok=%t)", ok)
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"get", "--config", cfgPath, "--ref", "src:api/token",
	}, opts); code != ExitOK {
		t.Fatalf("get failed (%d): %s", code, stderr.String())
	}

	// stdout is byte-exact ciphertext: no status line, no plaintext, no
	// trailing decoration.
	if !bytes.Equal(stdout.Bytes(), blob) {
		t.Fatalf("get stdout != backend blob (len %d vs %d)", stdout.Len(), len(blob))
	}
	if !strings.Contains(stderr.String(), "mode=ciphertext") || !strings.Contains(stderr.String(), "status=ok") {
		t.Fatalf("status line missing on stderr: %q", stderr.String())
	}
}

func TestCLIGetBase64AndOutFile(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "src",
		"adaptors": { "src": { "type": "fake" } }
	}`)
	src := newCLITestVault("src")

	var stdout, stderr bytes.Buffer
	opts := newGetTestOptions(t, src, &stdout, &stderr)

	if code := Run(context.Background(), []string{
		"rotate", "--config", cfgPath, "--ref", "src:api/token",
	}, opts); code != ExitOK {
		t.Fatalf("seed rotate failed (%d): %s", code, stderr.String())
	}
	blob, _ := src.latestBlob("api/token")

	// --base64 output must decode to the exact backend blob.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"get", "--config", cfgPath, "--ref", "src:api/token", "--base64",
	}, opts); code != ExitOK {
		t.Fatalf("get --base64 failed (%d): %s", code, stderr.String())
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(stdout.Len()))
	n, err := base64.StdEncoding.Decode(decoded, stdout.Bytes())
	if err != nil {
		t.Fatalf("--base64 output is not valid base64: %v", err)
	}
	if !bytes.Equal(decoded[:n], blob) {
		t.Fatal("--base64 output does not decode to the backend blob")
	}

	// --out writes the exact blob to a 0600 file; stdout stays empty.
	outPath := filepath.Join(t.TempDir(), "envelope.bin")
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"get", "--config", cfgPath, "--ref", "src:api/token", "--out", outPath,
	}, opts); code != ExitOK {
		t.Fatalf("get --out failed (%d): %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("--out must not write the blob to stdout, got %d bytes", stdout.Len())
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat out file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("out file mode = %04o, want 0600", info.Mode().Perm())
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read out file: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("out file content != backend blob")
	}
}

func TestCLIGetBreakGlassRequiresAllowPlaintext(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "src",
		"plaintext_refs": ["src:api/token"],
		"adaptors": { "src": { "type": "fake" } }
	}`)
	src := newCLITestVault("src")

	var stdout, stderr bytes.Buffer
	opts := newGetTestOptions(t, src, &stdout, &stderr)

	// Break-glass ref stores raw plaintext in the backend.
	src.mu.Lock()
	src.versions["api/token"] = []byte("hunter2")
	src.mu.Unlock()

	// Default mode must refuse: the backend value is raw plaintext.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"get", "--config", cfgPath, "--ref", "src:api/token",
	}, opts); code != ExitError {
		t.Fatalf("get on break-glass ref without confirmation = %d, want ExitError", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("refused get must not write any output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--allow-plaintext") {
		t.Fatalf("refusal must explain the double confirmation: %q", stderr.String())
	}

	// Double confirmation (--allow-plaintext) prints the exact raw value.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"get", "--config", cfgPath, "--ref", "src:api/token", "--allow-plaintext",
	}, opts); code != ExitOK {
		t.Fatalf("get --allow-plaintext failed (%d): %s", code, stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), []byte("hunter2")) {
		t.Fatalf("plaintext output = %q, want %q", stdout.String(), "hunter2")
	}
	if !strings.Contains(stderr.String(), "mode=plaintext") {
		t.Fatalf("status must mark mode=plaintext: %q", stderr.String())
	}

	// --allow-plaintext on a ref that is NOT declared break-glass is refused.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"get", "--config", cfgPath, "--ref", "src:other/key", "--allow-plaintext",
	}, opts); code != ExitError {
		t.Fatalf("--allow-plaintext on non-break-glass ref = %d, want ExitError", code)
	}
}
