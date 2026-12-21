package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

type cliTestVault struct {
	mu       sync.RWMutex
	name     string
	versions map[string][]byte
	verSeq   int
	putCalls int
}

func newCLITestVault(name string) *cliTestVault {
	return &cliTestVault{
		name:     name,
		versions: make(map[string][]byte),
	}
}

func (v *cliTestVault) Name() string { return v.name }

func (v *cliTestVault) Get(_ context.Context, ref secret.Ref) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	blob, ok := v.versions[ref.Key]
	if !ok {
		return nil, fmt.Errorf("cli test vault %s: key %q not found", v.name, ref.Key)
	}
	return bytes.Clone(blob), nil
}

func (v *cliTestVault) Put(_ context.Context, ref secret.Ref, value *secret.Buffer) error {
	var copied []byte
	if err := value.Reveal(func(raw []byte) error {
		copied = bytes.Clone(raw)
		return nil
	}); err != nil {
		return err
	}
	v.mu.Lock()
	v.verSeq++
	v.putCalls++
	v.versions[ref.Key] = copied
	v.mu.Unlock()
	return nil
}

func (v *cliTestVault) Version(_ context.Context, ref secret.Ref) (string, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if _, ok := v.versions[ref.Key]; !ok {
		return "", errors.New("not found")
	}
	return "v" + strconv.Itoa(v.verSeq), nil
}

func (v *cliTestVault) latestBlob(key string) ([]byte, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	b, ok := v.versions[key]
	return bytes.Clone(b), ok
}

type cliReadOnlyVault struct {
	inner secret.Adaptor
}

func (r cliReadOnlyVault) Name() string { return r.inner.Name() }

func (r cliReadOnlyVault) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	return r.inner.Get(ctx, ref)
}

func testMasterBytes(seed byte) []byte {
	key := make([]byte, secret.EnvelopeKeySize)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func writeTestConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	return path
}

func TestCLIRotateFanOutAndValueFreeLogs(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "primary",
		"rotate": { "length": 32, "format": "base64url" },
		"adaptors": {
			"primary": { "type": "fake" },
			"replica": { "type": "fake" },
			"readonly": { "type": "fake-ro" }
		}
	}`)

	primary := newCLITestVault("primary")
	replica := newCLITestVault("replica")
	readOnly := cliReadOnlyVault{inner: newCLITestVault("readonly")}

	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(10))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	var stdout, stderr bytes.Buffer
	opts := Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, ac AdaptorConfig) (secret.Adaptor, error) {
				switch ac.Name {
				case "primary":
					return primary, nil
				case "replica":
					return replica, nil
				default:
					return newCLITestVault(ac.Name), nil
				}
			},
			"fake-ro": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
				return readOnly, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	}

	// Fan-out rotation to primary and replica succeeds with exit code 0.
	code := Run(context.Background(), []string{
		"rotate",
		"--config", cfgPath,
		"--ref", "db/password",
		"--target", "primary,replica",
	}, opts)
	if code != ExitOK {
		t.Fatalf("rotate exit code = %d, want 0; stderr=%s", code, stderr.String())
	}

	if primary.putCalls != 1 || replica.putCalls != 1 {
		t.Fatalf("PutCalls primary=%d replica=%d, want 1 each", primary.putCalls, replica.putCalls)
	}
	pBlob, okP := primary.latestBlob("db/password")
	rBlob, okR := replica.latestBlob("db/password")
	if !okP || !bytes.HasPrefix(pBlob, []byte("spa1|")) || !okR || !bytes.HasPrefix(rBlob, []byte("spa1|")) {
		t.Fatal("expected all Put payloads on primary and replica to be spa1 envelopes")
	}

	// Logs must be value-free (never contain spa1 ciphertext or secret material).
	combinedLogs := stdout.String() + stderr.String()
	if strings.Contains(combinedLogs, "spa1|") {
		t.Fatalf("CLI logs leaked envelope ciphertext: %s", combinedLogs)
	}
	if !strings.Contains(stdout.String(), "status=ok") {
		t.Fatalf("expected status=ok in stdout, got %q", stdout.String())
	}

	// Targeting a read-only adaptor fails closed with exit code 1 (cron-visible).
	stdout.Reset()
	stderr.Reset()
	failCode := Run(context.Background(), []string{
		"rotate",
		"--config", cfgPath,
		"--ref", "db/password",
		"--target", "readonly",
	}, opts)
	if failCode != ExitError {
		t.Fatalf("rotate onto read-only adaptor exit code = %d, want 1", failCode)
	}
}

type cliSpecOp struct {
	name   string
	spec   secret.SecretSpec
	mu     sync.Mutex
	sawLen int
}

func (o *cliSpecOp) Name() string { return o.name }

func (o *cliSpecOp) SecretSpec() secret.SecretSpec { return o.spec }

func (o *cliSpecOp) Run(_ context.Context, plain *secret.Buffer, _ []byte) ([]byte, error) {
	o.mu.Lock()
	o.sawLen = plain.Len()
	o.mu.Unlock()
	return []byte("ok"), nil
}

func TestCLIRotateWithModuleSecretSpec(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "primary",
		"adaptors": {
			"primary": { "type": "fake" }
		}
	}`)

	primary := newCLITestVault("primary")
	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(20))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	op := &cliSpecOp{
		name: "hmac-128",
		spec: secret.SecretSpec{EntropyBits: 128, Format: secret.SecretFormatRaw},
	}
	var stdout, stderr bytes.Buffer
	opts := Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, ac AdaptorConfig) (secret.Adaptor, error) {
				return primary, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		OpAdaptors: func(_ context.Context, _ Config) ([]secret.OpAdaptor, error) {
			return []secret.OpAdaptor{op}, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	}

	code := Run(context.Background(), []string{
		"rotate",
		"--config", cfgPath,
		"--ref", "svc/hmac-key",
		"--op", "hmac-128",
	}, opts)
	if code != ExitOK {
		t.Fatalf("rotate --op exit code = %d, want 0; stderr=%s", code, stderr.String())
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	hub, err := buildHub(context.Background(), cfg, opts)
	if err != nil {
		t.Fatalf("buildHub: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if _, err := hub.Execute(context.Background(), secret.Ref{Adaptor: "primary", Key: "svc/hmac-key"}, "hmac-128", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if op.sawLen != 16 {
		t.Fatalf("stored plaintext len = %d, want 16 (128-bit raw spec)", op.sawLen)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"rotate",
		"--config", cfgPath,
		"--ref", "svc/hmac-key",
		"--op", "ghost",
	}, opts)
	if code != ExitError {
		t.Fatalf("rotate --op ghost exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), `"ghost"`) {
		t.Fatalf("rotate --op ghost error should name the op, stderr=%s", stderr.String())
	}
}

func TestCLIRotateOpEmptyAndConfigOverrideWarning(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "primary",
		"adaptors": {
			"primary": { "type": "fake" }
		},
		"rotate": { "length": 24, "format": "hex" }
	}`)

	primary := newCLITestVault("primary")
	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(20))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	op := &cliSpecOp{
		name: "hmac-128",
		spec: secret.SecretSpec{EntropyBits: 128, Format: secret.SecretFormatRaw},
	}
	var stdout, stderr bytes.Buffer
	opts := Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, ac AdaptorConfig) (secret.Adaptor, error) {
				return primary, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		OpAdaptors: func(_ context.Context, _ Config) ([]secret.OpAdaptor, error) {
			return []secret.OpAdaptor{op}, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	}

	// A whitespace-only --op is a usage error, not a silent fallback to the
	// global rotate config.
	code := Run(context.Background(), []string{
		"rotate",
		"--config", cfgPath,
		"--ref", "svc/hmac-key",
		"--op", "   ",
	}, opts)
	if code != ExitUsage {
		t.Fatalf("whitespace --op exit code = %d, want %d; stderr=%s", code, ExitUsage, stderr.String())
	}

	// --op wins over the configured rotate.length/rotate.format and warns.
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"rotate",
		"--config", cfgPath,
		"--ref", "svc/hmac-key",
		"--op", "hmac-128",
	}, opts)
	if code != ExitOK {
		t.Fatalf("rotate --op exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning") {
		t.Fatalf("expected --op override warning on stderr, got %q", stderr.String())
	}

	// Execute through a fresh hub so the op runs and reports the stored
	// plaintext length: the module spec (128-bit raw) must win over
	// rotate.length=24 hex.
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	hub, err := buildHub(context.Background(), cfg, opts)
	if err != nil {
		t.Fatalf("buildHub: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if _, err := hub.Execute(context.Background(), secret.Ref{Adaptor: "primary", Key: "svc/hmac-key"}, "hmac-128", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if op.sawLen != 16 {
		t.Fatalf("stored plaintext len = %d, want 16 (128-bit raw spec)", op.sawLen)
	}
}

func TestCLIRefreshRelayAndRewrap(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "src",
		"transition": "duration 2h",
		"adaptors": {
			"src": { "type": "fake" },
			"dst": { "type": "fake" }
		}
	}`)

	src := newCLITestVault("src")
	dst := newCLITestVault("dst")

	kpV1, err := secret.NewStaticKeyProvider("k1", testMasterBytes(20))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k1: %v", err)
	}
	defer func() { _ = kpV1.Close() }()

	kpV2, err := secret.NewStaticKeyProvider("k2", testMasterBytes(40))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider k2: %v", err)
	}
	defer func() { _ = kpV2.Close() }()

	var stdout, stderr bytes.Buffer
	opts := Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, ac AdaptorConfig) (secret.Adaptor, error) {
				if ac.Name == "src" {
					return src, nil
				}
				return dst, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kpV1, nil
		},
		KeyProviderByID: func(_ context.Context, _ Config, keyID string) (secret.KeyProvider, error) {
			if keyID == "k2" {
				return kpV2, nil
			}
			return kpV1, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	}

	// Seed src via rotate.
	if code := Run(context.Background(), []string{
		"rotate", "--config", cfgPath, "--ref", "src:api/token",
	}, opts); code != ExitOK {
		t.Fatalf("seed rotate failed (%d): %s", code, stderr.String())
	}

	// Refresh succeeds.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"refresh", "--config", cfgPath, "--ref", "src:api/token",
	}, opts); code != ExitOK {
		t.Fatalf("refresh failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "refresh ref=src:api/token") {
		t.Fatalf("unexpected refresh output: %q", stdout.String())
	}

	// Zero-plaintext Relay moves exact ciphertext from src to dst.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"relay", "--config", cfgPath, "--from", "src:api/token", "--to", "dst:api/token",
	}, opts); code != ExitOK {
		t.Fatalf("relay failed (%d): %s", code, stderr.String())
	}
	srcBlob, okSrc := src.latestBlob("api/token")
	dstBlob, okDst := dst.latestBlob("api/token")
	if !okSrc || !okDst || !bytes.Equal(srcBlob, dstBlob) {
		t.Fatalf("relay did not preserve exact ciphertext blob (okSrc=%t okDst=%t)", okSrc, okDst)
	}

	// Rewrap rotates envelope key ID to k2 without touching backend store.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"rewrap", "--config", cfgPath, "--ref", "src:api/token", "--key-id", "k2",
	}, opts); code != ExitOK {
		t.Fatalf("rewrap failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "key_id=k2") {
		t.Fatalf("expected key_id=k2 in rewrap output, got %q", stdout.String())
	}
	afterRewrapBlob, _ := src.latestBlob("api/token")
	if !bytes.Equal(srcBlob, afterRewrapBlob) {
		t.Fatal("rewrap must not mutate backend ciphertext value")
	}
}

func TestCLIDoctorChecksAndZeroEnvASTGuard(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "vault",
		"max_locked_bytes": 65536,
		"adaptors": {
			"vault": { "type": "fake" }
		}
	}`)

	fake := newCLITestVault("vault")
	fake.versions["db/password"] = []byte("spa1|opaque")
	fake.verSeq = 7

	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(55))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"doctor",
		"--config", cfgPath,
		"--probe-ref", "vault:db/password",
		"--json",
	}, Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
				return fake, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if code != ExitOK {
		t.Fatalf("doctor exit code = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v (raw=%s)", err, stdout.String())
	}
	if !report.Healthy {
		t.Fatalf("expected healthy doctor report, got %+v", report)
	}

	// Verify /proc/self/limits parser handles both finite and unlimited limits.
	lim, unlim, err := parseProcSelfLimits(strings.NewReader("Max locked memory         8388608              8388608              bytes\n"))
	if err != nil || unlim || lim != 8388608 {
		t.Fatalf("parseProcSelfLimits finite = (%d, %t, %v)", lim, unlim, err)
	}
	_, unlim2, err := parseProcSelfLimits(strings.NewReader("Max locked memory         unlimited            unlimited            bytes\n"))
	if err != nil || !unlim2 {
		t.Fatalf("parseProcSelfLimits unlimited = (%t, %v)", unlim2, err)
	}

	// Verify no file in package cli ever calls os.Getenv, os.LookupEnv, or os.Environ.
	fset := token.NewFileSet()
	for _, filename := range []string{"config.go", "cli.go", "doctor.go"} {
		file, parseErr := parser.ParseFile(fset, filename, nil, 0)
		if parseErr != nil {
			t.Fatalf("parser.ParseFile(%s): %v", filename, parseErr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || ident.Name != "os" {
				return true
			}
			if sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv" || sel.Sel.Name == "Environ" {
				t.Fatalf("security violation: cli/%s calls os.%s", filename, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestCLIDoctorFlagsBreakGlassRefs(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "vault",
		"plaintext_refs": ["vault:legacy/api-key"],
		"adaptors": { "vault": { "type": "fake" } }
	}`)

	fake := newCLITestVault("vault")
	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(31))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"doctor", "--config", cfgPath, "--json",
	}, Options{
		Adaptors: map[string]AdaptorFactory{
			"fake": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
				return fake, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if code != ExitOK {
		t.Fatalf("doctor exit code = %d (warn must not fail health); stdout=%s", code, stdout.String())
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v (raw=%s)", err, stdout.String())
	}
	var found *DoctorCheckResult
	for i := range report.Checks {
		if report.Checks[i].Name == "break_glass_refs" {
			found = &report.Checks[i]
			break
		}
	}
	if found == nil {
		t.Fatal("doctor must report a break_glass_refs check")
	}
	if found.Status != "warn" {
		t.Fatalf("break_glass_refs status = %q, want warn", found.Status)
	}
	if !strings.Contains(found.Detail, "legacy/api-key") {
		t.Fatalf("warn detail must list the declared ref: %q", found.Detail)
	}
	if !report.Healthy {
		t.Fatal("warn-only report must stay healthy")
	}
}
