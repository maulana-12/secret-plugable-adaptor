package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

type childDeliveryCapture struct {
	Stdin string   `json:"stdin"`
	Args  []string `json:"args"`
	Env   []string `json:"env"`
}

// TestWatchChildHelper acts as the spawned child executable during watch tests,
// recording stdin, argv, and environ to a numbered JSON file without using any
// secret environment variables.
func TestWatchChildHelper(t *testing.T) {
	outDir := ""
	for i := 0; i < len(os.Args); i++ {
		if os.Args[i] == "--watch-child-dir" && i+1 < len(os.Args) {
			outDir = os.Args[i+1]
			break
		}
	}
	if outDir == "" {
		t.Skip("helper process only")
	}

	stdinBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		t.Fatalf("read child stdin: %v", err)
	}

	rec := childDeliveryCapture{
		Stdin: string(stdinBytes),
		Args:  append([]string(nil), os.Args...),
		Env:   os.Environ(),
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal capture: %v", err)
	}

	for seq := 1; ; seq++ {
		target := filepath.Join(outDir, fmt.Sprintf("delivery-%02d.json", seq))
		f, openErr := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr != nil {
			if os.IsExist(openErr) {
				continue
			}
			t.Fatalf("create capture file: %v", openErr)
		}
		_, _ = f.Write(payload)
		_ = f.Close()
		break
	}
}

type watchTestVault struct {
	mu       sync.Mutex
	name     string
	blob     []byte
	version  string
	watchers []chan secret.Event
}

func newWatchTestVault(name string) *watchTestVault {
	return &watchTestVault{name: name}
}

func (v *watchTestVault) Name() string { return v.name }

func (v *watchTestVault) Get(_ context.Context, _ secret.Ref) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.blob) == 0 {
		return nil, fmt.Errorf("watchTestVault %s: empty", v.name)
	}
	return bytes.Clone(v.blob), nil
}

func (v *watchTestVault) Version(_ context.Context, _ secret.Ref) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.version, nil
}

func (v *watchTestVault) Watch(_ context.Context, _ secret.Ref) (<-chan secret.Event, func() error, error) {
	ch := make(chan secret.Event, 8)
	v.mu.Lock()
	v.watchers = append(v.watchers, ch)
	v.mu.Unlock()
	return ch, func() error {
		v.mu.Lock()
		defer v.mu.Unlock()
		for i, c := range v.watchers {
			if c == ch {
				v.watchers = append(v.watchers[:i], v.watchers[i+1:]...)
				break
			}
		}
		return nil
	}, nil
}

func (v *watchTestVault) setSecretAndNotify(version string, sealed []byte, notify bool) {
	v.mu.Lock()
	oldVer := v.version
	v.version = version
	v.blob = bytes.Clone(sealed)
	subs := append([]chan secret.Event(nil), v.watchers...)
	v.mu.Unlock()

	if notify {
		ev := secret.Event{
			Ref:        secret.Ref{Adaptor: v.name, Key: "db/password"},
			OldVersion: oldVer,
			NewVersion: version,
			Reason:     secret.EventNotify,
		}
		for _, ch := range subs {
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// pollOnlyTestVault deliberately exposes ONLY Name, Get, and Version via
// composition (not embedding): embedding *watchTestVault would promote the
// Watch method, and the daemon would take the native-watch path instead of
// the versioner-poll fallback this test exists to cover.
type pollOnlyTestVault struct {
	inner *watchTestVault
}

func (p pollOnlyTestVault) Name() string { return p.inner.Name() }

func (p pollOnlyTestVault) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	return p.inner.Get(ctx, ref)
}

func (p pollOnlyTestVault) Version(ctx context.Context, ref secret.Ref) (string, error) {
	return p.inner.Version(ctx, ref)
}

func sealCLIWatchSecret(t *testing.T, kp *secret.StaticKeyProvider, ref secret.Ref, plaintext string) []byte {
	t.Helper()
	vault := newCLITestVault(ref.Adaptor)
	hub, err := secret.New(secret.WithKeyProvider(kp))
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	defer func() { _ = hub.Close() }()
	if err := hub.Register(vault); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := hub.SetDefault(ref.Adaptor); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	gen := func(_ context.Context) (*secret.Buffer, error) {
		return secret.NewBuffer([]byte(plaintext))
	}
	if err := hub.Rotate(context.Background(), ref, gen); err != nil {
		t.Fatalf("Rotate to seal test secret: %v", err)
	}
	blob, ok := vault.latestBlob(ref.Key)
	if !ok {
		t.Fatalf("missing sealed blob for %s", ref.Key)
	}
	return blob
}

func waitForCaptureFile(t *testing.T, path string, timeout time.Duration) childDeliveryCapture {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			var capRec childDeliveryCapture
			if unmarshalErr := json.Unmarshal(data, &capRec); unmarshalErr == nil {
				return capRec
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for child delivery file %s", path)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// watchChildDir is registered so the child test binary (run with
// -test.run=^TestWatchChildHelper$) accepts the daemon's --arg
// --watch-child-dir <dir> pass-through instead of failing flag parsing.
var watchChildDir = flag.String("watch-child-dir", "", "output directory for TestWatchChildHelper delivery capture")

func TestCLIWatchDeliversViaStdinOnlyAndCleanShutdown(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "vault",
		"adaptors": {
			"vault": { "type": "watch-fake" }
		}
	}`)

	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(77))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	ref := secret.Ref{Adaptor: "vault", Key: "db/password"}
	const secretV1 = "super-secret-password-v1"
	const secretV2 = "rotated-secret-password-v2"

	vault := newWatchTestVault("vault")
	vault.setSecretAndNotify("v1", sealCLIWatchSecret(t, kp, ref, secretV1), false)

	captureDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	var outMu sync.Mutex
	syncStdout := &lockedWriter{mu: &outMu, w: &stdout}
	syncStderr := &lockedWriter{mu: &outMu, w: &stderr}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("--- daemon stdout ---\n%s", stdout.String())
			t.Logf("--- daemon stderr ---\n%s", stderr.String())
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan int, 1)
	go func() {
		code := Run(ctx, []string{
			"watch",
			"--config", cfgPath,
			"--ref", "vault:db/password",
			"--exec", os.Args[0],
			"--arg", "-test.run=^TestWatchChildHelper$",
			"--arg", "--watch-child-dir",
			"--arg", captureDir,
		}, Options{
			Adaptors: map[string]AdaptorFactory{
				"watch-fake": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
					return vault, nil
				},
			},
			KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
				return kp, nil
			},
			Stdout: syncStdout,
			Stderr: syncStderr,
		})
		done <- code
	}()

	// 1. Initial delivery arrives strictly via child stdin pipe.
	d1 := waitForCaptureFile(t, filepath.Join(captureDir, "delivery-01.json"), 4*time.Second)
	if d1.Stdin != secretV1 {
		t.Fatalf("delivery #1 stdin = %q, want %q", d1.Stdin, secretV1)
	}
	if slices.Contains(d1.Args, secretV1) {
		t.Fatal("secret leaked into child argv!")
	}
	for _, envEntry := range d1.Env {
		if strings.Contains(envEntry, secretV1) {
			t.Fatal("secret leaked into child environment!")
		}
	}

	// 2. Backend rotation triggers second child delivery with rotated plaintext.
	vault.setSecretAndNotify("v2", sealCLIWatchSecret(t, kp, ref, secretV2), true)
	d2 := waitForCaptureFile(t, filepath.Join(captureDir, "delivery-02.json"), 4*time.Second)
	if d2.Stdin != secretV2 {
		t.Fatalf("delivery #2 stdin = %q, want %q", d2.Stdin, secretV2)
	}
	if slices.Contains(d2.Args, secretV2) {
		t.Fatal("rotated secret leaked into child argv!")
	}
	for _, envEntry := range d2.Env {
		if strings.Contains(envEntry, secretV2) {
			t.Fatal("rotated secret leaked into child environment!")
		}
	}

	// 3. Clean shutdown on context cancellation returns ExitOK (0).
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			outMu.Lock()
			sErr := stderr.String()
			outMu.Unlock()
			t.Fatalf("watch exit code = %d, want 0; stderr=%s", code, sErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch daemon did not shut down cleanly after context cancel")
	}

	outMu.Lock()
	combinedLogs := stdout.String() + stderr.String()
	outMu.Unlock()
	if strings.Contains(combinedLogs, secretV1) || strings.Contains(combinedLogs, secretV2) || strings.Contains(combinedLogs, "spa1|") {
		t.Fatalf("watch daemon leaked secret or ciphertext in logs: %s", combinedLogs)
	}
	if !strings.Contains(combinedLogs, "status=stopped") {
		t.Fatalf("expected status=stopped in daemon output, got: %s", combinedLogs)
	}
}

func TestCLIWatchPollingFallbackUsageAndZeroEnvGuard(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "pollvault",
		"adaptors": {
			"pollvault": { "type": "poll-fake" }
		}
	}`)

	// Missing --exec fails with ExitUsage (2).
	var stderr bytes.Buffer
	if code := Run(context.Background(), []string{
		"watch", "--config", cfgPath, "--ref", "db/password",
	}, Options{Stderr: &stderr}); code != ExitUsage {
		t.Fatalf("watch missing --exec exit code = %d, want 2", code)
	}

	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(88))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	ref := secret.Ref{Adaptor: "pollvault", Key: "db/password"}
	baseVault := newWatchTestVault("pollvault")
	baseVault.setSecretAndNotify("v1", sealCLIWatchSecret(t, kp, ref, "poll-secret-1"), false)
	pollVault := pollOnlyTestVault{inner: baseVault}

	captureDir := t.TempDir()
	var stdout, errBuf bytes.Buffer
	var outMu sync.Mutex
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, []string{
			"watch",
			"--config", cfgPath,
			"--ref", "pollvault:db/password",
			"--poll-interval", "25ms",
			"--exec", os.Args[0],
			"--arg", "-test.run=^TestWatchChildHelper$",
			"--arg", "--watch-child-dir",
			"--arg", captureDir,
		}, Options{
			Adaptors: map[string]AdaptorFactory{
				"poll-fake": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
					return pollVault, nil
				},
			},
			KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
				return kp, nil
			},
			Stdout: &lockedWriter{mu: &outMu, w: &stdout},
			Stderr: &lockedWriter{mu: &outMu, w: &errBuf},
		})
	}()

	d1 := waitForCaptureFile(t, filepath.Join(captureDir, "delivery-01.json"), 4*time.Second)
	if d1.Stdin != "poll-secret-1" {
		t.Fatalf("poll initial stdin = %q, want poll-secret-1", d1.Stdin)
	}

	// Update version without push notification; Versioner poller detects v2.
	baseVault.setSecretAndNotify("v2", sealCLIWatchSecret(t, kp, ref, "poll-secret-2"), false)
	d2 := waitForCaptureFile(t, filepath.Join(captureDir, "delivery-02.json"), 4*time.Second)
	if d2.Stdin != "poll-secret-2" {
		t.Fatalf("poll rotated stdin = %q, want poll-secret-2", d2.Stdin)
	}

	cancel()
	if code := <-done; code != ExitOK {
		t.Fatalf("poll watch exit code = %d, want 0", code)
	}

	// AST guard: verify cli/watch.go never calls os.Getenv, os.LookupEnv, or os.Environ.
	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, "watch.go", nil, 0)
	if parseErr != nil {
		t.Fatalf("parser.ParseFile(watch.go): %v", parseErr)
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
			t.Fatalf("security violation: cli/watch.go calls os.%s", sel.Sel.Name)
		}
		return true
	})
	_ = strconv.Itoa(0)
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
