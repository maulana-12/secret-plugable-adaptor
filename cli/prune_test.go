package cli

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

type cliPrunerVault struct {
	mu      sync.Mutex
	name    string
	policy  secret.RetentionPolicy
	entries map[string][]cliPrunerEntry
	seq     int
}

type cliPrunerEntry struct {
	version   string
	createdAt time.Time
	payload   []byte
}

func newCLIPrunerVault(name string, policy secret.RetentionPolicy) *cliPrunerVault {
	return &cliPrunerVault{
		name:    name,
		policy:  policy,
		entries: make(map[string][]cliPrunerEntry),
	}
}

func (v *cliPrunerVault) Name() string { return v.name }

func (v *cliPrunerVault) seedAt(key, version string, createdAt time.Time, payload []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if version == "" {
		v.seq++
		version = "v" + string(rune('0'+v.seq))
	}
	v.entries[key] = append(v.entries[key], cliPrunerEntry{
		version:   version,
		createdAt: createdAt,
		payload:   bytes.Clone(payload),
	})
}

func (v *cliPrunerVault) count(key string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.entries[key])
}

func (v *cliPrunerVault) Get(_ context.Context, ref secret.Ref) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	list := v.entries[ref.Key]
	if len(list) == 0 {
		return nil, errors.New("cli pruner vault: unknown key")
	}
	return bytes.Clone(list[len(list)-1].payload), nil
}

func (v *cliPrunerVault) RetentionPolicy() secret.RetentionPolicy { return v.policy }

func (v *cliPrunerVault) ListVersions(_ context.Context, ref secret.Ref) ([]secret.VersionInfo, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	list := v.entries[ref.Key]
	if len(list) == 0 {
		return nil, errors.New("cli pruner vault: unknown key")
	}
	out := make([]secret.VersionInfo, 0, len(list))
	for _, e := range list {
		out = append(out, secret.VersionInfo{ID: e.version, CreatedAt: e.createdAt})
	}
	return out, nil
}

func (v *cliPrunerVault) DeleteVersion(_ context.Context, ref secret.Ref, version string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	list := v.entries[ref.Key]
	for i, e := range list {
		if e.version == version {
			v.entries[ref.Key] = append(list[:i], list[i+1:]...)
			return nil
		}
	}
	return errors.New("cli pruner vault: unknown version")
}

func TestCLIPruneAppliesRetentionAndLogsMetadataOnly(t *testing.T) {
	cfgPath := writeTestConfigFile(t, `{
		"default": "rv",
		"adaptors": {
			"rv": { "type": "pruner" }
		}
	}`)

	now := time.Now().UTC()
	rv := newCLIPrunerVault("rv", secret.RetentionPolicy{KeepVersions: 2, MaxAge: 10 * time.Minute})
	rv.seedAt("db/password", "v1", now.Add(-3*time.Hour), []byte("opaque-old-1"))
	rv.seedAt("db/password", "v2", now.Add(-2*time.Hour), []byte("opaque-old-2"))
	rv.seedAt("db/password", "v3", now.Add(-time.Hour), []byte("opaque-latest"))

	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(77))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	var stdout, stderr bytes.Buffer
	opts := Options{
		Adaptors: map[string]AdaptorFactory{
			"pruner": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
				return rv, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	}

	code := Run(context.Background(), []string{
		"prune", "--config", cfgPath, "--ref", "db/password",
	}, opts)
	if code != ExitOK {
		t.Fatalf("prune exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	if got := rv.count("db/password"); got != 1 {
		t.Fatalf("remaining versions = %d, want 1 (latest protected)", got)
	}
	out := stdout.String()
	if !bytes.Contains([]byte(out), []byte("deleted=v1,v2")) {
		t.Fatalf("unexpected prune stdout: %q", out)
	}
	combined := out + stderr.String()
	for _, forbidden := range []string{"opaque-old-1", "opaque-old-2", "opaque-latest", "spa1|"} {
		if bytes.Contains([]byte(combined), []byte(forbidden)) {
			t.Fatalf("prune logs leaked %q: %s", forbidden, combined)
		}
	}
}

func TestCLIPruneErrorsAndUsage(t *testing.T) {
	baseConfig := `{
		"default": "rv",
		"adaptors": {
			"rv": { "type": "pruner" }
		}
	}`
	cfgPath := writeTestConfigFile(t, baseConfig)

	rv := newCLIPrunerVault("rv", secret.RetentionPolicy{})
	rv.seedAt("db/password", "v1", time.Now().UTC(), []byte("opaque"))

	kp, err := secret.NewStaticKeyProvider("k1", testMasterBytes(78))
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	defer func() { _ = kp.Close() }()

	var stdout, stderr bytes.Buffer
	opts := Options{
		Adaptors: map[string]AdaptorFactory{
			"pruner": func(_ context.Context, _ AdaptorConfig) (secret.Adaptor, error) {
				return rv, nil
			},
		},
		KeyProvider: func(_ context.Context, _ Config) (secret.KeyProvider, error) {
			return kp, nil
		},
		Stdout: &stdout,
		Stderr: &stderr,
	}

	// Inactive policy -> operational error (cron-visible exit 1).
	if code := Run(context.Background(), []string{
		"prune", "--config", cfgPath, "--ref", "db/password",
	}, opts); code != ExitError {
		t.Fatalf("prune without policy exit code = %d, want %d", code, ExitError)
	}
	if rv.count("db/password") != 1 {
		t.Fatal("inactive policy must never delete versions")
	}

	// Empty --target entry -> usage error.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"prune", "--config", cfgPath, "--ref", "db/password", "--target", "rv,",
	}, opts); code != ExitUsage {
		t.Fatalf("prune with empty target exit code = %d, want %d", code, ExitUsage)
	}

	// Missing --ref -> usage error.
	stdout.Reset()
	stderr.Reset()
	if code := Run(context.Background(), []string{
		"prune", "--config", cfgPath,
	}, opts); code != ExitUsage {
		t.Fatalf("prune without ref exit code = %d, want %d", code, ExitUsage)
	}
}
