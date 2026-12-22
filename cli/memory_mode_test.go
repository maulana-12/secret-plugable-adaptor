package cli

import (
	"bytes"
	"errors"
	"runtime"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func TestParseConfig_BestEffortDarwinOnlyField(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"best_effort_darwin_only": true}`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !cfg.BestEffortDarwinOnly {
		t.Fatal("best_effort_darwin_only must parse as true")
	}

	cfg, err = ParseConfig([]byte(`{}`))
	if err != nil {
		t.Fatalf("ParseConfig empty: %v", err)
	}
	if cfg.BestEffortDarwinOnly {
		t.Fatal("best_effort_darwin_only must default to false")
	}

	// Env-var style spelling stays an unknown field: config fails closed.
	if _, err := ParseConfig([]byte(`{"darwin_testing_only": true}`)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("want ErrInvalidConfig for unknown field, got %v", err)
	}
}

func TestApplyMemoryMode_RejectedOffDarwin(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("rejection path only exists on non-darwin platforms")
	}
	var stderr bytes.Buffer

	if err := applyMemoryMode("doctor", Config{}, &stderr); err != nil {
		t.Fatalf("disabled config must be a no-op: %v", err)
	}

	err := applyMemoryMode("doctor", Config{BestEffortDarwinOnly: true}, &stderr)
	if err == nil {
		t.Fatal("applyMemoryMode must fail on non-darwin platforms")
	}
	if secret.BestEffortDarwinOnlyEnabled() {
		t.Fatal("mode must stay disabled after rejection")
	}
	if stderr.Len() == 0 {
		t.Fatal("rejection must explain itself on stderr")
	}
}
