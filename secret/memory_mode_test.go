package secret

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/internal/capacity"
	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

func TestEnableBestEffortDarwinOnly_PlatformGate(t *testing.T) {
	err := EnableBestEffortDarwinOnly()
	if runtime.GOOS == "darwin" {
		if err != nil {
			t.Fatalf("enable on darwin: %v", err)
		}
		if !BestEffortDarwinOnlyEnabled() {
			t.Fatal("query must report enabled state")
		}
		return
	}
	if !errors.Is(err, locked.ErrBestEffortDarwinUnsupported) {
		t.Fatalf("want ErrBestEffortDarwinUnsupported on %s, got %v", runtime.GOOS, err)
	}
	if BestEffortDarwinOnlyEnabled() {
		t.Fatal("mode must stay disabled after rejection")
	}
}

func TestStaticCapacityStats(t *testing.T) {
	s, err := staticCapacityStats(context.Background())
	if err != nil {
		t.Fatalf("staticCapacityStats: %v", err)
	}
	if s.MemAvailableBytes != capacity.DefaultFallbackMemAvailableBytes {
		t.Fatalf("MemAvailableBytes = %d, want %d", s.MemAvailableBytes, capacity.DefaultFallbackMemAvailableBytes)
	}
	if s.NumCPU != runtime.NumCPU() {
		t.Fatalf("NumCPU = %d, want %d", s.NumCPU, runtime.NumCPU())
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := staticCapacityStats(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}
