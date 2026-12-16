package locked

import (
	"bytes"
	"errors"
	"testing"
)

func TestWipeLeavesZeros(t *testing.T) {
	region := []byte("secret material that must vanish")
	wipe(region)
	for i, b := range region {
		if b != 0x00 {
			t.Fatalf("region[%d] = %#x, want 0x00", i, b)
		}
	}
}

func TestWipeHandlesEmptyRegion(t *testing.T) {
	wipe(nil) // must not panic
	wipe([]byte{})
}

func TestNewCanaryLengthAndRandomness(t *testing.T) {
	a := newCanary()
	b := newCanary()
	if len(a) != canarySize || len(b) != canarySize {
		t.Fatalf("canary length = %d/%d, want %d", len(a), len(b), canarySize)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two generated canaries must differ")
	}
}

func TestVerifyCanaryAcceptsMatch(t *testing.T) {
	edge := newCanary()
	if err := verifyCanary(edge, edge); err != nil {
		t.Fatalf("matching canary rejected: %v", err)
	}
}

func TestVerifyCanaryRejectsCorruption(t *testing.T) {
	canary := newCanary()
	edge := bytes.Clone(canary)
	edge[0] ^= 0x01
	if err := verifyCanary(edge, canary); !errors.Is(err, ErrCanaryCorrupted) {
		t.Fatalf("want ErrCanaryCorrupted, got %v", err)
	}
	if err := verifyCanary(edge[:canarySize-1], canary); !errors.Is(err, ErrCanaryCorrupted) {
		t.Fatalf("want ErrCanaryCorrupted for length mismatch, got %v", err)
	}
}

func TestPurgeRunsHookOnWipedRegion(t *testing.T) {
	region := []byte("wipe me before munmap")

	previous := wipeHook
	t.Cleanup(func() { wipeHook = previous })

	inspected := false
	wipeHook = func(wiped []byte) {
		inspected = true
		for i, b := range wiped {
			if b != 0x00 {
				t.Errorf("hook saw region[%d] = %#x, want 0x00", i, b)
			}
		}
	}

	purge(region)
	if !inspected {
		t.Fatal("wipe hook was not invoked")
	}
}
