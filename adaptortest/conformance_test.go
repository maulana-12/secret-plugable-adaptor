package adaptortest

import (
	"testing"
)

// The repo's own fake must pass the entire suite: this is the reference
// third-party adaptor implementation.
func TestConformancePassesForFakeAdaptor(t *testing.T) {
	fake := NewFakeAdaptor("conformance-fake")
	Conformance(t, fake)
	if !fake.AllPutPayloadsAreEnvelopes("") {
		t.Error("every payload crossing the adaptor boundary must be an opaque spa1 envelope")
	}
}

// A minimal 2-method adaptor (Name + Get only) passes: optional
// capability checks are auto-skipped.
func TestConformancePassesForMinimalReadOnly(t *testing.T) {
	minimal := NewReadOnlyAdaptor(NewFakeAdaptor("minimal"))
	Conformance(t, minimal)
}

func TestConformanceOpPassesForFakeOp(t *testing.T) {
	ConformanceOp(t, NewFakeOpAdaptor("fake-hmac", nil), []byte("sample-secret-material"))
}

// An op that returns raw plaintext must FAIL the suite: the contract is
// finished results only.
func TestConformanceOpRejectsLeakingOp(t *testing.T) {
	leaky := NewFakeOpAdaptor("leaky", func(_ context.Context, plain []byte, _ []byte) ([]byte, error) {
		return append([]byte(nil), plain...), nil
	})
	passed := t.Run("leaky op runs the suite", func(t *testing.T) {
		ConformanceOp(t, leaky, []byte("must-not-leak"))
	})
	if passed {
		t.Fatal("a plaintext-leaking op must fail the conformance suite")
	}
}
