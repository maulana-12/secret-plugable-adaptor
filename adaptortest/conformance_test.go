package adaptortest

import (
	"context"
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

// A minimal 4-method vault adaptor (Name + Get + Put + Rotate only) passes:
// optional VersionStore checks are auto-skipped.
func TestConformancePassesForMinimalCoreAdaptor(t *testing.T) {
	minimal := NewCoreAdaptor(NewFakeAdaptor("minimal"))
	Conformance(t, minimal)
}

func TestConformanceOpPassesForFakeOp(t *testing.T) {
	ConformanceOp(t, NewFakeOpAdaptor("fake-hmac", nil), []byte("sample-secret-material"))
}

// An op that returns raw plaintext must produce conformance violations:
// the contract is finished results only.
func TestConformanceOpRejectsLeakingOp(t *testing.T) {
	leaky := NewFakeOpAdaptor("leaky", func(_ context.Context, plain []byte, _ []byte) ([]byte, error) {
		return append([]byte(nil), plain...), nil
	})
	if violations := conformanceOpViolations(leaky, []byte("must-not-leak")); len(violations) == 0 {
		t.Fatal("a plaintext-leaking op must produce conformance violations")
	}
}
