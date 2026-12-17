// The M4 exit-criteria trial: a foreign-module adaptor + op adapter must
// pass the repo's conformance kit unchanged, importing only the public API.
// Run from this directory: go test ./...
package trial

import (
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/adaptortest"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func TestThirdPartyAdaptorConformance(t *testing.T) {
	a, err := New("trial-vault", t.TempDir())
	if err != nil {
		t.Fatalf("New trial adaptor: %v", err)
	}
	adaptortest.Conformance(t, a)
}

func TestThirdPartyOpConformance(t *testing.T) {
	adaptortest.ConformanceOp(t, ReportOp{}, []byte("sample-secret-material"))
}

// Prove the module boundary: the trial imports only the public contract —
// compile-time witness that every capability used here is exported from the
// core module (Adaptor, Writer, Versioner, Watcher, OpAdaptor, Buffer,
// Event, EventNotify, ErrBufferDestroyed, adaptortest kit).
var (
	_ secret.Adaptor   = (*Adaptor)(nil)
	_ secret.Writer    = (*Adaptor)(nil)
	_ secret.Versioner = (*Adaptor)(nil)
	_ secret.Watcher   = (*Adaptor)(nil)
	_ secret.OpAdaptor = ReportOp{}
)
