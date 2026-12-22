// The M4/M7 exit-criteria trial: a foreign-module adaptor + op adapter must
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

// Compile-time witness of the public M7 contract.
var (
	_ secret.Adaptor      = (*Adaptor)(nil)
	_ secret.VersionStore = (*Adaptor)(nil)
	_ secret.OpAdaptor    = ReportOp{}
)
