package secret

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// coreModulePath is the module root for this repository.
const coreModulePath = "github.com/maulana-12/secret-plugable-adaptor"

// corePackages are the dependency-rule protected core packages: they
// must never pull in a third-party backend SDK.
var corePackages = []string{
	"./secret",
	"./internal/locked",
	"./internal/envelope",
	"./internal/capacity",
	"./cli",
}

// isStdlib reports whether an import path belongs to the Go standard
// library (no dot in the first path segment).
func isStdlib(importPath string) bool {
	first := importPath
	if i := strings.Index(importPath, "/"); i >= 0 {
		first = importPath[:i]
	}
	return !strings.Contains(first, ".")
}

// TestCoreHasNoThirdPartyDeps enforces the zero-SDK rule with
// go list -deps: everything outside the module must be stdlib.
func TestCoreHasNoThirdPartyDeps(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain unavailable")
	}
	for _, pkg := range corePackages {
		out, err := exec.Command(goBin, "list", "-deps", pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v | output: %s", pkg, err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, coreModulePath) {
				continue
			}
			if isStdlib(line) {
				continue
			}
			t.Errorf("core dependency %s (pulled by %s) is not stdlib", line, pkg)
		}
	}
}

// TestCoreNeverReadsEnvironment scans core sources for os.Getenv and
// os.LookupEnv: keys are owned by integrators via KeyProvider, the hub
// never reads environment variables.
func TestCoreNeverReadsEnvironment(t *testing.T) {
	dirs := []string{
		".",
		filepath.Join("..", "internal", "locked"),
		filepath.Join("..", "internal", "envelope"),
		filepath.Join("..", "internal", "capacity"),
		filepath.Join("..", "cli"),
	}
	banned := []string{"os.Getenv", "os.LookupEnv"}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, entry.Name(), err)
			}
			for _, pattern := range banned {
				if strings.Contains(string(data), pattern) {
					t.Errorf("%s/%s uses %s: the core never reads the environment", dir, entry.Name(), pattern)
				}
			}
		}
	}
}

// TestNoPublicPlaintextAccessors pins the API contract: no exported type
// may expose value-leaking accessors, and the Hub has no plaintext Get —
// consumption is Execute and the generic crypto ops only.
func TestNoPublicPlaintextAccessors(t *testing.T) {
	banned := []string{"String", "GoString", "Bytes", "RawBytes", "Payload", "MarshalJSON", "MarshalText", "MarshalBinary"}
	types := []reflect.Type{
		reflect.TypeOf(&Buffer{}),
		reflect.TypeOf(&Hub{}),
		reflect.TypeOf(Ref{}),
		reflect.TypeOf(Event{}),
	}
	for _, typ := range types {
		for _, name := range banned {
			if _, found := typ.MethodByName(name); found {
				t.Errorf("%s must not define method %s", typ, name)
			}
		}
	}
	if _, found := reflect.TypeOf(&Hub{}).MethodByName("Get"); found {
		t.Error("*Hub must not expose Get: backends consume via Execute and generic ops only")
	}
}
