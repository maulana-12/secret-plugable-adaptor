package secret

import (
	"go/ast"
	"go/parser"
	"go/token"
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
// must never pull in a third-party backend SDK. Paths are relative to
// this test's package directory (go test runs with CWD = package dir).
var corePackages = []string{
	".",
	"../internal/locked",
	"../internal/envelope",
	"../internal/capacity",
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

// TestCoreNeverReadsEnvironment parses core sources with go/ast and fails
// when any code actually CALLS os.Getenv / os.LookupEnv / os.Environ.
// AST-based so comments mentioning the APIs never produce false positives.
func TestCoreNeverReadsEnvironment(t *testing.T) {
	dirs := []string{
		".",
		filepath.Join("..", "internal", "locked"),
		filepath.Join("..", "internal", "envelope"),
		filepath.Join("..", "internal", "capacity"),
	}
	banned := map[string]bool{"Getenv": true, "LookupEnv": true, "Environ": true}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			fset := token.NewFileSet()
			f, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				continue
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok || ident.Name != "os" || !banned[sel.Sel.Name] {
					return true
				}
				t.Errorf("%s calls os.%s: the core never reads the environment", path, sel.Sel.Name)
				return false
			})
		}
	}
}

// TestNoPublicPlaintextAccessors pins the API contract: no exported type
// may expose value-leaking accessors, and the Hub has no plaintext Get —
// BE communicates strictly through module adaptors and OpCall.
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
		t.Error("*Hub must not expose Get: BE communicates through module adaptors only")
	}
	if _, found := reflect.TypeOf(&Hub{}).MethodByName("Execute"); found {
		t.Error("*Hub must not expose Execute: BE communicates through module adaptors and OpCall only")
	}
	if _, found := reflect.TypeOf(&Hub{}).MethodByName("Envelope"); found {
		t.Error("*Hub must not expose Envelope: ciphertext must not leak out of Hub")
	}
}
