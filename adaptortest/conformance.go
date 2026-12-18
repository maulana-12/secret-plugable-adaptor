package adaptortest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// syntheticEnvelope builds a unique opaque spa1-shaped blob. Real
// backends never interpret payload bytes, so conformance can run without
// production credentials or envelope keys.
func syntheticEnvelope(t *testing.T) []byte {
	t.Helper()
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatalf("adaptortest: random source: %v", err)
	}
	return []byte(fmt.Sprintf(
		"spa1|1|conformance||%s|%s|%s",
		hex.EncodeToString(rnd[:4]),
		hex.EncodeToString(rnd[4:8]),
		hex.EncodeToString(rnd[8:]),
	))
}

// validName reports whether an adaptor or op name is registry-safe.
func validName(name string) bool {
	if name == "" {
		return false
	}
	return !strings.ContainsAny(name, "|\r\n\x00")
}

// Conformance verifies the full adaptor contract for a third-party
// implementation (and for the repo's own FakeAdaptor): the mandatory
// Name+Get semantics plus every optional capability the adaptor exposes
// (Writer, Versioner, Rotator, Watcher). No production credentials are
// required. Get/Put payloads are synthetic opaque envelopes; the suite
// asserts they transit untouched.
func Conformance(t *testing.T, a secret.Adaptor) {
	t.Helper()
	if a == nil {
		t.Fatal("adaptortest: adaptor is nil")
	}
	ctx := context.Background()

	writerRef := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-writer"}
	var writerPayload []byte
	_, isWriter := a.(secret.Writer)

	t.Run("Name", func(t *testing.T) {
		if !validName(a.Name()) {
			t.Fatalf("adaptor name %q must be non-empty and free of delimiters", a.Name())
		}
	})

	t.Run("GetUnknownKey", func(t *testing.T) {
		ref := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/definitely-absent"}
		blob, err := a.Get(ctx, ref)
		if err == nil {
			t.Fatal("Get on an absent key must return an error")
		}
		if blob != nil {
			t.Fatal("Get on an absent key must not return a payload")
		}
	})

	if isWriter {
		t.Run("Writer", func(t *testing.T) {
			w := a.(secret.Writer)
			writerPayload = syntheticEnvelope(t)
			buf, err := secret.NewBuffer(append([]byte(nil), writerPayload...))
			if err != nil {
				t.Skipf("locked memory unavailable: %v", err)
			}
			if err := w.Put(ctx, writerRef, buf); err != nil {
				t.Fatalf("Put: %v", err)
			}
			_ = buf.Destroy()

			got, err := a.Get(ctx, writerRef)
			if err != nil {
				t.Fatalf("Get after Put: %v", err)
			}
			if !bytes.Equal(got, writerPayload) {
				t.Fatal("backend must return the exact opaque payload it was given")
			}

			// Re-Put with the same explicit version must be accepted and
			// remain byte-identical on read.
			buf2, err := secret.NewBuffer(append([]byte(nil), writerPayload...))
			if err != nil {
				t.Skipf("locked memory unavailable: %v", err)
			}
			if err := w.Put(ctx, writerRef, buf2); err != nil {
				t.Fatalf("second Put: %v", err)
			}
			_ = buf2.Destroy()
			got2, err := a.Get(ctx, writerRef)
			if err != nil || !bytes.Equal(got2, writerPayload) {
				t.Fatalf("Get after re-Put: err=%v identical=%v", err, bytes.Equal(got2, writerPayload))
			}
		})
	}

	if v, ok := a.(secret.Versioner); ok {
		t.Run("Versioner", func(t *testing.T) {
			if isWriter {
				version, err := v.Version(ctx, writerRef)
				if err != nil {
					t.Fatalf("Version on a written key: %v", err)
				}
				if version == "" {
					t.Fatal("Version must return a non-empty identifier for an existing key")
				}
				return
			}
			// Without a Writer we cannot seed a key; both outcomes are
			// contract-valid as long as the call does not panic.
			_, _ = v.Version(ctx, secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-version"})
		})
	}

	if r, ok := a.(secret.Rotator); ok {
		t.Run("Rotator", func(t *testing.T) {
			rotateRef := writerRef
			if !isWriter {
				rotateRef = secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-rotator"}
			}
			newVersion, err := r.Rotate(ctx, rotateRef)
			if err != nil {
				if !isWriter {
					t.Skipf("backend rotation without a seeded key may fail: %v", err)
				}
				t.Fatalf("Rotate: %v", err)
			}
			if newVersion == "" {
				t.Fatal("Rotate must report the version it created")
			}
			if vv, ok := a.(secret.Versioner); ok {
				got, err := vv.Version(ctx, rotateRef)
				if err != nil || got != newVersion {
					t.Fatalf("Version after Rotate = (%q, %v), want %q", got, err, newVersion)
				}
			}
		})
	}

	if p, ok := a.(secret.Pruner); ok {
		t.Run("Pruner", func(t *testing.T) {
			policy := p.RetentionPolicy()
			if policy.KeepVersions < 0 {
				t.Fatalf("RetentionPolicy.KeepVersions = %d, must be >= 0", policy.KeepVersions)
			}
			if policy.MaxAge < 0 {
				t.Fatalf("RetentionPolicy.MaxAge = %v, must be >= 0", policy.MaxAge)
			}
			if !isWriter {
				// Without a Writer we cannot seed versions; the capability
				// alone is contract-valid.
				_, _ = p.ListVersions(ctx, secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-pruner"})
				return
			}
			w := a.(secret.Writer)
			pruneRef := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-pruner"}
			for i := 0; i < 3; i++ {
				buf, err := secret.NewBuffer(append([]byte(nil), syntheticEnvelope(t)...))
				if err != nil {
					t.Skipf("locked memory unavailable: %v", err)
				}
				if err := w.Put(ctx, pruneRef, buf); err != nil {
					t.Fatalf("Put %d: %v", i, err)
				}
				_ = buf.Destroy()
			}

			versions, err := p.ListVersions(ctx, pruneRef)
			if err != nil {
				t.Fatalf("ListVersions: %v", err)
			}
			if versions == nil {
				t.Fatal("ListVersions must return a non-nil slice for an existing key")
			}
			if len(versions) < 3 {
				t.Fatalf("ListVersions returned %d versions, want >= 3", len(versions))
			}
			seen := make(map[string]struct{}, len(versions))
			timesKnown := 0
			for _, info := range versions {
				if info.ID == "" {
					t.Fatal("version identifiers must be non-empty")
				}
				if _, dup := seen[info.ID]; dup {
					t.Fatalf("ListVersions returned duplicate version %q", info.ID)
				}
				seen[info.ID] = struct{}{}
				if !info.CreatedAt.IsZero() {
					timesKnown++
				}
			}
			// When the backend reports creation times they must be
			// non-decreasing across the oldest-first ordering.
			if timesKnown == len(versions) {
				for i := 1; i < len(versions); i++ {
					if versions[i].CreatedAt.Before(versions[i-1].CreatedAt) {
						t.Fatalf("CreatedAt decreases between %q and %q", versions[i-1].ID, versions[i].ID)
					}
				}
			}

			// Delete the oldest reported version and verify it disappears.
			oldest := versions[0].ID
			if err := p.DeleteVersion(ctx, pruneRef, oldest); err != nil {
				t.Fatalf("DeleteVersion(%q): %v", oldest, err)
			}
			after, err := p.ListVersions(ctx, pruneRef)
			if err != nil {
				t.Fatalf("ListVersions after delete: %v", err)
			}
			if len(after) != len(versions)-1 {
				t.Fatalf("ListVersions after delete returned %d versions, want %d", len(after), len(versions)-1)
			}
			for _, info := range after {
				if info.ID == oldest {
					t.Fatalf("deleted version %q is still listed", oldest)
				}
			}

			// A pinned read of the deleted version must fail closed with a
			// nil payload.
			blob, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: pruneRef.Key, Version: oldest})
			if err == nil {
				t.Fatal("Get of a deleted version must fail")
			}
			if blob != nil {
				t.Fatal("Get of a deleted version must not return a payload")
			}

			// Unknown versions and absent keys fail without side effects.
			if err := p.DeleteVersion(ctx, pruneRef, "adaptortest-no-such-version"); err == nil {
				t.Fatal("DeleteVersion of an unknown version must fail")
			}
			absentRef := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-pruner-absent"}
			if absent, err := p.ListVersions(ctx, absentRef); err == nil {
				t.Fatal("ListVersions on an absent key must return an error")
			} else if absent != nil {
				t.Fatal("ListVersions on an absent key must return a nil slice")
			}
		})
	}

	if w, ok := a.(secret.Watcher); ok {
		t.Run("Watcher", func(t *testing.T) {
			watchRef := writerRef
			if !isWriter {
				watchRef = secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-watcher"}
			}
			watchCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			events, stop, err := w.Watch(watchCtx, watchRef)
			if err != nil {
				t.Fatalf("Watch: %v", err)
			}
			if events == nil || stop == nil {
				t.Fatal("Watch must return a channel and a stop function")
			}

			if isWriter {
				// Any delivered event must be metadata-only in shape.
				go func() {
					buf, err := secret.NewBuffer(append([]byte(nil), syntheticEnvelope(t)...))
					if err != nil {
						return
					}
					_ = a.(secret.Writer).Put(ctx, watchRef, buf)
					_ = buf.Destroy()
				}()
				select {
				case ev := <-events:
					if ev.Ref.Key != watchRef.Key {
						t.Fatalf("event ref key = %q, want %q", ev.Ref.Key, watchRef.Key)
					}
					switch ev.Reason {
					case secret.EventNotify, secret.EventPoll, secret.EventRotatePush:
					default:
						t.Fatalf("event reason %q is not a known EventReason", ev.Reason)
					}
				case <-time.After(500 * time.Millisecond):
					// Backends without native push may stay silent; the
					// Hub covers them with Versioner polling instead.
				}
			}

			if err := stop(); err != nil {
				t.Fatalf("stop: %v", err)
			}
			if err := stop(); err != nil {
				t.Fatalf("second stop must be idempotent, got %v", err)
			}
		})
	}
}

// conformanceOpViolations runs the OpAdaptor contract checks and
// returns violation descriptions; an empty slice means conformant.
// Keeping the checks side-effect free lets negative tests assert
// violations without failing the surrounding test binary.
func conformanceOpViolations(op secret.OpAdaptor, sampleSecret []byte) []string {
	var violations []string
	if op == nil {
		return []string{"op adaptor is nil"}
	}
	if !validName(op.Name()) {
		violations = append(violations, fmt.Sprintf("op name %q must be non-empty and free of delimiters", op.Name()))
	}

	plain, err := secret.NewBuffer(append([]byte(nil), sampleSecret...))
	if err != nil {
		return append(violations, "locked memory unavailable: "+err.Error())
	}
	defer func() { _ = plain.Destroy() }()

	ctx := context.Background()
	in := []byte("adaptortest-op-input")
	result, runErr := op.Run(ctx, plain, in)
	if runErr != nil {
		violations = append(violations, fmt.Sprintf("Run: %v", runErr))
	} else {
		if result == nil {
			violations = append(violations, "Run must return a finished result")
		}
		if bytes.Contains(result, sampleSecret) {
			violations = append(violations, "OpAdaptor leaked raw plaintext in its result: backends receive finished output only")
		}
	}

	// Fail-closed: a destroyed buffer must never yield a result.
	destroyed, derr := secret.NewBuffer(append([]byte(nil), sampleSecret...))
	if derr != nil {
		return append(violations, "locked memory unavailable: "+derr.Error())
	}
	_ = destroyed.Destroy()
	if res2, err2 := op.Run(ctx, destroyed, in); err2 == nil {
		violations = append(violations, "Run on a destroyed buffer must fail")
	} else {
		_ = res2
	}
	return violations
}

// ConformanceOp verifies the module-adaptor contract: a non-empty name,
// a finished (never raw-plaintext) result, and fail-closed behavior once
// the scoped plaintext buffer is destroyed.
func ConformanceOp(t *testing.T, op secret.OpAdaptor, sampleSecret []byte) {
	t.Helper()
	for _, violation := range conformanceOpViolations(op, sampleSecret) {
		t.Error(violation)
	}
}
