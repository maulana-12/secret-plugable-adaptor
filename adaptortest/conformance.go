package adaptortest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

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

// Conformance verifies the full vault adaptor contract: mandatory
// Name+Get+Put+Rotate semantics plus optional VersionStore.
func Conformance(t *testing.T, a secret.Adaptor) {
	t.Helper()
	if a == nil {
		t.Fatal("adaptortest: adaptor is nil")
	}
	ctx := context.Background()

	writerRef := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-writer"}
	var writerPayload []byte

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
		if !errors.Is(err, secret.ErrSecretNotFound) {
			t.Fatalf("Get on an absent key must wrap secret.ErrSecretNotFound, got %v", err)
		}
		if blob != nil {
			t.Fatal("Get on an absent key must not return a payload")
		}
	})

	t.Run("PutAndGet", func(t *testing.T) {
		writerPayload = syntheticEnvelope(t)
		buf, err := secret.NewBuffer(append([]byte(nil), writerPayload...))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		if err := a.Put(ctx, writerRef, buf); err != nil {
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
	})

	t.Run("Rotate", func(t *testing.T) {
		rotatedPayload := syntheticEnvelope(t)
		buf, err := secret.NewBuffer(append([]byte(nil), rotatedPayload...))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		newVersion, err := a.Rotate(ctx, writerRef, buf)
		_ = buf.Destroy()
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if newVersion == "" {
			t.Fatal("Rotate must report the version it created")
		}
		got, err := a.Get(ctx, writerRef)
		if err != nil {
			t.Fatalf("Get after Rotate: %v", err)
		}
		if !bytes.Equal(got, rotatedPayload) {
			t.Fatal("backend must return the exact rotated opaque payload")
		}
	})

	if vs, ok := a.(secret.VersionStore); ok {
		t.Run("VersionStore", func(t *testing.T) {
			storeRef := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-version-store"}
			for i := 0; i < 3; i++ {
				buf, err := secret.NewBuffer(append([]byte(nil), syntheticEnvelope(t)...))
				if err != nil {
					t.Skipf("locked memory unavailable: %v", err)
				}
				if i == 0 {
					err = a.Put(ctx, storeRef, buf)
				} else {
					_, err = a.Rotate(ctx, storeRef, buf)
				}
				_ = buf.Destroy()
				if err != nil {
					t.Fatalf("write %d: %v", i, err)
				}
			}

			versions, err := vs.ListVersions(ctx, storeRef)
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
			var lastKnown int64
			hasKnown := false
			lastKnownID := ""
			for _, info := range versions {
				if info.ID == "" {
					t.Fatal("version identifiers must be non-empty")
				}
				if _, dup := seen[info.ID]; dup {
					t.Fatalf("ListVersions returned duplicate version %q", info.ID)
				}
				seen[info.ID] = struct{}{}
				if !info.CreatedAt.IsZero() {
					ns := info.CreatedAt.UnixNano()
					if hasKnown && ns < lastKnown {
						t.Fatalf("CreatedAt decreases between %q and %q", lastKnownID, info.ID)
					}
					lastKnown = ns
					hasKnown = true
					lastKnownID = info.ID
				}
			}

			oldest := versions[0].ID
			if err := vs.DeleteVersion(ctx, storeRef, oldest); err != nil {
				t.Fatalf("DeleteVersion(%q): %v", oldest, err)
			}
			after, err := vs.ListVersions(ctx, storeRef)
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

			blob, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: storeRef.Key, Version: oldest})
			if err == nil {
				t.Fatal("Get of a deleted version must fail")
			}
			if blob != nil {
				t.Fatal("Get of a deleted version must not return a payload")
			}

			if err := vs.DeleteVersion(ctx, storeRef, "adaptortest-no-such-version"); err == nil {
				t.Fatal("DeleteVersion of an unknown version must fail")
			}
			absentRef := secret.Ref{Adaptor: a.Name(), Key: "adaptortest/conformance-version-store-absent"}
			if absent, err := vs.ListVersions(ctx, absentRef); err == nil {
				t.Fatal("ListVersions on an absent key must return an error")
			} else if !errors.Is(err, secret.ErrSecretNotFound) {
				t.Fatalf("ListVersions on an absent key must wrap secret.ErrSecretNotFound, got %v", err)
			} else if absent != nil {
				t.Fatal("ListVersions on an absent key must return a nil slice")
			}
		})
	}
}

// conformanceOpViolations runs the OpAdaptor contract checks and returns
// violation descriptions; an empty slice means conformant.
func conformanceOpViolations(op secret.OpAdaptor, sampleSecret []byte) []string {
	var violations []string
	if op == nil {
		return []string{"op adaptor is nil"}
	}
	if !validName(op.Name()) {
		violations = append(violations, fmt.Sprintf("op name %q must be non-empty and free of delimiters", op.Name()))
	}
	if strings.TrimSpace(op.Ref().Key) == "" {
		violations = append(violations, "op Ref().Key must be non-empty")
	}
	spec := op.SecretSpec()
	if spec.EntropyBits <= 0 || spec.EntropyBits%8 != 0 {
		violations = append(violations, fmt.Sprintf("op SecretSpec().EntropyBits must be > 0 and multiple of 8, got %d", spec.EntropyBits))
	}
	switch spec.Format {
	case secret.SecretFormatRaw, secret.SecretFormatHex, secret.SecretFormatBase64URL:
	default:
		violations = append(violations, fmt.Sprintf("op SecretSpec().Format %q is unsupported", spec.Format))
	}
	lc := op.Lifecycle()
	if lc.MaxKeep < 1 {
		violations = append(violations, fmt.Sprintf("op Lifecycle().MaxKeep must be >= 1, got %d", lc.MaxKeep))
	}
	if lc.TTL < 0 {
		violations = append(violations, fmt.Sprintf("op Lifecycle().TTL must be >= 0, got %v", lc.TTL))
	}
	if lc.GraceTTL < 0 {
		violations = append(violations, fmt.Sprintf("op Lifecycle().GraceTTL must be >= 0, got %v", lc.GraceTTL))
	}
	if lc.MaxKeep > 1 && lc.GraceTTL == 0 {
		violations = append(violations, "op Lifecycle().GraceTTL must be > 0 when MaxKeep > 1")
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

	destroyed, derr := secret.NewBuffer(append([]byte(nil), sampleSecret...))
	if derr != nil {
		return append(violations, "locked memory unavailable: "+derr.Error())
	}
	_ = destroyed.Destroy()
	if _, err2 := op.Run(ctx, destroyed, in); err2 == nil {
		violations = append(violations, "Run on a destroyed buffer must fail")
	}
	return violations
}

// ConformanceOp verifies the full M7 module-adaptor contract.
func ConformanceOp(t *testing.T, op secret.OpAdaptor, sampleSecret []byte) {
	t.Helper()
	for _, violation := range conformanceOpViolations(op, sampleSecret) {
		t.Error(violation)
	}
}
