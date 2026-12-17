package envelope

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/maulana-12/secret-plugable-adaptor/internal/locked"
)

// Fuzz targets for the spa1 wire format (security-review follow-up): the
// parser faces attacker-controlled backend bytes, so arbitrary input must
// never panic, every failure must map onto a documented sentinel, and
// fail-closed crypto invariants must hold. Run an extended local session:
//
//	go test -fuzz FuzzParseHeader -fuzztime 60s ./internal/envelope
//	go test -fuzz FuzzOpen        -fuzztime 60s ./internal/envelope
//	go test -fuzz FuzzSealOpen    -fuzztime 60s ./internal/envelope
//
// Without -fuzz, the seed corpus below runs as an ordinary unit test (CI).

// fuzzSeedEnvelope seals a deterministic plaintext into a valid envelope for
// use as fuzz seed material.
func fuzzSeedEnvelope(t testing.TB, plaintext string) []byte {
	t.Helper()
	master, err := locked.NewFromBytes([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = master.Destroy() }()
	plain, err := locked.NewFromBytes([]byte(plaintext))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = plain.Destroy() }()
	blob, err := Seal(plain, "db/password", "k1", master)
	if err != nil {
		t.Fatalf("seed seal: %v", err)
	}
	return blob
}

// envelopeErrorSentinels is the exhaustive set of failures parseEnvelope and
// the Open paths may surface. Anything else on arbitrary input is a bug.
var envelopeErrorSentinels = []error{
	ErrInvalidEnvelope,
	ErrUnsupportedVersion,
	ErrInvalidKeyID,
	ErrInvalidSecretKey,
	ErrPayloadTooLarge,
	ErrKeyNotFound,
	ErrAADVerifyFailed,
}

func assertEnvelopeSentinel(t *testing.T, err error, context string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, sentinel := range envelopeErrorSentinels {
		if errors.Is(err, sentinel) {
			return
		}
	}
	t.Fatalf("%s: unexpected non-sentinel error on arbitrary input: %v", context, err)
}

// environmentalErr reports failures caused by the fuzz environment rather
// than by envelope logic: eight parallel workers issuing locked allocations
// can exhaust the mlock ulimit, which is fail-closed by design and must skip
// the input instead of failing the fuzz run.
func environmentalErr(err error) bool {
	return errors.Is(err, locked.ErrMlockFailed)
}

func FuzzParseHeader(f *testing.F) {
	// Seeds: valid envelope, minimal shapes, and classic malformed inputs.
	f.Add(fuzzSeedEnvelope(f, "seed-plaintext"))
	f.Add([]byte("spa1|1|k1||AAAAAAAAAAAAAAAAAAAA|AAAA|AAAAAAAAAAAAAAAAAAAAAAA="))
	f.Add([]byte(""))
	f.Add([]byte("spa1"))
	f.Add([]byte("spa1|"))
	f.Add([]byte("spa1|1|k1|||"))
	f.Add([]byte("spa1|2|k1||AAA|AAA|AAA"))               // unsupported version
	f.Add([]byte("spa1|1|k1|wrap|AAA|AAA|AAA"))           // provider-mode header
	f.Add([]byte("spa1|1|k1||!!!|AAA|AAA"))               // bad base64
	f.Add([]byte("spa1|1|k1||AAAAAAAAAAAAAAAAAAAA|AAA|")) // short tag
	f.Add([]byte("spa1|1|k\x00\x01||AAA|AAA|AAA"))        // control chars in key id
	f.Add([]byte{0x00, 0x01, 0x02, 0xFF})                 // binary garbage

	f.Fuzz(func(t *testing.T, blob []byte) {
		h1, err1 := ParseHeader(blob)
		assertEnvelopeSentinel(t, err1, "ParseHeader")

		// Parsing is pure: a second parse must agree exactly.
		h2, err2 := ParseHeader(blob)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("ParseHeader nondeterministic ok/err: %v vs %v", err1, err2)
		}
		if err1 == nil {
			if h1.Format != h2.Format || h1.Version != h2.Version ||
				h1.KeyID != h2.KeyID || h1.CiphertextLen != h2.CiphertextLen ||
				!bytes.Equal(h1.WrappedDEK, h2.WrappedDEK) {
				t.Fatalf("ParseHeader nondeterministic header: %+v vs %+v", h1, h2)
			}
			// A header that parses must also pass IsEnvelope and cap checks
			// consistent with its declared ciphertext length.
			if !IsEnvelope(blob) {
				t.Fatal("parsed header but IsEnvelope reports false")
			}
			if h1.CiphertextLen < 0 || h1.CiphertextLen > DefaultMaxPayloadSize {
				t.Fatalf("parsed ciphertext length out of cap: %d", h1.CiphertextLen)
			}
		}
	})
}

func FuzzOpen(f *testing.F) {
	masterBytes := []byte(strings.Repeat("m", 32))
	f.Add(fuzzSeedEnvelope(f, "seed-plaintext"))
	f.Add([]byte("spa1|1|k1||AAAAAAAAAAAAAAAAAAAA|AAAA|AAAAAAAAAAAAAAAAAAAAAAA="))
	f.Add([]byte("spa1|1|k1|wrapped-dek|AAAAAAAAAAAAAAAAAAAA|AAAA|AAAAAAAAAAAAAAAAAAAAAAA="))
	f.Add([]byte("spa1|1|k1||!!!|AAA|AAA"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, blob []byte) {
		resolve := func(keyID string) (*locked.Buffer, error) {
			buf, err := locked.NewFromBytes(append([]byte(nil), masterBytes...))
			if err != nil {
				return nil, fmt.Errorf("locked: %w", err)
			}
			return buf, nil
		}

		plain, err := Open(blob, "db/password", resolve)
		if err != nil {
			if environmentalErr(err) {
				t.Skip("locked RAM exhausted under parallel fuzz workers")
			}
			assertEnvelopeSentinel(t, err, "Open")
			return
		}
		// Open succeeded: AEAD verified. The plaintext length must match the
		// declared ciphertext length (GCM is length-preserving), stay within
		// the cap, and never be empty-structured garbage.
		hdr, herr := ParseHeader(blob)
		if herr != nil {
			t.Fatalf("Open succeeded but ParseHeader failed: %v", herr)
		}
		if plain.Len() != hdr.CiphertextLen {
			t.Fatalf("plaintext %d bytes, header declared %d", plain.Len(), hdr.CiphertextLen)
		}
		_ = plain.Destroy()
	})
}

func FuzzSealOpen(f *testing.F) {
	f.Add([]byte("hello secret"), "db/password", "k1")
	f.Add([]byte(""), "db/password", "k1")
	f.Add([]byte("x"), "db/password", "k1")
	f.Add([]byte("payload"), "", "k1")          // invalid canonical key
	f.Add([]byte("payload"), "db/password", "") // invalid key id
	f.Add([]byte("payload"), "db/password", "k|1")

	f.Fuzz(func(t *testing.T, plain []byte, canonicalKey, keyID string) {
		if len(plain) > 4096 {
			t.Skip("keep fuzz inputs small for mlock throughput")
		}

		// freshMaster builds pristine 32-byte key material on every call:
		// locked.NewFromBytes wipes its input slice, so a shared scratch
		// slice would silently become zeros after the first use.
		freshMaster := func() []byte {
			return []byte(strings.Repeat("z", 32))
		}

		master, err := locked.NewFromBytes(freshMaster())
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		defer func() { _ = master.Destroy() }()

		plainBuf, err := locked.NewFromBytes(append([]byte(nil), plain...))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		defer func() { _ = plainBuf.Destroy() }()

		blob, sealErr := Seal(plainBuf, canonicalKey, keyID, master)
		if sealErr != nil {
			if environmentalErr(sealErr) {
				t.Skip("locked RAM exhausted under parallel fuzz workers")
			}
			assertEnvelopeSentinel(t, sealErr, "Seal")
			return
		}
		// Sanity: sealed blob must carry the exact key id and parse cleanly.
		hdr, herr := ParseHeader(blob)
		if herr != nil || hdr.KeyID != keyID {
			t.Fatalf("sealed header mismatch: err=%v keyID=%q", herr, hdr.KeyID)
		}

		resolve := func(id string) (*locked.Buffer, error) {
			buf, merr := locked.NewFromBytes(freshMaster())
			if merr != nil {
				return nil, merr
			}
			return buf, nil
		}

		// Property 1: same key + same canonical key round-trips exactly.
		opened, openErr := Open(blob, canonicalKey, resolve)
		if openErr != nil {
			if environmentalErr(openErr) {
				t.Skip("locked RAM exhausted under parallel fuzz workers")
			}
			t.Fatalf("Open(Seal(pt)) failed: %v", openErr)
		}
		if opened.Len() != len(plain) {
			t.Fatalf("roundtrip length %d, want %d", opened.Len(), len(plain))
		}
		var got []byte
		if err := opened.Reveal(func(raw []byte) error {
			got = append([]byte(nil), raw...)
			return nil
		}); err != nil {
			t.Fatalf("reveal opened: %v", err)
		}
		_ = opened.Destroy()
		if string(got) != string(plain) {
			t.Fatalf("roundtrip mismatch: got %q, want %q", got, plain)
		}

		// Property 2: a different master key must never open the blob.
		if _, err := Open(blob, canonicalKey, func(string) (*locked.Buffer, error) {
			var wrong []byte
			if rerr := master.Reveal(func(src []byte) error {
				wrong = append([]byte(nil), src...)
				for i := range wrong {
					wrong[i] ^= 0x55 // deterministic wrong-key material
				}
				return nil
			}); rerr != nil {
				return nil, rerr
			}
			return locked.NewFromBytes(wrong)
		}); !errors.Is(err, ErrAADVerifyFailed) {
			if environmentalErr(err) {
				t.Skip("locked RAM exhausted under parallel fuzz workers")
			}
			t.Fatalf("wrong master key = %v, want ErrAADVerifyFailed", err)
		}

		// Property 3: a different AAD (secret key) must never open the blob.
		if _, err := Open(blob, canonicalKey+"x", resolve); !errors.Is(err, ErrAADVerifyFailed) {
			if environmentalErr(err) {
				t.Skip("locked RAM exhausted under parallel fuzz workers")
			}
			t.Fatalf("wrong AAD = %v, want ErrAADVerifyFailed", err)
		}
	})
}
