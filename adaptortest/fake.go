// Package adaptortest provides an in-memory fake secret backend, sample
// OpAdaptor, and conformance test helpers for verifying third-party adaptors
// without production credentials. This repo ships no production backend SDKs.
package adaptortest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// Sentinel errors returned by FakeAdaptor during test scenarios.
var (
	ErrSecretNotFound   = errors.New("adaptortest: secret not found")
	ErrVersionNotFound  = errors.New("adaptortest: secret version not found")
	ErrSimulatedFailure = errors.New("adaptortest: simulated backend failure")
)

const envelopePrefix = "spa1|"

// PutRecord captures a single Put or Rotate call received by FakeAdaptor,
// preserving the exact opaque payload bytes handed over by the Hub.
type PutRecord struct {
	Ref     secret.Ref
	Version string
	Payload []byte
}

type versionEntry struct {
	version   string
	createdAt time.Time
	payload   []byte
}

// FakeAdaptor is a thread-safe in-memory secret backend implementing
// secret.Adaptor (Get, Put, Rotate) and secret.VersionStore
// (ListVersions, DeleteVersion). It records call counts and raw payloads
// so tests can prove only opaque spa1 ciphertext transits the boundary.
type FakeAdaptor struct {
	mu          sync.RWMutex
	name        string
	versions    map[string][]versionEntry
	seq         uint64
	getCalls    int
	getByKey    map[string]int
	putCalls    int
	putRecords  []PutRecord
	rotateCalls int
	listCalls   int
	deleteCalls int

	getErr    error
	putErr    error
	rotateErr error
	listErr   error
	deleteErr error
}

// NewFakeAdaptor constructs an empty in-memory FakeAdaptor with the given registry name.
func NewFakeAdaptor(name string) *FakeAdaptor {
	if name == "" {
		name = "fake"
	}
	return &FakeAdaptor{
		name:     name,
		versions: make(map[string][]versionEntry),
		getByKey: make(map[string]int),
	}
}

// Name implements secret.Adaptor.
func (f *FakeAdaptor) Name() string {
	return f.name
}

// SetGetError injects an error returned by subsequent Get calls (nil clears).
func (f *FakeAdaptor) SetGetError(err error) {
	f.mu.Lock()
	f.getErr = err
	f.mu.Unlock()
}

// SetPutError injects an error returned by subsequent Put calls (nil clears).
func (f *FakeAdaptor) SetPutError(err error) {
	f.mu.Lock()
	f.putErr = err
	f.mu.Unlock()
}

// SetRotateError injects an error returned by subsequent Rotate calls (nil clears).
func (f *FakeAdaptor) SetRotateError(err error) {
	f.mu.Lock()
	f.rotateErr = err
	f.mu.Unlock()
}

// SetListVersionsError injects an error returned by subsequent ListVersions calls (nil clears).
func (f *FakeAdaptor) SetListVersionsError(err error) {
	f.mu.Lock()
	f.listErr = err
	f.mu.Unlock()
}

// SetDeleteVersionError injects an error returned by subsequent DeleteVersion calls (nil clears).
func (f *FakeAdaptor) SetDeleteVersionError(err error) {
	f.mu.Lock()
	f.deleteErr = err
	f.mu.Unlock()
}

// Seed stores payload under key with an explicit or auto-generated version string
// without incrementing Put/Rotate call metrics. Returns the assigned version string.
func (f *FakeAdaptor) Seed(key, version string, payload []byte) string {
	return f.SeedAt(key, version, payload, time.Now().UTC())
}

// SeedAt stores payload under key with an explicit version and CreatedAt timestamp.
func (f *FakeAdaptor) SeedAt(key, version string, payload []byte, createdAt time.Time) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	if version == "" {
		f.seq++
		version = "v" + strconv.FormatUint(f.seq, 10)
	}
	f.versions[key] = append(f.versions[key], versionEntry{
		version:   version,
		createdAt: createdAt,
		payload:   bytes.Clone(payload),
	})
	return version
}

// Get implements secret.Adaptor, returning a defensive copy of the stored
// opaque payload for ref.Key (at ref.Version, or latest when empty).
func (f *FakeAdaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.getCalls++
	f.getByKey[ref.Key]++

	if f.getErr != nil {
		return nil, fmt.Errorf("%w: %w", f.getErr, ErrSimulatedFailure)
	}

	entries := f.versions[ref.Key]
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: %w: key %q", secret.ErrSecretNotFound, ErrSecretNotFound, ref.Key)
	}

	if ref.Version == "" {
		latest := entries[len(entries)-1]
		return bytes.Clone(latest.payload), nil
	}

	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].version == ref.Version {
			return bytes.Clone(entries[i].payload), nil
		}
	}
	return nil, fmt.Errorf("%w: key %q version %q", ErrVersionNotFound, ref.Key, ref.Version)
}

// Put implements secret.Adaptor, reading the Hub-sealed payload from value
// via scoped Reveal and storing it for initial creation.
func (f *FakeAdaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if value == nil || value.IsDestroyed() {
		return secret.ErrBufferDestroyed
	}

	var copied []byte
	if err := value.Reveal(func(raw []byte) error {
		copied = bytes.Clone(raw)
		return nil
	}); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.putCalls++
	if f.putErr != nil {
		return fmt.Errorf("%w: %w", f.putErr, ErrSimulatedFailure)
	}

	ver := ref.Version
	if ver == "" {
		f.seq++
		ver = "v" + strconv.FormatUint(f.seq, 10)
	}

	f.versions[ref.Key] = append(f.versions[ref.Key], versionEntry{
		version:   ver,
		createdAt: time.Now().UTC(),
		payload:   copied,
	})
	f.putRecords = append(f.putRecords, PutRecord{
		Ref:     ref,
		Version: ver,
		Payload: bytes.Clone(copied),
	})
	return nil
}

// Rotate implements secret.Adaptor, storing the Hub-sealed replacement
// ciphertext as a new version and returning the new version identifier.
func (f *FakeAdaptor) Rotate(ctx context.Context, ref secret.Ref, value *secret.Buffer) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if value == nil || value.IsDestroyed() {
		return "", secret.ErrBufferDestroyed
	}

	var copied []byte
	if err := value.Reveal(func(raw []byte) error {
		copied = bytes.Clone(raw)
		return nil
	}); err != nil {
		return "", err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.rotateCalls++
	if f.rotateErr != nil {
		return "", fmt.Errorf("%w: %w", f.rotateErr, ErrSimulatedFailure)
	}

	f.seq++
	newVer := "v" + strconv.FormatUint(f.seq, 10)
	f.versions[ref.Key] = append(f.versions[ref.Key], versionEntry{
		version:   newVer,
		createdAt: time.Now().UTC(),
		payload:   copied,
	})
	f.putRecords = append(f.putRecords, PutRecord{
		Ref:     ref,
		Version: newVer,
		Payload: bytes.Clone(copied),
	})
	return newVer, nil
}

// ListVersions implements secret.VersionStore, reporting the stored
// versions for ref.Key oldest first and newest last.
func (f *FakeAdaptor) ListVersions(ctx context.Context, ref secret.Ref) ([]secret.VersionInfo, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.listCalls++
	if f.listErr != nil {
		return nil, fmt.Errorf("%w: %w", f.listErr, ErrSimulatedFailure)
	}

	entries := f.versions[ref.Key]
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: %w: key %q", secret.ErrSecretNotFound, ErrSecretNotFound, ref.Key)
	}
	out := make([]secret.VersionInfo, 0, len(entries))
	for _, e := range entries {
		out = append(out, secret.VersionInfo{ID: e.version, CreatedAt: e.createdAt})
	}
	return out, nil
}

// DeleteVersion implements secret.VersionStore, removing one stored version.
func (f *FakeAdaptor) DeleteVersion(ctx context.Context, ref secret.Ref, version string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.deleteCalls++
	if f.deleteErr != nil {
		return fmt.Errorf("%w: %w", f.deleteErr, ErrSimulatedFailure)
	}

	entries := f.versions[ref.Key]
	for i, e := range entries {
		if e.version == version {
			f.versions[ref.Key] = append(entries[:i], entries[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%w: key %q version %q", ErrVersionNotFound, ref.Key, version)
}

// ListVersionsCalls returns total ListVersions invocations.
func (f *FakeAdaptor) ListVersionsCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.listCalls
}

// DeleteVersionCalls returns total DeleteVersion invocations.
func (f *FakeAdaptor) DeleteVersionCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.deleteCalls
}

// GetCalls returns total Get invocations across all keys.
func (f *FakeAdaptor) GetCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.getCalls
}

// GetCallsFor returns Get invocations for a specific secret key.
func (f *FakeAdaptor) GetCallsFor(key string) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.getByKey[key]
}

// PutCalls returns total Put invocations across all keys.
func (f *FakeAdaptor) PutCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.putCalls
}

// RotateCalls returns total Rotate invocations.
func (f *FakeAdaptor) RotateCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.rotateCalls
}

// PutRecords returns defensive copies of all recorded Put/Rotate calls.
func (f *FakeAdaptor) PutRecords() []PutRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()

	out := make([]PutRecord, len(f.putRecords))
	for i, rec := range f.putRecords {
		out[i] = PutRecord{
			Ref:     rec.Ref,
			Version: rec.Version,
			Payload: bytes.Clone(rec.Payload),
		}
	}
	return out
}

// PutPayloads returns all raw payloads written via Put/Rotate for key (or all keys when empty).
func (f *FakeAdaptor) PutPayloads(key string) [][]byte {
	f.mu.RLock()
	defer f.mu.RUnlock()

	var out [][]byte
	for _, rec := range f.putRecords {
		if key != "" && rec.Ref.Key != key {
			continue
		}
		out = append(out, bytes.Clone(rec.Payload))
	}
	return out
}

// AllPutPayloadsAreEnvelopes reports whether at least one Put/Rotate occurred for key
// (or globally when key == "") and every recorded payload begins with "spa1|".
func (f *FakeAdaptor) AllPutPayloadsAreEnvelopes(key string) bool {
	payloads := f.PutPayloads(key)
	if len(payloads) == 0 {
		return false
	}
	for _, p := range payloads {
		if !bytes.HasPrefix(p, []byte(envelopePrefix)) {
			return false
		}
	}
	return true
}

// LatestRaw returns a defensive copy of the latest stored payload and version
// for key directly from the backend store without incrementing GetCalls.
func (f *FakeAdaptor) LatestRaw(key string) (payload []byte, version string, ok bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	entries := f.versions[key]
	if len(entries) == 0 {
		return nil, "", false
	}
	latest := entries[len(entries)-1]
	return bytes.Clone(latest.payload), latest.version, true
}

// CoreAdaptor wraps any secret.Adaptor and exposes strictly the 4 required
// vault methods (Name, Get, Put, Rotate), hiding optional VersionStore.
type CoreAdaptor struct {
	inner secret.Adaptor
}

// NewCoreAdaptor returns a minimal 4-method vault adaptor wrapper.
func NewCoreAdaptor(inner secret.Adaptor) *CoreAdaptor {
	return &CoreAdaptor{inner: inner}
}

func (r *CoreAdaptor) Name() string { return r.inner.Name() }
func (r *CoreAdaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	return r.inner.Get(ctx, ref)
}
func (r *CoreAdaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
	return r.inner.Put(ctx, ref, value)
}
func (r *CoreAdaptor) Rotate(ctx context.Context, ref secret.Ref, value *secret.Buffer) (string, error) {
	return r.inner.Rotate(ctx, ref, value)
}

// FakeOpAdaptor is a test module adaptor implementing secret.OpAdaptor.
// By default it computes a hex-encoded HMAC-SHA256 tag over input using the
// locked secret key, returning a finished result without exposing plaintext.
type FakeOpAdaptor struct {
	name            string
	ref             secret.Ref
	spec            secret.SecretSpec
	lifecycle       secret.LifecyclePolicy
	fn              func(ctx context.Context, plain []byte, in []byte) ([]byte, error)
	RecordPlaintext bool

	mu            sync.Mutex
	runCalls      int
	lastInput     []byte
	lastPlaintext []byte
}

// NewFakeOpAdaptor constructs a FakeOpAdaptor with default Ref, SecretSpec,
// and LifecyclePolicy. When fn is nil, HMAC-SHA256(plain, in) is used.
func NewFakeOpAdaptor(name string, fn func(ctx context.Context, plain []byte, in []byte) ([]byte, error)) *FakeOpAdaptor {
	if name == "" {
		name = "fake-hmac"
	}
	return &FakeOpAdaptor{
		name: name,
		ref:  secret.Ref{Key: "fake/" + name},
		spec: secret.SecretSpec{
			EntropyBits: 256,
			Format:      secret.SecretFormatRaw,
		},
		lifecycle: secret.LifecyclePolicy{
			MaxKeep:  2,
			TTL:      24 * time.Hour,
			GraceTTL: time.Hour,
		},
		fn: fn,
	}
}

// SetRef overrides the module's owned Ref.
func (o *FakeOpAdaptor) SetRef(ref secret.Ref) *FakeOpAdaptor {
	o.ref = ref
	return o
}

// SetSecretSpec overrides the module's required SecretSpec.
func (o *FakeOpAdaptor) SetSecretSpec(spec secret.SecretSpec) *FakeOpAdaptor {
	o.spec = spec
	return o
}

// SetLifecycle overrides the module's required LifecyclePolicy.
func (o *FakeOpAdaptor) SetLifecycle(p secret.LifecyclePolicy) *FakeOpAdaptor {
	o.lifecycle = p
	return o
}

// Name implements secret.OpAdaptor.
func (o *FakeOpAdaptor) Name() string { return o.name }

// Ref implements secret.OpAdaptor.
func (o *FakeOpAdaptor) Ref() secret.Ref { return o.ref }

// SecretSpec implements secret.OpAdaptor.
func (o *FakeOpAdaptor) SecretSpec() secret.SecretSpec { return o.spec }

// Lifecycle implements secret.OpAdaptor.
func (o *FakeOpAdaptor) Lifecycle() secret.LifecyclePolicy { return o.lifecycle }

// Run implements secret.OpAdaptor, consuming plain via scoped Reveal.
func (o *FakeOpAdaptor) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}

	var result []byte
	err := plain.Reveal(func(raw []byte) error {
		o.mu.Lock()
		o.runCalls++
		o.lastInput = bytes.Clone(in)
		if o.RecordPlaintext {
			o.lastPlaintext = bytes.Clone(raw)
		}
		o.mu.Unlock()

		if o.fn != nil {
			out, err := o.fn(ctx, raw, in)
			if err != nil {
				return err
			}
			result = out
			return nil
		}

		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write(in)
		sum := mac.Sum(nil)
		out := make([]byte, hex.EncodedLen(len(sum)))
		hex.Encode(out, sum)
		result = out
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// RunCalls returns the total number of Run invocations.
func (o *FakeOpAdaptor) RunCalls() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.runCalls
}

// LastInput returns a defensive copy of the most recent input slice passed to Run.
func (o *FakeOpAdaptor) LastInput() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.lastInput)
}

// LastPlaintext returns the last plaintext seen inside Run when RecordPlaintext
// was explicitly enabled by a white-box test; otherwise returns nil.
func (o *FakeOpAdaptor) LastPlaintext() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.lastPlaintext)
}
