// Package adaptortest provides an in-memory fake secret backend, sample
// OpAdaptor, and conformance test helpers for verifying third-party adaptors
// without production credentials. This repo ships no production backend SDKs.
package adaptortest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

// PutRecord captures a single Put call received by FakeAdaptor, preserving the
// exact opaque payload bytes handed over by the Hub.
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
// secret.Adaptor, secret.Versioner, secret.Watcher, secret.Writer,
// secret.Rotator, and secret.Pruner. It records call counts and raw Put
// payloads so tests can prove that only opaque spa1 ciphertext transits
// the adaptor boundary.
type FakeAdaptor struct {
	mu           sync.RWMutex
	name         string
	versions     map[string][]versionEntry
	seq          uint64
	getCalls     int
	getByKey     map[string]int
	putCalls     int
	putRecords   []PutRecord
	versionCalls int
	rotateCalls  int
	watchers     map[string]map[uint64]chan secret.Event
	nextWatchID  uint64
	notifyOnPut  bool

	listCalls   int
	deleteCalls int
	policy      secret.RetentionPolicy

	getErr     error
	putErr     error
	versionErr error
	rotateErr  error
	listErr    error
	deleteErr  error
}

// NewFakeAdaptor constructs an empty in-memory FakeAdaptor with the given registry name.
func NewFakeAdaptor(name string) *FakeAdaptor {
	if name == "" {
		name = "fake"
	}
	return &FakeAdaptor{
		name:        name,
		versions:    make(map[string][]versionEntry),
		getByKey:    make(map[string]int),
		watchers:    make(map[string]map[uint64]chan secret.Event),
		notifyOnPut: true,
	}
}

// Name implements secret.Adaptor.
func (f *FakeAdaptor) Name() string {
	return f.name
}

// SetNotifyOnPut controls whether Put emits metadata-only EventNotify events
// to active Watch subscribers (enabled by default).
func (f *FakeAdaptor) SetNotifyOnPut(enabled bool) {
	f.mu.Lock()
	f.notifyOnPut = enabled
	f.mu.Unlock()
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

// SetVersionError injects an error returned by subsequent Version calls (nil clears).
func (f *FakeAdaptor) SetVersionError(err error) {
	f.mu.Lock()
	f.versionErr = err
	f.mu.Unlock()
}

// SetRotateError injects an error returned by subsequent Rotate calls (nil clears).
func (f *FakeAdaptor) SetRotateError(err error) {
	f.mu.Lock()
	f.rotateErr = err
	f.mu.Unlock()
}

// SetListVersionsError injects an error returned by subsequent ListVersions
// calls (nil clears).
func (f *FakeAdaptor) SetListVersionsError(err error) {
	f.mu.Lock()
	f.listErr = err
	f.mu.Unlock()
}

// SetDeleteVersionError injects an error returned by subsequent DeleteVersion
// calls (nil clears).
func (f *FakeAdaptor) SetDeleteVersionError(err error) {
	f.mu.Lock()
	f.deleteErr = err
	f.mu.Unlock()
}

// SetRetentionPolicy configures the module-declared RetentionPolicy returned
// by RetentionPolicy. Zero policy (the default) disables Hub pruning.
func (f *FakeAdaptor) SetRetentionPolicy(policy secret.RetentionPolicy) {
	f.mu.Lock()
	f.policy = policy
	f.mu.Unlock()
}

// Seed stores payload under key with an explicit or auto-generated version string
// without incrementing Put call metrics. Returns the assigned version string.
func (f *FakeAdaptor) Seed(key, version string, payload []byte) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	if version == "" {
		f.seq++
		version = "v" + strconv.FormatUint(f.seq, 10)
	}
	f.versions[key] = append(f.versions[key], versionEntry{
		version:   version,
		createdAt: time.Now().UTC(),
		payload:   bytes.Clone(payload),
	})
	return version
}

// EmitEvent broadcasts a metadata-only secret.Event to all active Watch
// subscribers registered for ev.Ref.Key. Sends happen under f.mu so they
// can never race a stop()-close of a watcher channel.
func (f *FakeAdaptor) EmitEvent(ev secret.Event) {
	f.mu.Lock()
	subs := f.snapshotWatchersLocked(ev.Ref.Key)
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
	f.mu.Unlock()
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
		return nil, fmt.Errorf("%w: key %q", ErrSecretNotFound, ref.Key)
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

// Put implements secret.Writer, reading the sealed payload from value via
// scoped Reveal and appending a new version to the in-memory store.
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
	f.putCalls++
	if f.putErr != nil {
		f.mu.Unlock()
		return fmt.Errorf("%w: %w", f.putErr, ErrSimulatedFailure)
	}

	var oldVer string
	if existing := f.versions[ref.Key]; len(existing) > 0 {
		oldVer = existing[len(existing)-1].version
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

	var subs []chan secret.Event
	if f.notifyOnPut {
		subs = f.snapshotWatchersLocked(ref.Key)
	}

	if len(subs) > 0 {
		ev := secret.Event{
			Ref: secret.Ref{
				Adaptor: f.name,
				Key:     ref.Key,
				Version: ver,
			},
			OldVersion: oldVer,
			NewVersion: ver,
			Reason:     secret.EventNotify,
		}
		// Send while holding f.mu: stop() closes channels under the same
		// lock, so a send can never race a close (send on closed channel).
		for _, ch := range subs {
			select {
			case ch <- ev:
			default:
			}
		}
	}
	f.mu.Unlock()
	return nil
}

// Version implements secret.Versioner, returning the latest version identifier
// stored for ref.Key.
func (f *FakeAdaptor) Version(ctx context.Context, ref secret.Ref) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.versionCalls++
	if f.versionErr != nil {
		return "", fmt.Errorf("%w: %w", f.versionErr, ErrSimulatedFailure)
	}

	entries := f.versions[ref.Key]
	if len(entries) == 0 {
		return "", fmt.Errorf("%w: key %q", ErrSecretNotFound, ref.Key)
	}
	return entries[len(entries)-1].version, nil
}

// Watch implements secret.Watcher, streaming metadata-only rotation events for
// ref.Key until stop is called or ctx is cancelled.
func (f *FakeAdaptor) Watch(ctx context.Context, ref secret.Ref) (events <-chan secret.Event, stop func() error, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}

	ch := make(chan secret.Event, 16)

	f.mu.Lock()
	f.nextWatchID++
	id := f.nextWatchID
	if f.watchers[ref.Key] == nil {
		f.watchers[ref.Key] = make(map[uint64]chan secret.Event)
	}
	f.watchers[ref.Key][id] = ch
	f.mu.Unlock()

	var once sync.Once
	stopFn := func() error {
		once.Do(func() {
			f.mu.Lock()
			if keySubs, ok := f.watchers[ref.Key]; ok {
				delete(keySubs, id)
				if len(keySubs) == 0 {
					delete(f.watchers, ref.Key)
				}
			}
			f.mu.Unlock()
			close(ch)
		})
		return nil
	}

	if ctx != nil {
		go func() {
			<-ctx.Done()
			_ = stopFn()
		}()
	}

	return ch, stopFn, nil
}

// Rotate implements secret.Rotator, simulating backend-managed secret rotation
// by generating a fresh opaque version and notifying active watchers.
func (f *FakeAdaptor) Rotate(ctx context.Context, ref secret.Ref) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}

	var rnd [24]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("adaptortest: rand rotate: %w", err)
	}
	opaque := []byte(base64.RawURLEncoding.EncodeToString(rnd[:]))

	f.mu.Lock()
	f.rotateCalls++
	if f.rotateErr != nil {
		f.mu.Unlock()
		return "", fmt.Errorf("%w: %w", f.rotateErr, ErrSimulatedFailure)
	}

	var oldVer string
	if existing := f.versions[ref.Key]; len(existing) > 0 {
		oldVer = existing[len(existing)-1].version
	}
	f.seq++
	newVer := "v" + strconv.FormatUint(f.seq, 10)
	f.versions[ref.Key] = append(f.versions[ref.Key], versionEntry{
		version:   newVer,
		createdAt: time.Now().UTC(),
		payload:   opaque,
	})
	subs := f.snapshotWatchersLocked(ref.Key)

	if len(subs) > 0 {
		ev := secret.Event{
			Ref: secret.Ref{
				Adaptor: f.name,
				Key:     ref.Key,
				Version: newVer,
			},
			OldVersion: oldVer,
			NewVersion: newVer,
			Reason:     secret.EventNotify,
		}
		// Send while holding f.mu so a send can never race a stop()-close.
		for _, ch := range subs {
			select {
			case ch <- ev:
			default:
			}
		}
	}
	f.mu.Unlock()
	return newVer, nil
}

// RetentionPolicy implements secret.Pruner, returning the policy this module
// adaptor declares for Hub-enforced version retention.
func (f *FakeAdaptor) RetentionPolicy() secret.RetentionPolicy {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.policy
}

// ListVersions implements secret.Pruner, reporting the stored versions for
// ref.Key oldest first and newest last, with the recorded creation time. An
// absent key returns an error and a nil slice.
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
		return nil, fmt.Errorf("%w: key %q", ErrSecretNotFound, ref.Key)
	}
	out := make([]secret.VersionInfo, 0, len(entries))
	for _, e := range entries {
		out = append(out, secret.VersionInfo{ID: e.version, CreatedAt: e.createdAt})
	}
	return out, nil
}

// DeleteVersion implements secret.Pruner, removing one stored version.
// Deleting an absent version fails without side effects.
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

func (f *FakeAdaptor) snapshotWatchersLocked(key string) []chan secret.Event {
	keySubs := f.watchers[key]
	if len(keySubs) == 0 {
		return nil
	}
	out := make([]chan secret.Event, 0, len(keySubs))
	for _, ch := range keySubs {
		out = append(out, ch)
	}
	return out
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

// VersionCalls returns total Version invocations.
func (f *FakeAdaptor) VersionCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.versionCalls
}

// RotateCalls returns total Rotate invocations.
func (f *FakeAdaptor) RotateCalls() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.rotateCalls
}

// PutRecords returns defensive copies of all recorded Put calls.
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

// PutPayloads returns all raw payloads written via Put for key (or all keys when empty).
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

// AllPutPayloadsAreEnvelopes reports whether at least one Put occurred for key
// (or globally when key == "") and every recorded Put payload begins with "spa1|".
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

// ReadOnlyAdaptor wraps any secret.Adaptor and exposes strictly the 2 required
// read-only methods (Name and Get), hiding optional capabilities from type
// assertions during capability-detection tests.
type ReadOnlyAdaptor struct {
	inner secret.Adaptor
}

// NewReadOnlyAdaptor returns a minimal 2-method read-only adaptor wrapper.
func NewReadOnlyAdaptor(inner secret.Adaptor) *ReadOnlyAdaptor {
	return &ReadOnlyAdaptor{inner: inner}
}

// Name implements secret.Adaptor.
func (r *ReadOnlyAdaptor) Name() string { return r.inner.Name() }

// Get implements secret.Adaptor.
func (r *ReadOnlyAdaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	return r.inner.Get(ctx, ref)
}

// FakeOpAdaptor is a test module adaptor implementing secret.OpAdaptor.
// By default it computes a hex-encoded HMAC-SHA256 tag over input using the
// locked secret key, returning a finished result without exposing plaintext.
type FakeOpAdaptor struct {
	name            string
	fn              func(ctx context.Context, plain []byte, in []byte) ([]byte, error)
	RecordPlaintext bool

	mu            sync.Mutex
	runCalls      int
	lastInput     []byte
	lastPlaintext []byte
}

// NewFakeOpAdaptor constructs a FakeOpAdaptor. When fn is nil, a default
// HMAC-SHA256(plain, in) operation is used.
func NewFakeOpAdaptor(name string, fn func(ctx context.Context, plain []byte, in []byte) ([]byte, error)) *FakeOpAdaptor {
	if name == "" {
		name = "fake-hmac"
	}
	return &FakeOpAdaptor{
		name: name,
		fn:   fn,
	}
}

// Name implements secret.OpAdaptor.
func (o *FakeOpAdaptor) Name() string {
	return o.name
}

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
