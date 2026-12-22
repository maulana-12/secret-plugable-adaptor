package secret

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// capabilitySet holds the optional vault adaptor capabilities detected
// once at registration time via type assertion.
type capabilitySet struct {
	versionStore VersionStore
}

// opEntry holds a registered module adaptor and its validated immutable
// declarations captured once at RegisterOp.
type opEntry struct {
	name      string
	op        OpAdaptor
	ref       Ref
	spec      SecretSpec
	lifecycle LifecyclePolicy
}

// moduleRefKey uniquely identifies a module's owned Ref for uniqueness
// enforcement (empty adaptor resolved against the default when available).
func moduleRefKey(adaptor, key string) string {
	return adaptor + "\x00" + key
}

// registry is the single, thread-safe adaptor registry of the Hub. It
// enforces unique names for both roles (vault and module), enforces
// exclusive Ref ownership per module adaptor, and keeps the default
// vault adaptor used when Ref.Adaptor is empty.
type registry struct {
	mu          sync.RWMutex
	adaptors    map[string]Adaptor
	ops         map[string]opEntry
	opByRef     map[string]string
	capsets     map[string]capabilitySet
	defaultName string
}

func newRegistry() *registry {
	return &registry{
		adaptors: make(map[string]Adaptor),
		ops:      make(map[string]opEntry),
		opByRef:  make(map[string]string),
		capsets:  make(map[string]capabilitySet),
	}
}

// register stores a vault adaptor and detects its optional capabilities
// exactly once. Duplicate names are rejected.
func (r *registry) register(a Adaptor) error {
	if a == nil {
		return fmt.Errorf("secret: nil adaptor")
	}
	name := strings.TrimSpace(a.Name())
	if name == "" {
		return fmt.Errorf("secret: adaptor name must be non-empty")
	}
	caps := detectCapabilities(a)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adaptors[name]; exists {
		return ErrDuplicateAdaptor
	}
	r.adaptors[name] = a
	r.capsets[name] = caps
	return nil
}

// registerOp validates and stores a module adaptor along with its
// exclusive Ref, mandatory SecretSpec, and mandatory LifecyclePolicy.
// Duplicate names and duplicate Refs across modules fail closed.
func (r *registry) registerOp(o OpAdaptor) (opEntry, error) {
	if o == nil {
		return opEntry{}, fmt.Errorf("secret: nil op adaptor")
	}
	name := strings.TrimSpace(o.Name())
	if name == "" {
		return opEntry{}, fmt.Errorf("secret: op name must be non-empty")
	}
	rawRef := o.Ref()
	canonKey, err := envelope.CanonicalKey(rawRef.Key)
	if err != nil {
		return opEntry{}, fmt.Errorf("secret: op %q ref: %w", name, err)
	}
	spec := o.SecretSpec()
	if spec.isZero() {
		return opEntry{}, fmt.Errorf("secret: op %q secret spec: %w: declaration is required", name, ErrInvalidSecretSpec)
	}
	if err := validateSecretSpec(spec); err != nil {
		return opEntry{}, fmt.Errorf("secret: op %q secret spec: %w", name, err)
	}
	lifecycle := o.Lifecycle()
	if err := validateLifecyclePolicy(lifecycle); err != nil {
		return opEntry{}, fmt.Errorf("secret: op %q lifecycle: %w", name, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.ops[name]; exists {
		return opEntry{}, ErrDuplicateOp
	}
	effAdaptor := strings.TrimSpace(rawRef.Adaptor)
	ref := Ref{
		Adaptor: effAdaptor,
		Key:     canonKey,
		Version: rawRef.Version,
	}
	rk := moduleRefKey(effAdaptor, canonKey)
	if existing, dup := r.opByRef[rk]; dup {
		return opEntry{}, fmt.Errorf("%w: ref %q already owned by %q", ErrDuplicateModuleRef, canonKey, existing)
	}
	// Also reject collision between explicit default adaptor name and empty adaptor.
	if r.defaultName != "" {
		altAdaptor := r.defaultName
		if effAdaptor == r.defaultName {
			altAdaptor = ""
		} else if effAdaptor != "" {
			altAdaptor = "\x01" // no cross-match
		}
		if altAdaptor != "\x01" {
			if existing, dup := r.opByRef[moduleRefKey(altAdaptor, canonKey)]; dup {
				return opEntry{}, fmt.Errorf("%w: ref %q already owned by %q", ErrDuplicateModuleRef, canonKey, existing)
			}
		}
	}

	entry := opEntry{
		name:      name,
		op:        o,
		ref:       ref,
		spec:      spec,
		lifecycle: lifecycle,
	}
	r.ops[name] = entry
	r.opByRef[rk] = name
	return entry, nil
}

// setDefault marks a registered adaptor as the default used when
// Ref.Adaptor is empty. Unknown names are rejected, and any collision
// between existing empty-adaptor and name-qualified module Refs fails
// closed with ErrDuplicateModuleRef without mutating defaultName.
func (r *registry) setDefault(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.adaptors[name]; !ok {
		return ErrAdaptorNotFound
	}
	for rk, emptyOwner := range r.opByRef {
		adaptorPart, keyPart, ok := strings.Cut(rk, "\x00")
		if !ok || adaptorPart != "" {
			continue
		}
		if namedOwner, dup := r.opByRef[moduleRefKey(name, keyPart)]; dup && namedOwner != emptyOwner {
			return fmt.Errorf("%w: setting default %q collides on ref %q (%q vs %q)", ErrDuplicateModuleRef, name, keyPart, emptyOwner, namedOwner)
		}
	}
	r.defaultName = name
	return nil
}

// Default reports the configured default adaptor name, empty when none.
func (r *registry) Default() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.defaultName
}

// resolve maps a Ref onto a registered adaptor: an empty Ref.Adaptor
// falls back to the default, failing with ErrNoDefaultAdaptor when none
// was configured and with ErrAdaptorNotFound for unknown names.
func (r *registry) resolve(ref Ref) (Adaptor, error) {
	name := ref.Adaptor
	if name == "" {
		name = r.Default()
		if name == "" {
			return nil, ErrNoDefaultAdaptor
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adaptors[name]
	if !ok {
		return nil, ErrAdaptorNotFound
	}
	return a, nil
}

// resolveOp looks up a registered module adaptor entry by name.
func (r *registry) resolveOp(name string) (opEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.ops[name]
	if !ok {
		return opEntry{}, fmt.Errorf("%w: %q", ErrOpNotFound, name)
	}
	return entry, nil
}

// resolveOpByRef finds the module adaptor owning ref (matching explicit
// adaptor, or default/empty adaptor equivalence).
func (r *registry) resolveOpByRef(ref Ref) (opEntry, bool) {
	canonKey, err := envelope.CanonicalKey(ref.Key)
	if err != nil {
		return opEntry{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if name, ok := r.opByRef[moduleRefKey(ref.Adaptor, canonKey)]; ok {
		return r.ops[name], true
	}
	if ref.Adaptor == "" && r.defaultName != "" {
		if name, ok := r.opByRef[moduleRefKey(r.defaultName, canonKey)]; ok {
			return r.ops[name], true
		}
	} else if ref.Adaptor == r.defaultName && r.defaultName != "" {
		if name, ok := r.opByRef[moduleRefKey("", canonKey)]; ok {
			return r.ops[name], true
		}
	}
	return opEntry{}, false
}

// listOps returns a deterministic (name-sorted) snapshot of all registered
// module entries.
func (r *registry) listOps() []opEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.ops))
	for name := range r.ops {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]opEntry, 0, len(names))
	for _, name := range names {
		out = append(out, r.ops[name])
	}
	return out
}

// capabilitiesFor returns the capability set detected for a registered
// adaptor.
func (r *registry) capabilitiesFor(name string) (capabilitySet, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cs, ok := r.capsets[name]
	return cs, ok
}

// detectCapabilities performs one-time type-assertion based capability
// detection.
func detectCapabilities(a Adaptor) capabilitySet {
	var cs capabilitySet
	if vs, ok := a.(VersionStore); ok {
		cs.versionStore = vs
	}
	return cs
}
