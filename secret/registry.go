package secret

import (
	"fmt"
	"sync"
)

// capabilitySet holds the optional adaptor capabilities detected once at
// registration time via type assertion. Adding a capability to an
// adaptor never changes the core: one interface, one assertion.
type capabilitySet struct {
	watcher   Watcher
	versioner Versioner
	writer    Writer
	rotator   Rotator
	pruner    Pruner
	retention RetentionPolicy
	crypto    CryptoAdaptor
}

// registry is the single, thread-safe adaptor registry of the Hub. It
// enforces unique names for both roles (vault and module) and keeps the
// default adaptor used when Ref.Adaptor is empty.
type registry struct {
	mu          sync.RWMutex
	adaptors    map[string]Adaptor
	ops         map[string]OpAdaptor
	opSpecs     map[string]SecretSpec
	capsets     map[string]capabilitySet
	defaultName string
}

func newRegistry() *registry {
	return &registry{
		adaptors: make(map[string]Adaptor),
		ops:      make(map[string]OpAdaptor),
		opSpecs:  make(map[string]SecretSpec),
		capsets:  make(map[string]capabilitySet),
	}
}

// register stores a vault adaptor and detects its optional capabilities
// exactly once. Duplicate names are rejected, as are invalid RetentionPolicy
// declarations from Pruner-capable adaptors.
func (r *registry) register(a Adaptor) error {
	name := a.Name()
	caps := detectCapabilities(a)
	if caps.pruner != nil {
		if err := validateRetentionPolicy(caps.retention); err != nil {
			return fmt.Errorf("secret: adaptor %q retention policy: %w", name, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adaptors[name]; exists {
		return ErrDuplicateAdaptor
	}
	r.adaptors[name] = a
	r.capsets[name] = caps
	return nil
}

// registerOp stores an operation adaptor and, when it implements
// SecretSpecProvider, captures and validates its declared SecretSpec once.
// Duplicate names are rejected.
func (r *registry) registerOp(o OpAdaptor) error {
	name := o.Name()
	var spec SecretSpec
	if p, ok := o.(SecretSpecProvider); ok {
		spec = p.SecretSpec()
		if err := validateSecretSpec(spec); err != nil {
			return fmt.Errorf("secret: op %q secret spec: %w", name, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.ops[name]; exists {
		return ErrDuplicateOp
	}
	r.ops[name] = o
	r.opSpecs[name] = spec
	return nil
}

// opSecretSpec returns the SecretSpec declared by a registered operation
// adaptor (zero when it does not implement SecretSpecProvider). Unknown names
// fail closed with ErrOpNotFound, wrapped with the offending name so callers
// of multi-op APIs (RotateForOps) can tell which entry was unknown.
func (r *registry) opSecretSpec(name string) (SecretSpec, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, ok := r.ops[name]; !ok {
		return SecretSpec{}, fmt.Errorf("%w: %q", ErrOpNotFound, name)
	}
	return r.opSpecs[name], nil
}

// setDefault marks a registered adaptor as the default used when
// Ref.Adaptor is empty. Unknown names are rejected.
func (r *registry) setDefault(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.adaptors[name]; !ok {
		return ErrAdaptorNotFound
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

// resolveOp looks up an operation adaptor by registry name.
func (r *registry) resolveOp(name string) (OpAdaptor, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.ops[name]
	if !ok {
		return nil, ErrOpNotFound
	}
	return o, nil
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
// detection. No adaptor is forced to implement every capability.
func detectCapabilities(a Adaptor) capabilitySet {
	var cs capabilitySet
	if w, ok := a.(Watcher); ok {
		cs.watcher = w
	}
	if v, ok := a.(Versioner); ok {
		cs.versioner = v
	}
	if w, ok := a.(Writer); ok {
		cs.writer = w
	}
	if ro, ok := a.(Rotator); ok {
		cs.rotator = ro
	}
	if p, ok := a.(Pruner); ok {
		cs.pruner = p
		cs.retention = p.RetentionPolicy()
	}
	if c, ok := a.(CryptoAdaptor); ok {
		cs.crypto = c
	}
	return cs
}
