package secret

import (
	"fmt"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// DefaultSubscriberTimeout bounds each subscriber invocation.
const DefaultSubscriberTimeout = 2 * time.Second

// RetentionPolicy is the version retention policy declared by each module
// adaptor that implements Pruner. The adaptor declares the policy; the Hub
// owns evaluation and deletion via Pruner.ListVersions/DeleteVersion. At
// least one constraint must be active for deletion to happen; both together
// compose with OR semantics: a version is retired when it falls outside the
// newest KeepVersions window OR when it is older than MaxAge. The newest
// (latest) version is always protected: it is never retired for age reasons,
// even when the whole key is older than MaxAge. MaxAge requires the backend
// to report CreatedAt; versions with unknown age are never deleted for age
// reasons (fail-safe). A zero policy disables pruning.
type RetentionPolicy struct {
	// KeepVersions is the count window: the newest N versions survive a
	// prune (the newest version is always protected regardless).
	KeepVersions int
	// MaxAge is the version TTL: versions older than this are retired
	// even when they sit inside the KeepVersions window, except the newest
	// (latest) version, which is never retired for age reasons.
	MaxAge time.Duration
}

// active reports whether the policy would ever delete anything.
func (p RetentionPolicy) active() bool {
	return p.KeepVersions > 0 || p.MaxAge > 0
}

// validateRetentionPolicy rejects negative bounds declared by a module
// adaptor; zero fields mean "unbounded/disabled".
func validateRetentionPolicy(p RetentionPolicy) error {
	if p.KeepVersions < 0 {
		return fmt.Errorf("KeepVersions must be >= 0, got %d", p.KeepVersions)
	}
	if p.MaxAge < 0 {
		return fmt.Errorf("MaxAge must be >= 0, got %v", p.MaxAge)
	}
	return nil
}

type hubConfig struct {
	cacheMaxEntries int
	cacheTTL        time.Duration
	keyProvider     KeyProvider
	maxPayload      int
	subTimeout      time.Duration
	plaintextRefs   map[string]struct{}
	auditLogger     AuditLogger
	// pruneInterval>0 starts the Hub-owned background prune loop.
	pruneInterval time.Duration
}

func defaultHubConfig() hubConfig {
	return hubConfig{
		cacheMaxEntries: DefaultCacheMaxEntries,
		cacheTTL:        DefaultCacheTTL,
		maxPayload:      envelope.DefaultMaxPayloadSize,
		subTimeout:      DefaultSubscriberTimeout,
	}
}

// Option configures the Hub at construction time. Options are applied
// once in New; the resulting config is immutable afterwards.
type Option func(*hubConfig) error

func applyHubOptions(opts []Option) (hubConfig, error) {
	cfg := defaultHubConfig()
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return hubConfig{}, err
		}
	}
	return cfg, nil
}

// WithCache sets the ciphertext cache bounds; maxEntries <= 0 disables
// caching entirely. Defaults: 1024 entries, 5 minute TTL.
func WithCache(maxEntries int, ttl time.Duration) Option {
	return func(c *hubConfig) error {
		c.cacheMaxEntries = maxEntries
		c.cacheTTL = ttl
		return nil
	}
}

// WithKeyProvider injects the integrator-owned envelope key source. The
// Hub never reads environment variables; keys come exclusively from the
// provider.
func WithKeyProvider(p KeyProvider) Option {
	return func(c *hubConfig) error {
		if p == nil {
			return fmt.Errorf("secret: nil key provider")
		}
		if p.KeyID() == "" {
			return fmt.Errorf("%w: provider reports an empty key id", ErrInvalidKeyProvider)
		}
		c.keyProvider = p
		return nil
	}
}

// WithMaxPayloadSize caps envelope payload bytes (default 1 MiB).
func WithMaxPayloadSize(maxBytes int) Option {
	return func(c *hubConfig) error {
		if maxBytes <= 0 {
			return fmt.Errorf("secret: max payload size must be positive, got %d", maxBytes)
		}
		c.maxPayload = maxBytes
		return nil
	}
}

// WithSubscriberTimeout bounds each subscriber call (default 2s) so one
// slow subscriber cannot stall the event fan-out.
func WithSubscriberTimeout(d time.Duration) Option {
	return func(c *hubConfig) error {
		if d <= 0 {
			return fmt.Errorf("secret: subscriber timeout must be positive, got %d", d)
		}
		c.subTimeout = d
		return nil
	}
}

// WithPlaintextRefs is the explicit break-glass escape hatch: the listed
// refs are stored and served un-enveloped so legacy readers can consume
// them directly. This must come from explicit configuration, never from
// the environment.
func WithPlaintextRefs(refs ...Ref) Option {
	return func(c *hubConfig) error {
		c.plaintextRefs = make(map[string]struct{}, len(refs))
		for _, ref := range refs {
			if ref.Key == "" {
				return fmt.Errorf("secret: plaintext policy ref requires a key")
			}
			c.plaintextRefs[plaintextRefKey(ref.Adaptor, ref.Key)] = struct{}{}
		}
		return nil
	}
}

// WithPruneInterval starts the Hub-owned background prune loop: every
// interval the Hub retires stale versions for the refs it has seen, using
// the RetentionPolicy each target module adaptor declares via Pruner.
// Adaptors without Pruner, or whose declared policy is inactive, are skipped.
// Because module adaptors register after New, the loop accepts an interval
// without a policy and is a no-op until a Pruner with an active policy is
// registered. The loop only touches refs the Hub observed through reads,
// writes, and Prune, so externally seeded keys enter its scope after their
// first Hub call. Close stops the loop. Multiple Hub replicas may run it
// concurrently: deletion is idempotent, duplicate work is harmless.
// hub.Prune remains the manual catch-up entry point.
func WithPruneInterval(d time.Duration) Option {
	return func(c *hubConfig) error {
		if d <= 0 {
			return fmt.Errorf("secret: prune interval must be positive, got %v", d)
		}
		c.pruneInterval = d
		return nil
	}
}

// plaintextRefKey canonicalizes a plaintext-policy match key. An empty
// adaptor matches the default adaptor as well.
func plaintextRefKey(adaptor, key string) string {
	return adaptor + "\x00" + key
}
