package secret

import (
	"fmt"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// DefaultSubscriberTimeout bounds each subscriber invocation.
const DefaultSubscriberTimeout = 2 * time.Second

// validateLifecyclePolicy checks a module adaptor's mandatory
// LifecyclePolicy at RegisterOp time (fail-closed).
func validateLifecyclePolicy(p LifecyclePolicy) error {
	if p.MaxKeep < 1 {
		return fmt.Errorf("%w: MaxKeep must be >= 1, got %d", ErrInvalidLifecyclePolicy, p.MaxKeep)
	}
	if p.TTL < 0 {
		return fmt.Errorf("%w: TTL must be >= 0, got %v", ErrInvalidLifecyclePolicy, p.TTL)
	}
	if p.GraceTTL < 0 {
		return fmt.Errorf("%w: GraceTTL must be >= 0, got %v", ErrInvalidLifecyclePolicy, p.GraceTTL)
	}
	if p.MaxKeep > 1 && p.GraceTTL == 0 {
		return fmt.Errorf("%w: GraceTTL must be > 0 when MaxKeep > 1 (MaxKeep=%d)", ErrInvalidLifecyclePolicy, p.MaxKeep)
	}
	return nil
}

type hubConfig struct {
	cacheMaxEntries int
	cacheTTL        time.Duration
	keyProvider     KeyProvider
	maxPayload      int
	subTimeout      time.Duration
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
// caching entirely and ttl == 0 disables expiry (entries live until LRU
// eviction or invalidation). A negative ttl fails closed instead of
// silently degrading into an expiry-less cache. Defaults: 1024 entries,
// 5 minute TTL.
func WithCache(maxEntries int, ttl time.Duration) Option {
	return func(c *hubConfig) error {
		if ttl < 0 {
			return fmt.Errorf("secret: cache ttl must be >= 0, got %v", ttl)
		}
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

// WithPruneInterval starts the Hub-owned background prune loop: every
// interval the Hub retires stale versions for the refs it has seen,
// evaluating each module adaptor's declared LifecyclePolicy against the
// vault's VersionStore. Adaptors without VersionStore are skipped during
// best-effort background passes. Close stops the loop. hub.Prune remains
// the manual catch-up entry point.
func WithPruneInterval(d time.Duration) Option {
	return func(c *hubConfig) error {
		if d <= 0 {
			return fmt.Errorf("secret: prune interval must be positive, got %v", d)
		}
		c.pruneInterval = d
		return nil
	}
}
