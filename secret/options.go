package secret

import (
	"fmt"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// DefaultSubscriberTimeout bounds each subscriber invocation.
const DefaultSubscriberTimeout = 2 * time.Second

// hubConfig is the immutable Hub configuration assembled from Options.
type hubConfig struct {
	cacheMaxEntries int
	cacheTTL        time.Duration
	keyProvider     KeyProvider
	maxPayload      int
	subTimeout      time.Duration
	plaintextRefs   map[string]struct{}
	auditLogger     AuditLogger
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

// plaintextRefKey canonicalizes a plaintext-policy match key. An empty
// adaptor matches the default adaptor as well.
func plaintextRefKey(adaptor, key string) string {
	return adaptor + "\x00" + key
}
