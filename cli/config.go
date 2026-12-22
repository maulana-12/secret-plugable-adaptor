package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// Default configuration values for the CLI kit.
const (
	DefaultPollInterval       = 5 * time.Minute
	DefaultRotateLength       = 32
	DefaultRotateFormat       = "base64url"
	DefaultTransitionDuration = 24 * time.Hour
)

// Sentinel errors returned by CLI config parsing and validation.
var (
	ErrEmptyConfig            = errors.New("cli: empty configuration")
	ErrInvalidConfig          = errors.New("cli: invalid configuration")
	ErrDefaultAdaptorNotFound = errors.New("cli: default adaptor not found in adaptors map")
	ErrMissingAdaptorType     = errors.New("cli: adaptor entry missing required type")
	ErrUnknownAdaptorRef      = errors.New("cli: reference to undefined adaptor")
	ErrInvalidTransition      = errors.New("cli: invalid transition policy")
	ErrInvalidRotateConfig    = errors.New("cli: invalid rotate configuration")
	ErrInvalidPlaintextRef    = errors.New("cli: invalid plaintext_refs entry")
	ErrInvalidRef             = errors.New("cli: invalid secret reference")
)

// Duration wraps time.Duration with human-readable JSON string encoding/decoding (e.g. "5m", "24h").
type Duration time.Duration

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// String formats the duration using time.Duration.String.
func (d Duration) String() string { return time.Duration(d).String() }

// MarshalJSON encodes Duration as a JSON string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON decodes a JSON duration string (e.g. "5m") into Duration.
func (d *Duration) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return fmt.Errorf("%w: duration must be a JSON string", ErrInvalidConfig)
	}
	var raw string
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("%w: decode duration: %w", ErrInvalidConfig, err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w: parse duration %q: %w", ErrInvalidConfig, raw, err)
	}
	*d = Duration(parsed)
	return nil
}

// TransitionRule configures envelope key rotation transition behavior.
// In JSON, it accepts string shorthand ("immediate", "duration 24h", "24h")
// or an object ({"mode":"immediate"} or {"mode":"duration","duration":"24h"}).
type TransitionRule struct {
	Mode     secret.TransitionMode `json:"mode"`
	Duration Duration              `json:"duration,omitempty"`
}

// DefaultTransitionRule returns the default global transition policy (duration 24h).
func DefaultTransitionRule() TransitionRule {
	return TransitionRule{
		Mode:     secret.TransitionDuration,
		Duration: Duration(DefaultTransitionDuration),
	}
}

// Policy converts the parsed config rule into secret.TransitionPolicy.
func (r TransitionRule) Policy() secret.TransitionPolicy {
	if r.IsZero() {
		return DefaultTransitionRule().Policy()
	}
	return secret.TransitionPolicy{
		Mode:     r.Mode,
		Duration: r.Duration.Std(),
	}
}

// IsZero reports whether the rule is unset.
func (r TransitionRule) IsZero() bool { return r.Mode == "" && r.Duration == 0 }

// Validate checks that the transition rule is well-formed.
func (r TransitionRule) Validate() error {
	switch r.Mode {
	case secret.TransitionImmediate:
		if r.Duration != 0 {
			return fmt.Errorf("%w: immediate mode forbids duration (%s)", ErrInvalidTransition, r.Duration)
		}
		return nil
	case secret.TransitionDuration:
		if r.Duration <= 0 {
			return fmt.Errorf("%w: duration mode requires duration > 0, got %s", ErrInvalidTransition, r.Duration)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported mode %q", ErrInvalidTransition, r.Mode)
	}
}

// UnmarshalJSON parses a TransitionRule from either string shorthand or JSON object.
func (r *TransitionRule) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: transition rule cannot be null", ErrInvalidTransition)
	}
	switch trimmed[0] {
	case '"':
		var spec string
		if err := json.Unmarshal(trimmed, &spec); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidTransition, err)
		}
		parsed, err := parseTransitionString(spec)
		if err != nil {
			return err
		}
		*r = parsed
		return nil
	case '{':
		type ruleAlias struct {
			Mode     secret.TransitionMode `json:"mode"`
			Duration Duration              `json:"duration,omitempty"`
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		var obj ruleAlias
		if err := dec.Decode(&obj); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidTransition, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return fmt.Errorf("%w: trailing JSON data in transition rule", ErrInvalidTransition)
		}
		rule := TransitionRule{
			Mode:     secret.TransitionMode(strings.TrimSpace(string(obj.Mode))),
			Duration: obj.Duration,
		}
		if err := rule.Validate(); err != nil {
			return err
		}
		*r = rule
		return nil
	default:
		return fmt.Errorf("%w: transition rule must be string or object", ErrInvalidTransition)
	}
}

func parseTransitionString(spec string) (TransitionRule, error) {
	fields := strings.Fields(strings.TrimSpace(spec))
	switch {
	case len(fields) == 1 && fields[0] == string(secret.TransitionImmediate):
		return TransitionRule{Mode: secret.TransitionImmediate}, nil
	case len(fields) == 1:
		d, err := time.ParseDuration(fields[0])
		if err != nil {
			return TransitionRule{}, fmt.Errorf("%w: invalid transition spec %q", ErrInvalidTransition, spec)
		}
		rule := TransitionRule{Mode: secret.TransitionDuration, Duration: Duration(d)}
		return rule, rule.Validate()
	case len(fields) == 2 && fields[0] == string(secret.TransitionDuration):
		d, err := time.ParseDuration(fields[1])
		if err != nil {
			return TransitionRule{}, fmt.Errorf("%w: invalid transition duration %q", ErrInvalidTransition, fields[1])
		}
		rule := TransitionRule{Mode: secret.TransitionDuration, Duration: Duration(d)}
		return rule, rule.Validate()
	default:
		return TransitionRule{}, fmt.Errorf("%w: invalid transition spec %q", ErrInvalidTransition, spec)
	}
}

// RotateConfig controls secret generation parameters for push rotation.
type RotateConfig struct {
	Length int    `json:"length,omitempty"`
	Format string `json:"format,omitempty"`
}

func (r *RotateConfig) normalizeAndValidate() error {
	if r.Length < 0 {
		return fmt.Errorf("%w: length must be >= 0, got %d", ErrInvalidRotateConfig, r.Length)
	}
	if r.Length == 0 {
		r.Length = DefaultRotateLength
	}
	r.Format = strings.TrimSpace(r.Format)
	if r.Format == "" {
		r.Format = DefaultRotateFormat
	}
	switch r.Format {
	case "base64url", "hex", "raw":
		return nil
	default:
		return fmt.Errorf("%w: unsupported format %q", ErrInvalidRotateConfig, r.Format)
	}
}

// AdaptorConfig holds a named adaptor entry from JSON config, preserving the raw JSON
// payload so caller-supplied adaptor factories can parse backend-specific options.
type AdaptorConfig struct {
	Name       string          `json:"-"`
	Type       string          `json:"type"`
	Transition *TransitionRule `json:"transition,omitempty"`
	Raw        json.RawMessage `json:"-"`
}

// UnmarshalJSON parses the adaptor's type and optional transition policy while
// retaining the full raw JSON object for caller-supplied adaptor constructors.
func (a *AdaptorConfig) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: adaptor config must be a JSON object", ErrInvalidConfig)
	}
	var header struct {
		Type       string          `json:"type"`
		Transition *TransitionRule `json:"transition,omitempty"`
	}
	if err := json.Unmarshal(trimmed, &header); err != nil {
		return fmt.Errorf("%w: decode adaptor config: %w", ErrInvalidConfig, err)
	}
	header.Type = strings.TrimSpace(header.Type)
	if header.Type == "" {
		return ErrMissingAdaptorType
	}
	if header.Transition != nil {
		if err := header.Transition.Validate(); err != nil {
			return err
		}
	}
	a.Type = header.Type
	a.Transition = header.Transition
	a.Raw = append(json.RawMessage(nil), trimmed...)
	return nil
}

// Config is the stdlib encoding/json configuration model for the optional CLI kit.
// Config loading never reads environment variables (os.Getenv is forbidden).
type Config struct {
	Default            string                    `json:"default,omitempty"`
	PollInterval       Duration                  `json:"poll_interval,omitempty"`
	Rotate             RotateConfig              `json:"rotate,omitempty"`
	Transition         TransitionRule            `json:"transition,omitempty"`
	AdaptorTransitions map[string]TransitionRule `json:"adaptor_transitions,omitempty"`
	RefTransitions     map[string]TransitionRule `json:"ref_transitions,omitempty"`
	PlaintextRefs      []string                  `json:"plaintext_refs,omitempty"`
	MaxLockedBytes     int64                     `json:"max_locked_bytes,omitempty"`
	// BestEffortDarwinOnly enables best-effort locked-memory semantics for
	// darwin testing (mlock/MADV_DONTDUMP not guaranteed). Explicit config
	// only — config loading never reads environment variables. Rejected on
	// non-darwin platforms at apply time.
	BestEffortDarwinOnly bool                     `json:"best_effort_darwin_only,omitempty"`
	CacheTTL             Duration                 `json:"cache_ttl,omitempty"`
	CacheMaxEntries      int                      `json:"cache_max_entries,omitempty"`
	Adaptors             map[string]AdaptorConfig `json:"adaptors,omitempty"`
}

// LoadConfig reads and parses a JSON configuration file from disk without reading os.Getenv.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("%w: config file path is required", ErrInvalidConfig)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("cli: read config %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig parses and validates a JSON configuration byte slice.
func ParseConfig(data []byte) (Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return Config{}, ErrEmptyConfig
	}
	return DecodeConfig(bytes.NewReader(data))
}

// DecodeConfig decodes and validates a JSON configuration from an io.Reader,
// failing closed on unknown fields, trailing data, or invalid policy rules.
func DecodeConfig(r io.Reader) (Config, error) {
	if r == nil {
		return Config{}, ErrEmptyConfig
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, ErrEmptyConfig
		}
		return Config{}, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Config{}, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidConfig)
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c *Config) normalizeAndValidate() error {
	c.Default = strings.TrimSpace(c.Default)
	if c.PollInterval < 0 {
		return fmt.Errorf("%w: poll_interval must be > 0, got %s", ErrInvalidConfig, c.PollInterval)
	}
	if c.PollInterval == 0 {
		c.PollInterval = Duration(DefaultPollInterval)
	}
	if err := c.Rotate.normalizeAndValidate(); err != nil {
		return err
	}
	if c.MaxLockedBytes < 0 {
		return fmt.Errorf("%w: max_locked_bytes must be >= 0, got %d", ErrInvalidConfig, c.MaxLockedBytes)
	}
	if c.CacheTTL < 0 {
		return fmt.Errorf("%w: cache_ttl must be >= 0, got %s", ErrInvalidConfig, c.CacheTTL)
	}
	if c.CacheMaxEntries < 0 {
		return fmt.Errorf("%w: cache_max_entries must be >= 0, got %d", ErrInvalidConfig, c.CacheMaxEntries)
	}
	if c.Transition.IsZero() {
		c.Transition = DefaultTransitionRule()
	} else if err := c.Transition.Validate(); err != nil {
		return err
	}

	if len(c.Adaptors) > 0 {
		names := sortedKeys(c.Adaptors)
		normalized := make(map[string]AdaptorConfig, len(c.Adaptors))
		for _, rawName := range names {
			name := strings.TrimSpace(rawName)
			if name == "" {
				return fmt.Errorf("%w: adaptor name cannot be empty", ErrInvalidConfig)
			}
			if _, dup := normalized[name]; dup {
				return fmt.Errorf("%w: duplicate adaptor name %q", ErrInvalidConfig, name)
			}
			ac := c.Adaptors[rawName]
			if strings.TrimSpace(ac.Type) == "" {
				return fmt.Errorf("%w: adaptor %q", ErrMissingAdaptorType, name)
			}
			ac.Name = name
			normalized[name] = ac
		}
		c.Adaptors = normalized
	}

	if c.Default != "" {
		if _, ok := c.Adaptors[c.Default]; !ok {
			return fmt.Errorf("%w: %q", ErrDefaultAdaptorNotFound, c.Default)
		}
	}
	if err := c.normalizeTransitions(); err != nil {
		return err
	}
	return c.normalizePlaintextRefs()
}

func (c *Config) normalizeTransitions() error {
	merged := make(map[string]TransitionRule, len(c.AdaptorTransitions))
	for _, rawName := range sortedKeys(c.AdaptorTransitions) {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return fmt.Errorf("%w: adaptor_transitions key cannot be empty", ErrInvalidTransition)
		}
		if _, ok := c.Adaptors[name]; !ok {
			return fmt.Errorf("%w: adaptor_transitions references %q", ErrUnknownAdaptorRef, name)
		}
		rule := c.AdaptorTransitions[rawName]
		if err := rule.Validate(); err != nil {
			return err
		}
		merged[name] = rule
	}
	for _, name := range sortedKeys(c.Adaptors) {
		ac := c.Adaptors[name]
		if ac.Transition == nil {
			continue
		}
		if err := ac.Transition.Validate(); err != nil {
			return err
		}
		if _, exists := merged[name]; exists {
			return fmt.Errorf("%w: duplicate transition policy for adaptor %q", ErrInvalidTransition, name)
		}
		merged[name] = *ac.Transition
	}
	if len(merged) > 0 {
		c.AdaptorTransitions = merged
	} else {
		c.AdaptorTransitions = nil
	}

	if len(c.RefTransitions) > 0 {
		normalized := make(map[string]TransitionRule, len(c.RefTransitions))
		for _, rawRef := range sortedKeys(c.RefTransitions) {
			normRef, err := normalizeRefSpec(rawRef)
			if err != nil {
				return fmt.Errorf("%w: ref_transitions %q: %v", ErrInvalidTransition, rawRef, err)
			}
			rule := c.RefTransitions[rawRef]
			if err := rule.Validate(); err != nil {
				return err
			}
			if _, dup := normalized[normRef]; dup {
				return fmt.Errorf("%w: duplicate ref_transitions entry %q", ErrInvalidTransition, normRef)
			}
			normalized[normRef] = rule
		}
		c.RefTransitions = normalized
	}
	return nil
}

func (c *Config) normalizePlaintextRefs() error {
	if len(c.PlaintextRefs) == 0 {
		c.PlaintextRefs = nil
		return nil
	}
	seen := make(map[string]struct{}, len(c.PlaintextRefs))
	normalized := make([]string, 0, len(c.PlaintextRefs))
	for _, raw := range c.PlaintextRefs {
		norm, err := normalizeRefSpec(raw)
		if err != nil {
			return fmt.Errorf("%w: %q: %v", ErrInvalidPlaintextRef, raw, err)
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		normalized = append(normalized, norm)
	}
	c.PlaintextRefs = normalized
	return nil
}

func normalizeRefSpec(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty ref")
	}
	adaptorPart, keyPart, hasColon := strings.Cut(trimmed, ":")
	if !hasColon {
		return trimmed, nil
	}
	adaptorPart = strings.TrimSpace(adaptorPart)
	keyPart = strings.TrimSpace(keyPart)
	if adaptorPart == "" || keyPart == "" {
		return "", errors.New("qualified ref must be <adaptor>:<key>")
	}
	return adaptorPart + ":" + keyPart, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// OrderedAdaptorNames returns configured adaptor names sorted lexicographically.
func (c Config) OrderedAdaptorNames() []string {
	return sortedKeys(c.Adaptors)
}

// ResolveAdaptor returns adaptor if non-empty, otherwise c.Default, or secret.ErrNoDefaultAdaptor.
func (c Config) ResolveAdaptor(adaptor string) (string, error) {
	if trimmed := strings.TrimSpace(adaptor); trimmed != "" {
		return trimmed, nil
	}
	if c.Default != "" {
		return c.Default, nil
	}
	return "", secret.ErrNoDefaultAdaptor
}

// ParseRef parses "<key>" or "<adaptor>:<key>" (with optional "@<version>") into secret.Ref.
func (c Config) ParseRef(raw string) (secret.Ref, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return secret.Ref{}, fmt.Errorf("%w: empty ref", ErrInvalidRef)
	}
	var ref secret.Ref
	if adaptorPart, rest, hasColon := strings.Cut(trimmed, ":"); hasColon {
		adaptorPart = strings.TrimSpace(adaptorPart)
		rest = strings.TrimSpace(rest)
		if adaptorPart == "" || rest == "" {
			return secret.Ref{}, fmt.Errorf("%w: %q", ErrInvalidRef, raw)
		}
		ref.Adaptor = adaptorPart
		trimmed = rest
	}
	if keyPart, verPart, hasAt := strings.Cut(trimmed, "@"); hasAt {
		keyPart = strings.TrimSpace(keyPart)
		verPart = strings.TrimSpace(verPart)
		if keyPart == "" || verPart == "" {
			return secret.Ref{}, fmt.Errorf("%w: %q", ErrInvalidRef, raw)
		}
		ref.Key = keyPart
		ref.Version = verPart
	} else {
		ref.Key = trimmed
	}
	if ref.Adaptor == "" && c.Default != "" {
		ref.Adaptor = c.Default
	}
	return ref, nil
}

// TransitionFor resolves the effective secret.TransitionPolicy for ref using strict
// precedence: ref > adaptor > global. Empty ref.Adaptor resolves to c.Default.
func (c Config) TransitionFor(ref secret.Ref) secret.TransitionPolicy {
	effAdaptor := strings.TrimSpace(ref.Adaptor)
	if effAdaptor == "" {
		effAdaptor = c.Default
	}
	cleanKey := strings.TrimSpace(ref.Key)

	if len(c.RefTransitions) > 0 && cleanKey != "" {
		if effAdaptor != "" {
			if rule, ok := c.RefTransitions[effAdaptor+":"+cleanKey]; ok {
				return rule.Policy()
			}
		}
		if effAdaptor == c.Default || c.Default == "" {
			if rule, ok := c.RefTransitions[cleanKey]; ok {
				return rule.Policy()
			}
		}
	}

	if effAdaptor != "" {
		if rule, ok := c.AdaptorTransitions[effAdaptor]; ok {
			return rule.Policy()
		}
		if ac, ok := c.Adaptors[effAdaptor]; ok && ac.Transition != nil {
			return ac.Transition.Policy()
		}
	}

	return c.Transition.Policy()
}

// IsPlaintextRef reports whether ref is explicitly listed in the break-glass
// plaintext_refs allowlist. Default is false (envelope enabled).
func (c Config) IsPlaintextRef(ref secret.Ref) bool {
	if len(c.PlaintextRefs) == 0 {
		return false
	}
	effAdaptor := strings.TrimSpace(ref.Adaptor)
	if effAdaptor == "" {
		effAdaptor = c.Default
	}
	cleanKey := strings.TrimSpace(ref.Key)
	if cleanKey == "" {
		return false
	}

	qualified := ""
	if effAdaptor != "" {
		qualified = effAdaptor + ":" + cleanKey
	}

	for _, entry := range c.PlaintextRefs {
		if qualified != "" && entry == qualified {
			return true
		}
		if (effAdaptor == c.Default || c.Default == "") && entry == cleanKey {
			return true
		}
	}
	return false
}

// RefPolicyFor returns the combined secret.RefPolicy for ref.
func (c Config) RefPolicyFor(ref secret.Ref) secret.RefPolicy {
	return secret.RefPolicy{
		Plaintext:  c.IsPlaintextRef(ref),
		Transition: c.TransitionFor(ref),
	}
}
