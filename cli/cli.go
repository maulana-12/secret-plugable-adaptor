// Package cli provides an optional, thin command-line wrapper kit over the
// secret module. It contains zero backend SDKs, never reads environment
// variables, and delegates all rotation, refresh, relay, rewrap, and prune
// operations directly to secret.Hub with value-free operational logging.
package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// Exit codes returned by Run for cron and systemd integration.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

// AdaptorFactory constructs a named secret.Adaptor from its parsed JSON config
// entry. Third-party binaries wire their own backend constructors here.
type AdaptorFactory func(ctx context.Context, cfg AdaptorConfig) (secret.Adaptor, error)

// KeyProviderFactory constructs the integrator-owned secret.KeyProvider from
// parsed configuration. The CLI kit never reads os.Getenv.
type KeyProviderFactory func(ctx context.Context, cfg Config) (secret.KeyProvider, error)

// KeyProviderByIDFactory resolves a target KeyProvider for envelope key
// rotation (rewrap --key-id <id>).
type KeyProviderByIDFactory func(ctx context.Context, cfg Config, keyID string) (secret.KeyProvider, error)

// OpAdaptorFactory optionally constructs operation adaptors registered into
// the Hub for subcommands that execute secret operations.
type OpAdaptorFactory func(ctx context.Context, cfg Config) ([]secret.OpAdaptor, error)

// Options configures caller-supplied factories and I/O streams for Run.
type Options struct {
	// Adaptors maps config adaptor "type" strings (e.g. "gsm", "hashivault")
	// to caller-supplied constructors.
	Adaptors map[string]AdaptorFactory

	// KeyProvider builds the primary envelope KeyProvider for the Hub.
	KeyProvider KeyProviderFactory

	// KeyProviderByID resolves a target KeyProvider by key ID during rewrap.
	KeyProviderByID KeyProviderByIDFactory

	// OpAdaptors optionally constructs OpAdaptors registered on the Hub.
	OpAdaptors OpAdaptorFactory

	// Commands allows callers to register additional custom subcommands.
	Commands map[string]SubcommandHandler

	// Stdout, Stderr, and Stdin override standard OS streams when non-nil.
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
}

// AppContext carries parsed Config, caller Options, and bound I/O streams for
// built-in and extension subcommands.
type AppContext struct {
	Config  Config
	Options Options
	Stdout  io.Writer
	Stderr  io.Writer
	Stdin   io.Reader
}

// BuildHub constructs and configures a *secret.Hub using the caller-supplied
// factories in AppContext. Callers must Close the returned Hub.
func (a *AppContext) BuildHub(ctx context.Context) (*secret.Hub, error) {
	return buildHub(ctx, a.Config, a.Options)
}

// SubcommandHandler executes a CLI subcommand and returns an exit code.
type SubcommandHandler func(ctx context.Context, app *AppContext, args []string) int

var (
	builtinMu       sync.RWMutex
	builtinHandlers = make(map[string]SubcommandHandler)
)

// registerSubcommand registers an internal subcommand extension (e.g. watch).
func registerSubcommand(name string, fn SubcommandHandler) {
	if name == "" || fn == nil {
		return
	}
	builtinMu.Lock()
	builtinHandlers[name] = fn
	builtinMu.Unlock()
}

func lookupSubcommand(name string, opts Options) (SubcommandHandler, bool) {
	if opts.Commands != nil {
		if fn, ok := opts.Commands[name]; ok && fn != nil {
			return fn, true
		}
	}
	builtinMu.RLock()
	fn, ok := builtinHandlers[name]
	builtinMu.RUnlock()
	return fn, ok && fn != nil
}

func allSubcommandNames(opts Options) []string {
	seen := map[string]struct{}{
		"rotate":  {},
		"refresh": {},
		"get":     {},
		"relay":   {},
		"rewrap":  {},
		"doctor":  {},
		"prune":   {},
	}
	builtinMu.RLock()
	for k := range builtinHandlers {
		seen[k] = struct{}{}
	}
	builtinMu.RUnlock()
	for k := range opts.Commands {
		if strings.TrimSpace(k) != "" {
			seen[k] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// Run executes the CLI kit with args (excluding argv[0]) and returns a process
// exit code (0 on success, 1 on operational failure, 2 on usage/flag error).
// Plaintext never reaches stdout, stderr, environment variables, or argv —
// with one deliberate exception: `get` writes the opaque ciphertext envelope
// to stdout or --out by default, and raw plaintext only for break-glass refs
// declared in config plaintext_refs with the explicit --allow-plaintext flag
// (DEC-20261217-090607). All status lines are value-free.
func Run(ctx context.Context, args []string, opts Options) int {
	if ctx == nil {
		ctx = context.Background()
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}

	if len(args) == 0 {
		printUsage(stderr, opts)
		return ExitUsage
	}

	subcmd := strings.TrimSpace(args[0])
	switch subcmd {
	case "-h", "--help", "help":
		printUsage(stdout, opts)
		return ExitOK
	case "rotate":
		return runRotate(ctx, args[1:], opts, stdout, stderr, stdin)
	case "refresh":
		return runRefresh(ctx, args[1:], opts, stdout, stderr, stdin)
	case "get":
		return runGet(ctx, args[1:], opts, stdout, stderr, stdin)
	case "relay":
		return runRelay(ctx, args[1:], opts, stdout, stderr, stdin)
	case "rewrap":
		return runRewrap(ctx, args[1:], opts, stdout, stderr, stdin)
	case "doctor":
		return runDoctor(ctx, args[1:], opts, stdout, stderr, stdin)
	case "prune":
		return runPrune(ctx, args[1:], opts, stdout, stderr, stdin)
	default:
		handler, ok := lookupSubcommand(subcmd, opts)
		if !ok {
			fmt.Fprintf(stderr, "secret-adaptor: unknown subcommand %q\n", subcmd)
			printUsage(stderr, opts)
			return ExitUsage
		}
		return runRegisteredSubcommand(ctx, subcmd, handler, args[1:], opts, stdout, stderr, stdin)
	}
}

func printUsage(w io.Writer, opts Options) {
	cmds := strings.Join(allSubcommandNames(opts), " | ")
	fmt.Fprintf(w, "Usage: secret-adaptor <%s> --config <path> [flags]\n", cmds)
}

func parseConfigFlag(subcmd string, args []string, stderr io.Writer, define func(fs *flag.FlagSet)) (Config, bool, int) {
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to JSON configuration file")
	if define != nil {
		define(fs)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{}, false, ExitOK
		}
		return Config{}, false, ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "secret-adaptor %s: unexpected positional arguments: %v\n", subcmd, fs.Args())
		return Config{}, false, ExitUsage
	}
	if strings.TrimSpace(configPath) == "" {
		fmt.Fprintf(stderr, "secret-adaptor %s: --config is required\n", subcmd)
		return Config{}, false, ExitUsage
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor %s: %v\n", subcmd, err)
		return Config{}, false, ExitError
	}
	if err := applyMemoryMode(subcmd, cfg, stderr); err != nil {
		return Config{}, false, ExitError
	}
	return cfg, true, ExitOK
}

// applyMemoryMode enables best-effort darwin memory semantics when the config
// requests it. It must run before the subcommand allocates any secret Buffer;
// enabling is idempotent and rejected on non-darwin platforms.
func applyMemoryMode(subcmd string, cfg Config, stderr io.Writer) error {
	if !cfg.BestEffortDarwinOnly {
		return nil
	}
	if err := secret.EnableBestEffortDarwinOnly(); err != nil {
		fmt.Fprintf(stderr, "secret-adaptor %s: best_effort_darwin_only: %v\n", subcmd, err)
		return err
	}
	return nil
}

func runRegisteredSubcommand(
	ctx context.Context,
	subcmd string,
	handler SubcommandHandler,
	args []string,
	opts Options,
	stdout, stderr io.Writer,
	stdin io.Reader,
) int {
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to JSON configuration file")

	// Extract --config while passing remaining subcommand flags untouched.
	var forwarded []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--config" || arg == "-config":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "secret-adaptor %s: flag needs an argument: --config\n", subcmd)
				return ExitUsage
			}
			configPath = args[i+1]
			i++
		case strings.HasPrefix(arg, "--config="):
			configPath = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-config="):
			configPath = strings.TrimPrefix(arg, "-config=")
		default:
			forwarded = append(forwarded, arg)
		}
	}

	if strings.TrimSpace(configPath) == "" {
		fmt.Fprintf(stderr, "secret-adaptor %s: --config is required\n", subcmd)
		return ExitUsage
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor %s: %v\n", subcmd, err)
		return ExitError
	}
	if err := applyMemoryMode(subcmd, cfg, stderr); err != nil {
		return ExitError
	}
	app := &AppContext{
		Config:  cfg,
		Options: opts,
		Stdout:  stdout,
		Stderr:  stderr,
		Stdin:   stdin,
	}
	return handler(ctx, app, forwarded)
}

func buildHub(ctx context.Context, cfg Config, opts Options) (*secret.Hub, error) {
	var hubOpts []secret.Option

	if opts.KeyProvider != nil {
		kp, err := opts.KeyProvider(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("cli: build key provider: %w", err)
		}
		if kp != nil {
			hubOpts = append(hubOpts, secret.WithKeyProvider(kp))
		}
	}

	if cfg.CacheMaxEntries > 0 || cfg.CacheTTL > 0 {
		maxEntries := cfg.CacheMaxEntries
		if maxEntries == 0 {
			maxEntries = secret.DefaultCacheMaxEntries
		}
		ttl := cfg.CacheTTL.Std()
		if ttl == 0 {
			ttl = secret.DefaultCacheTTL
		}
		hubOpts = append(hubOpts, secret.WithCache(maxEntries, ttl))
	}

	if cfg.MaxLockedBytes > 0 {
		hubOpts = append(hubOpts, secret.WithMaxPayloadSize(int(cfg.MaxLockedBytes)))
	}

	if len(cfg.PlaintextRefs) > 0 {
		refs := make([]secret.Ref, 0, len(cfg.PlaintextRefs))
		for _, raw := range cfg.PlaintextRefs {
			parsed, err := cfg.ParseRef(raw)
			if err != nil {
				return nil, fmt.Errorf("cli: parse plaintext_refs %q: %w", raw, err)
			}
			refs = append(refs, parsed)
		}
		hubOpts = append(hubOpts, secret.WithPlaintextRefs(refs...))
	}

	hub, err := secret.New(hubOpts...)
	if err != nil {
		return nil, err
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = hub.Close()
		}
	}()

	for _, name := range cfg.OrderedAdaptorNames() {
		ac := cfg.Adaptors[name]
		factory, ok := opts.Adaptors[ac.Type]
		if !ok || factory == nil {
			return nil, fmt.Errorf("cli: no adaptor factory registered for type %q (adaptor %q)", ac.Type, name)
		}
		adaptor, err := factory(ctx, ac)
		if err != nil {
			return nil, fmt.Errorf("cli: construct adaptor %q (%s): %w", name, ac.Type, err)
		}
		if adaptor == nil {
			return nil, fmt.Errorf("cli: adaptor factory for %q (%s) returned nil", name, ac.Type)
		}
		if adaptor.Name() != name {
			return nil, fmt.Errorf("cli: adaptor %q reported mismatched Name() %q", name, adaptor.Name())
		}
		if err := hub.Register(adaptor); err != nil {
			return nil, fmt.Errorf("cli: register adaptor %q: %w", name, err)
		}
	}

	if opts.OpAdaptors != nil {
		ops, err := opts.OpAdaptors(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("cli: build op adaptors: %w", err)
		}
		for _, op := range ops {
			if op == nil {
				continue
			}
			if err := hub.RegisterOp(op); err != nil {
				return nil, fmt.Errorf("cli: register op adaptor %q: %w", op.Name(), err)
			}
		}
	}

	if cfg.Default != "" {
		if err := hub.SetDefault(cfg.Default); err != nil {
			return nil, fmt.Errorf("cli: set default adaptor %q: %w", cfg.Default, err)
		}
	}

	cleanupOnErr = false
	return hub, nil
}

// buildRotateGenerator returns secret.DefaultGenerator for standard 32-byte
// base64url rotation, or a locked-RAM generator matching cfg.Rotate.
func buildRotateGenerator(rot RotateConfig) (secret.Generator, error) {
	if err := rot.normalizeAndValidate(); err != nil {
		return nil, err
	}
	if rot.Length == DefaultRotateLength && rot.Format == DefaultRotateFormat {
		return secret.DefaultGenerator(), nil
	}
	if rot.Length <= 0 {
		return nil, fmt.Errorf("%w: length must be > 0, got %d", ErrInvalidRotateConfig, rot.Length)
	}

	length := rot.Length
	format := rot.Format
	return func(ctx context.Context) (*secret.Buffer, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw := make([]byte, length)
		defer clear(raw)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("cli: generator rand.Read: %w", err)
		}

		switch format {
		case "raw":
			return secret.NewBuffer(raw)
		case "hex":
			encoded := make([]byte, hex.EncodedLen(len(raw)))
			defer clear(encoded)
			hex.Encode(encoded, raw)
			return secret.NewBuffer(encoded)
		case "base64url":
			encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
			defer clear(encoded)
			base64.RawURLEncoding.Encode(encoded, raw)
			return secret.NewBuffer(encoded)
		default:
			return nil, fmt.Errorf("%w: unsupported format %q", ErrInvalidRotateConfig, format)
		}
	}, nil
}

func runRotate(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var refRaw, targetRaw, opRaw string
	cfg, ok, code := parseConfigFlag("rotate", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&refRaw, "ref", "", "secret reference (<key> or <adaptor>:<key>)")
		fs.StringVar(&targetRaw, "target", "", "comma-separated target Writer adaptor names (optional)")
		fs.StringVar(&opRaw, "op", "", "module adaptor (OpAdaptor) name whose declared SecretSpec drives generation")
	})
	if !ok {
		return code
	}

	ref, err := cfg.ParseRef(refRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor rotate: %v\n", err)
		return ExitUsage
	}

	var targets []string
	if strings.TrimSpace(targetRaw) != "" {
		for _, part := range strings.Split(targetRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				fmt.Fprintf(stderr, "secret-adaptor rotate: --target contains an empty adaptor name\n")
				return ExitUsage
			}
			targets = append(targets, trimmed)
		}
	}

	opName := strings.TrimSpace(opRaw)
	if opRaw != "" && opName == "" {
		fmt.Fprintf(stderr, "secret-adaptor rotate: --op must name a registered module adaptor\n")
		return ExitUsage
	}
	if opName != "" && (cfg.Rotate.Length != DefaultRotateLength || cfg.Rotate.Format != DefaultRotateFormat) {
		fmt.Fprintf(stderr, "secret-adaptor rotate: warning: --op %q uses the module SecretSpec; ignoring rotate config (length=%d format=%q)\n", opName, cfg.Rotate.Length, cfg.Rotate.Format)
	}

	// Validate the rotate config before constructing the Hub so an invalid
	// global config fails without building adaptors or acquiring locked RAM.
	var gen secret.Generator
	if opName == "" {
		var berr error
		gen, berr = buildRotateGenerator(cfg.Rotate)
		if berr != nil {
			fmt.Fprintf(stderr, "secret-adaptor rotate: %v\n", berr)
			return ExitError
		}
	}

	hub, err := buildHub(ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor rotate: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	if opName != "" {
		err = hub.RotateFor(ctx, ref, opName, targets...)
	} else {
		err = hub.Rotate(ctx, ref, gen, targets...)
	}
	if err != nil {
		fmt.Fprintf(stderr, "rotate ref=%s status=error err=%v\n", formatCLIEventRef(ref), err)
		return ExitError
	}

	targetSummary := ref.Adaptor
	if len(targets) > 0 {
		targetSummary = strings.Join(targets, ",")
	}
	fmt.Fprintf(stdout, "rotate ref=%s targets=%s status=ok\n", formatCLIEventRef(ref), targetSummary)
	return ExitOK
}

func runRefresh(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var refRaw string
	cfg, ok, code := parseConfigFlag("refresh", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&refRaw, "ref", "", "secret reference (<key> or <adaptor>:<key>)")
	})
	if !ok {
		return code
	}

	ref, err := cfg.ParseRef(refRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor refresh: %v\n", err)
		return ExitUsage
	}

	hub, err := buildHub(ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor refresh: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	changed, err := hub.Refresh(ctx, ref)
	if err != nil {
		fmt.Fprintf(stderr, "refresh ref=%s status=error err=%v\n", formatCLIEventRef(ref), err)
		return ExitError
	}

	fmt.Fprintf(stdout, "refresh ref=%s changed=%t status=ok\n", formatCLIEventRef(ref), changed)
	return ExitOK
}

func runRelay(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var fromRaw, toRaw string
	cfg, ok, code := parseConfigFlag("relay", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&fromRaw, "from", "", "source secret reference (<adaptor>:<key>)")
		fs.StringVar(&toRaw, "to", "", "destination secret reference (<adaptor>:<key>)")
	})
	if !ok {
		return code
	}

	fromRef, err := cfg.ParseRef(fromRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor relay: --from: %v\n", err)
		return ExitUsage
	}
	toRef, err := cfg.ParseRef(toRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor relay: --to: %v\n", err)
		return ExitUsage
	}

	hub, err := buildHub(ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor relay: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	if err := hub.Relay(ctx, fromRef, toRef); err != nil {
		fmt.Fprintf(stderr, "relay from=%s to=%s status=error err=%v\n", formatCLIEventRef(fromRef), formatCLIEventRef(toRef), err)
		return ExitError
	}

	fmt.Fprintf(stdout, "relay from=%s to=%s status=ok\n", formatCLIEventRef(fromRef), formatCLIEventRef(toRef))
	return ExitOK
}

func runRewrap(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var refRaw, keyID string
	var immediate bool
	cfg, ok, code := parseConfigFlag("rewrap", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&refRaw, "ref", "", "secret reference (<key> or <adaptor>:<key>)")
		fs.StringVar(&keyID, "key-id", "", "target envelope key ID (defaults to primary KeyProvider.KeyID)")
		fs.BoolVar(&immediate, "immediate", false, "retire and wipe previous envelope key immediately")
	})
	if !ok {
		return code
	}

	ref, err := cfg.ParseRef(refRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor rewrap: %v\n", err)
		return ExitUsage
	}

	hub, err := buildHub(ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor rewrap: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	policy := cfg.TransitionFor(ref)
	if immediate {
		policy = secret.TransitionPolicy{Mode: secret.TransitionImmediate}
	}

	targetKeyID := strings.TrimSpace(keyID)
	var targetProvider secret.KeyProvider
	if targetKeyID != "" && opts.KeyProviderByID != nil {
		targetProvider, err = opts.KeyProviderByID(ctx, cfg, targetKeyID)
		if err != nil {
			fmt.Fprintf(stderr, "rewrap ref=%s key_id=%s status=error err=%v\n", formatCLIEventRef(ref), targetKeyID, err)
			return ExitError
		}
	}

	rewrapOpts := secret.RewrapOptions{
		NewKeyID:       targetKeyID,
		NewKeyProvider: targetProvider,
		Policy:         policy,
		RetireOldKey:   true,
	}
	if err := hub.Rewrap(ctx, ref, rewrapOpts); err != nil {
		fmt.Fprintf(stderr, "rewrap ref=%s status=error err=%v\n", formatCLIEventRef(ref), err)
		return ExitError
	}

	fmt.Fprintf(stdout, "rewrap ref=%s key_id=%s mode=%s status=ok\n", formatCLIEventRef(ref), targetKeyID, policy.Mode)
	return ExitOK
}

// formatCLIEventRef renders metadata-only ref identifiers for value-free CLI logs.
func formatCLIEventRef(ref secret.Ref) string {
	base := ref.Key
	if ref.Adaptor != "" {
		base = ref.Adaptor + ":" + ref.Key
	}
	if ref.Version != "" {
		return base + "@" + ref.Version
	}
	return base
}
