// Command secret-adaptor is the reference assembly of the optional CLI kit.
//
// Security invariants enforced at startup:
//   - RLIMIT_CORE is set to 0 before any secret material or envelope key is
//     touched so the OS cannot write core dumps containing locked memory.
//   - Environment variables (os.Getenv / os.LookupEnv) are never read; envelope
//     keys are supplied explicitly via --key-file (0600/0400 file permissions)
//     and loaded into locked RAM through secret.FileKeyProvider.
//   - No production third-party backend SDKs are bundled in this repository;
//     integrators register their own backend adaptors in registerAdaptors().
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/maulana-12/secret-plugable-adaptor/cli"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func main() {
	if err := disableCoreDumps(); err != nil {
		fmt.Fprintf(os.Stderr, "secret-adaptor: fail-closed: unable to set RLIMIT_CORE=0: %v\n", err)
		os.Exit(cli.ExitError)
	}

	keyCfg, subArgs, err := parseGlobalKeyFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "secret-adaptor: %v\n", err)
		os.Exit(cli.ExitUsage)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := cli.Options{
		Adaptors:        registerAdaptors(),
		KeyProvider:     keyCfg.primaryFactory(),
		KeyProviderByID: keyCfg.byIDFactory(),
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Stdin:           os.Stdin,
	}

	os.Exit(cli.Run(ctx, subArgs, opts))
}

// disableCoreDumps sets both soft and hard RLIMIT_CORE to 0 on process startup.
func disableCoreDumps() error {
	zero := syscall.Rlimit{Cur: 0, Max: 0}
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &zero)
}

// registerAdaptors returns the map of config adaptor "type" names to
// constructors. This reference binary ships zero production backend SDKs;
// backend owners plug in their own GSM, HashiCorp Vault, or custom vault-manager
// adaptors here when building their deployment binary.
func registerAdaptors() map[string]cli.AdaptorFactory {
	return map[string]cli.AdaptorFactory{
		// Example wiring when assembling your own binary:
		// "gsm": func(ctx context.Context, cfg cli.AdaptorConfig) (secret.Adaptor, error) {
		//     return gsmadaptor.NewFromJSON(ctx, cfg.Name, cfg.Raw)
		// },
		// "hashivault": func(ctx context.Context, cfg cli.AdaptorConfig) (secret.Adaptor, error) {
		//     return vaultadaptor.NewFromJSON(ctx, cfg.Name, cfg.Raw)
		// },
	}
}

type globalKeyFlags struct {
	keyID         string
	keyFile       string
	rewrapKeyFile string
}

// parseGlobalKeyFlags extracts optional top-level keyfile flags before the
// subcommand name (e.g. `secret-adaptor --key-id k1 --key-file /etc/... rotate ...`)
// without touching environment variables.
func parseGlobalKeyFlags(args []string) (globalKeyFlags, []string, error) {
	var cfg globalKeyFlags
	i := 0
	for i < len(args) {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			break
		}
		if arg == "--" {
			i++
			break
		}

		switch {
		case arg == "--key-id" || arg == "-key-id":
			if i+1 >= len(args) {
				return cfg, nil, fmt.Errorf("flag %s requires an argument", arg)
			}
			cfg.keyID = args[i+1]
			i += 2
		case strings.HasPrefix(arg, "--key-id="):
			cfg.keyID = strings.TrimPrefix(arg, "--key-id=")
			i++
		case strings.HasPrefix(arg, "-key-id="):
			cfg.keyID = strings.TrimPrefix(arg, "-key-id=")
			i++
		case arg == "--key-file" || arg == "-key-file":
			if i+1 >= len(args) {
				return cfg, nil, fmt.Errorf("flag %s requires an argument", arg)
			}
			cfg.keyFile = args[i+1]
			i += 2
		case strings.HasPrefix(arg, "--key-file="):
			cfg.keyFile = strings.TrimPrefix(arg, "--key-file=")
			i++
		case strings.HasPrefix(arg, "-key-file="):
			cfg.keyFile = strings.TrimPrefix(arg, "-key-file=")
			i++
		case arg == "--rewrap-key-file" || arg == "-rewrap-key-file":
			if i+1 >= len(args) {
				return cfg, nil, fmt.Errorf("flag %s requires an argument", arg)
			}
			cfg.rewrapKeyFile = args[i+1]
			i += 2
		case strings.HasPrefix(arg, "--rewrap-key-file="):
			cfg.rewrapKeyFile = strings.TrimPrefix(arg, "--rewrap-key-file=")
			i++
		case strings.HasPrefix(arg, "-rewrap-key-file="):
			cfg.rewrapKeyFile = strings.TrimPrefix(arg, "-rewrap-key-file=")
			i++
		default:
			// Forward top-level flags like --help / -h directly to cli.Run.
			return cfg, args[i:], nil
		}
	}

	if (strings.TrimSpace(cfg.keyID) == "") != (strings.TrimSpace(cfg.keyFile) == "") {
		return cfg, nil, fmt.Errorf("--key-id and --key-file must be provided together")
	}
	return cfg, args[i:], nil
}

func (g globalKeyFlags) primaryFactory() cli.KeyProviderFactory {
	if strings.TrimSpace(g.keyFile) == "" {
		return nil
	}
	return func(_ context.Context, _ cli.Config) (secret.KeyProvider, error) {
		return secret.NewFileKeyProvider(g.keyID, g.keyFile)
	}
}

func (g globalKeyFlags) byIDFactory() cli.KeyProviderByIDFactory {
	if strings.TrimSpace(g.rewrapKeyFile) == "" && strings.TrimSpace(g.keyFile) == "" {
		return nil
	}
	return func(_ context.Context, _ cli.Config, keyID string) (secret.KeyProvider, error) {
		path := g.rewrapKeyFile
		if strings.TrimSpace(path) == "" {
			path = g.keyFile
		}
		return secret.NewFileKeyProvider(keyID, path)
	}
}
