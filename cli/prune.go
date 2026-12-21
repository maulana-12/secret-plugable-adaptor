package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
)

// runPrune is a thin cron-friendly wrapper over secret.Hub.Prune. It applies
// the retention policy declared by each targeted module adaptor immediately
// and reports only version metadata (never secret values).
func runPrune(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var refRaw, targetRaw string
	cfg, ok, code := parseConfigFlag("prune", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&refRaw, "ref", "", "secret reference (<key> or <adaptor>:<key>)")
		fs.StringVar(&targetRaw, "target", "", "comma-separated target Pruner adaptor names (optional)")
	})
	if !ok {
		return code
	}

	ref, err := cfg.ParseRef(refRaw)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor prune: %v\n", err)
		return ExitUsage
	}

	var targets []string
	if strings.TrimSpace(targetRaw) != "" {
		for _, part := range strings.Split(targetRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				fmt.Fprintf(stderr, "secret-adaptor prune: --target contains an empty adaptor name\n")
				return ExitUsage
			}
			targets = append(targets, trimmed)
		}
	}

	hub, err := buildHub(ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "secret-adaptor prune: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	deleted, err := hub.Prune(ctx, ref, targets...)
	if err != nil {
		fmt.Fprintf(stderr, "prune ref=%s status=error err=%v\n", formatCLIEventRef(ref), err)
		return ExitError
	}

	deletedSummary := "-"
	if len(deleted) > 0 {
		deletedSummary = strings.Join(deleted, ",")
	}
	targetSummary := ref.Adaptor
	if len(targets) > 0 {
		targetSummary = strings.Join(targets, ",")
	}
	fmt.Fprintf(stdout, "prune ref=%s targets=%s deleted=%s status=ok\n",
		formatCLIEventRef(ref), targetSummary, deletedSummary)
	return ExitOK
}
