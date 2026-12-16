package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

const (
	defaultWatchExecTimeout = 30 * time.Second
	watchStdinOpName        = "__cli_watch_stdin_pipe__"
)

func init() {
	registerSubcommand("watch", runWatchSubcommand)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

// watchStdinPipeOp is an internal secret.OpAdaptor used exclusively by the watch
// daemon. It spawns the configured child command inside the Hub's locked RAM
// reveal scope and writes plaintext directly to the child's stdin pipe, never
// copying secrets onto argv, environment variables, or logs.
type watchStdinPipeOp struct {
	command string
	args    []string
	timeout time.Duration
	stdout  io.Writer
	stderr  io.Writer
}

func (o *watchStdinPipeOp) Name() string { return watchStdinOpName }

func (o *watchStdinPipeOp) Run(ctx context.Context, plain *secret.Buffer, _ []byte) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}

	runCtx := ctx
	if runCtx == nil {
		runCtx = context.Background()
	}
	if o.timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, o.timeout)
		defer cancel()
	}

	var runErr error
	revealErr := plain.Reveal(func(raw []byte) error {
		cmd := exec.CommandContext(runCtx, o.command, o.args...)
		if o.stdout != nil {
			cmd.Stdout = o.stdout
		} else {
			cmd.Stdout = io.Discard
		}
		if o.stderr != nil {
			cmd.Stderr = o.stderr
		} else {
			cmd.Stderr = io.Discard
		}

		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			runErr = fmt.Errorf("create child stdin pipe: %w", err)
			return nil
		}

		if err := cmd.Start(); err != nil {
			_ = stdinPipe.Close()
			runErr = fmt.Errorf("start child %q: %w", o.command, err)
			return nil
		}

		_, writeErr := stdinPipe.Write(raw)
		closeErr := stdinPipe.Close()
		waitErr := cmd.Wait()

		switch {
		case writeErr != nil:
			runErr = fmt.Errorf("write secret to child stdin: %w", writeErr)
		case closeErr != nil:
			runErr = fmt.Errorf("close child stdin pipe: %w", closeErr)
		case waitErr != nil:
			runErr = fmt.Errorf("child %q exited with error: %w", o.command, waitErr)
		}
		return nil
	})
	if revealErr != nil {
		return nil, revealErr
	}
	if runErr != nil {
		return nil, runErr
	}
	return nil, nil
}

func runWatchSubcommand(ctx context.Context, app *AppContext, args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(app.Stderr)

	var refRaw string
	var execCmd string
	var extraArgs stringSliceFlag
	var pollInterval time.Duration
	var execTimeout time.Duration
	var noInitial bool

	fs.StringVar(&refRaw, "ref", "", "secret reference (<key> or <adaptor>:<key>)")
	fs.StringVar(&execCmd, "exec", "", "child executable path or command receiving secret via stdin pipe")
	fs.Var(&extraArgs, "arg", "optional non-secret argument passed to --exec (repeatable)")
	fs.DurationVar(&pollInterval, "poll-interval", 0, "override polling fallback interval (defaults to config poll_interval)")
	fs.DurationVar(&execTimeout, "exec-timeout", defaultWatchExecTimeout, "timeout for each child execution")
	fs.BoolVar(&noInitial, "no-initial", false, "skip initial delivery on startup and wait for rotation events")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}

	execArgs := append([]string(nil), extraArgs...)
	if fs.NArg() > 0 {
		execArgs = append(execArgs, fs.Args()...)
	}

	ref, err := app.Config.ParseRef(refRaw)
	if err != nil {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: %v\n", err)
		return ExitUsage
	}
	execCmd = strings.TrimSpace(execCmd)
	if execCmd == "" {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: --exec is required\n")
		return ExitUsage
	}
	if pollInterval < 0 {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: --poll-interval must be >= 0, got %s\n", pollInterval)
		return ExitUsage
	}
	if pollInterval == 0 {
		pollInterval = app.Config.PollInterval.Std()
	}
	if execTimeout < 0 {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: --exec-timeout must be >= 0, got %s\n", execTimeout)
		return ExitUsage
	}

	watchCtx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var targetAdaptor secret.Adaptor
	buildOpts := app.Options
	if ac, ok := app.Config.Adaptors[ref.Adaptor]; ok {
		if origFactory, exists := app.Options.Adaptors[ac.Type]; exists && origFactory != nil {
			wrappedFactories := make(map[string]AdaptorFactory, len(app.Options.Adaptors))
			maps.Copy(wrappedFactories, app.Options.Adaptors)
			wrappedFactories[ac.Type] = func(fCtx context.Context, cfg AdaptorConfig) (secret.Adaptor, error) {
				a, err := origFactory(fCtx, cfg)
				if err == nil && cfg.Name == ref.Adaptor {
					targetAdaptor = a
				}
				return a, err
			}
			buildOpts.Adaptors = wrappedFactories
		}
	}

	hub, err := buildHub(watchCtx, app.Config, buildOpts)
	if err != nil {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: %v\n", err)
		return ExitError
	}
	defer func() { _ = hub.Close() }()

	pipeOp := &watchStdinPipeOp{
		command: execCmd,
		args:    execArgs,
		timeout: execTimeout,
		stdout:  app.Stdout,
		stderr:  app.Stderr,
	}
	if err := hub.RegisterOp(pipeOp); err != nil {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: register pipe op: %v\n", err)
		return ExitError
	}

	watcher, err := secret.NewRotationWatcher(hub)
	if err != nil {
		fmt.Fprintf(app.Stderr, "secret-adaptor watch: %v\n", err)
		return ExitError
	}

	// Coalesce metadata-only rotation events so slow child executions never block
	// Hub subscriber timeouts.
	eventCh := make(chan secret.Event, 1)
	unsub := hub.Subscribe(ref, func(ev secret.Event) {
		select {
		case eventCh <- ev:
		default:
			select {
			case <-eventCh:
			default:
			}
			select {
			case eventCh <- ev:
			default:
			}
		}
	})
	defer unsub()

	mode := "static"
	if err := watcher.WatchNative(watchCtx, ref); err == nil {
		mode = "native-watch"
	} else if pollErr := watcher.Poll(watchCtx, ref, pollInterval); pollErr == nil {
		mode = "versioner-poll"
	}

	var lastVersion string
	if !noInitial {
		if ver, ok := targetAdaptor.(secret.Versioner); ok {
			if v, vErr := ver.Version(watchCtx, ref); vErr == nil {
				lastVersion = v
			}
		}
		if _, err := hub.Execute(watchCtx, ref, watchStdinOpName, nil); err != nil {
			if watchCtx.Err() != nil {
				fmt.Fprintf(app.Stdout, "watch ref=%s mode=%s status=stopped\n", formatCLIEventRef(ref), mode)
				return ExitOK
			}
			fmt.Fprintf(app.Stderr, "watch ref=%s phase=initial status=error err=%v\n", formatCLIEventRef(ref), err)
			return ExitError
		}
		fmt.Fprintf(app.Stdout, "watch ref=%s phase=initial mode=%s status=ok\n", formatCLIEventRef(ref), mode)
	}

	for {
		select {
		case <-watchCtx.Done():
			fmt.Fprintf(app.Stdout, "watch ref=%s mode=%s status=stopped\n", formatCLIEventRef(ref), mode)
			return ExitOK
		case ev := <-eventCh:
			if ev.NewVersion != "" && lastVersion != "" && ev.NewVersion == lastVersion {
				continue
			}
			if _, execErr := hub.Execute(watchCtx, ref, watchStdinOpName, nil); execErr != nil {
				if watchCtx.Err() != nil {
					fmt.Fprintf(app.Stdout, "watch ref=%s mode=%s status=stopped\n", formatCLIEventRef(ref), mode)
					return ExitOK
				}
				fmt.Fprintf(app.Stderr, "watch ref=%s version=%s reason=%s status=error err=%v\n",
					formatCLIEventRef(ref), ev.NewVersion, ev.Reason, execErr)
				continue
			}
			if ev.NewVersion != "" {
				lastVersion = ev.NewVersion
			}
			fmt.Fprintf(app.Stdout, "watch ref=%s version=%s reason=%s status=ok\n",
				formatCLIEventRef(ref), ev.NewVersion, ev.Reason)
		}
	}
}
