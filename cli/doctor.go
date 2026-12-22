package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// DoctorCheckResult captures a single value-free diagnostic check executed by
// the doctor subcommand.
type DoctorCheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "warn" | "fail"
	Detail string `json:"detail"`
}

// DoctorReport summarizes environment, mlock ulimit, dynamic RAM ceiling,
// KeyProvider, and adaptor checks without ever exposing secret values.
type DoctorReport struct {
	Healthy bool                `json:"healthy"`
	Checks  []DoctorCheckResult `json:"checks"`
}

func runDoctor(ctx context.Context, args []string, opts Options, stdout, stderr io.Writer, _ io.Reader) int {
	var jsonOut bool
	var probeRefRaw string
	cfg, ok, code := parseConfigFlag("doctor", args, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&jsonOut, "json", false, "emit diagnostic report as JSON")
		fs.StringVar(&probeRefRaw, "probe-ref", "", "optional ref to probe Versioner metadata without reading values")
	})
	if !ok {
		return code
	}

	report := evaluateDoctor(ctx, cfg, opts, probeRefRaw)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "secret-adaptor doctor: encode report: %v\n", err)
			return ExitError
		}
	} else {
		for _, chk := range report.Checks {
			fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Detail)
		}
	}

	if !report.Healthy {
		return ExitError
	}
	return ExitOK
}

func evaluateDoctor(ctx context.Context, cfg Config, opts Options, probeRefRaw string) DoctorReport {
	report := DoctorReport{Healthy: true}
	add := func(name, status, detail string) {
		if status == "fail" {
			report.Healthy = false
		}
		report.Checks = append(report.Checks, DoctorCheckResult{
			Name:   name,
			Status: status,
			Detail: detail,
		})
	}

	// 1. Verify RLIMIT_MEMLOCK ulimit and compare against configured max_locked_bytes.
	if runtime.GOOS != "linux" {
		add("mlock_ulimit", "warn", fmt.Sprintf("RLIMIT_MEMLOCK inspection not supported on %s", runtime.GOOS))
	} else {
		limit, unlimited, err := readLinuxMemlockLimit("/proc/self/limits")
		switch {
		case err != nil:
			add("mlock_ulimit", "warn", fmt.Sprintf("inspect /proc/self/limits: %v", err))
		case unlimited:
			add("mlock_ulimit", "ok", "RLIMIT_MEMLOCK=unlimited")
		case limit == 0:
			add("mlock_ulimit", "fail", "RLIMIT_MEMLOCK=0 bytes (increase ulimit -l or grant CAP_IPC_LOCK)")
		case cfg.MaxLockedBytes > 0 && limit < uint64(cfg.MaxLockedBytes):
			add("mlock_ulimit", "fail", fmt.Sprintf("RLIMIT_MEMLOCK=%d bytes < configured max_locked_bytes=%d bytes", limit, cfg.MaxLockedBytes))
		default:
			add("mlock_ulimit", "ok", fmt.Sprintf("RLIMIT_MEMLOCK=%d bytes", limit))
		}
	}

	// 2. Probe actual mmap + mlock + guard page + canary wipe lifecycle.
	probeBuf, err := secret.NewBuffer(make([]byte, 64))
	if err != nil {
		add("mlock_probe", "fail", fmt.Sprintf("locked buffer allocation failed (fail-closed): %v", err))
	} else {
		if destroyErr := probeBuf.Destroy(); destroyErr != nil {
			add("mlock_probe", "fail", fmt.Sprintf("locked buffer destroy failed: %v", destroyErr))
		} else if secret.BestEffortDarwinOnlyEnabled() {
			add("mlock_probe", "warn", "best-effort darwin mode: allocation works but mlock and MADV_DONTDUMP are NOT guaranteed (testing only)")
		} else {
			add("mlock_probe", "ok", "mmap+mlock+guard+wipe verified")
		}
	}

	// 3. Inspect dynamic 75% MemAvailable RAM budget ceiling.
	if runtime.GOOS != "linux" {
		add("ram_budget", "warn", fmt.Sprintf("procfs MemAvailable unavailable on %s", runtime.GOOS))
	} else {
		avail, memErr := readLinuxMemAvailable("/proc/meminfo")
		switch {
		case memErr != nil:
			add("ram_budget", "warn", fmt.Sprintf("read /proc/meminfo: %v", memErr))
		default:
			dyn75 := (avail/4)*3 + ((avail%4)*3)/4
			ceiling := dyn75
			if cfg.MaxLockedBytes > 0 && uint64(cfg.MaxLockedBytes) < ceiling {
				ceiling = uint64(cfg.MaxLockedBytes)
			}
			if ceiling == 0 {
				add("ram_budget", "fail", fmt.Sprintf("effective locked RAM ceiling is 0 bytes (MemAvailable=%d)", avail))
			} else {
				add("ram_budget", "ok", fmt.Sprintf(
					"MemAvailable=%d bytes, dynamic_75pct=%d bytes, effective_ceiling=%d bytes",
					avail,
					dyn75,
					ceiling,
				))
			}
		}
	}

	// 4. Verify integrator-supplied KeyProvider loads cleanly into locked RAM.
	if opts.KeyProvider == nil {
		add("key_provider", "warn", "no KeyProvider factory configured (only plaintext break-glass refs can operate)")
	} else {
		kp, kpErr := opts.KeyProvider(ctx, cfg)
		if kpErr != nil {
			add("key_provider", "fail", fmt.Sprintf("KeyProvider factory failed: %v", kpErr))
		} else if kp == nil {
			add("key_provider", "fail", "KeyProvider factory returned nil")
		} else {
			keyBuf, loadErr := kp.Load(ctx)
			if loadErr != nil {
				add("key_provider", "fail", fmt.Sprintf("KeyProvider(%q).Load failed: %v", kp.KeyID(), loadErr))
			} else if keyBuf == nil {
				add("key_provider", "fail", fmt.Sprintf("KeyProvider(%q).Load returned nil buffer", kp.KeyID()))
			} else {
				keyLen := keyBuf.Len()
				_ = keyBuf.Destroy()
				add("key_provider", "ok", fmt.Sprintf("key_id=%q loaded into locked RAM (%d bytes) and wiped", kp.KeyID(), keyLen))
			}
		}
	}

	// 5. Verify all configured adaptors construct cleanly and report capabilities.
	names := cfg.OrderedAdaptorNames()
	if len(names) == 0 {
		add("adaptors", "warn", "no adaptors configured")
	}
	constructed := make(map[string]secret.Adaptor, len(names))
	for _, name := range names {
		ac := cfg.Adaptors[name]
		factory, ok := opts.Adaptors[ac.Type]
		if !ok || factory == nil {
			add("adaptor:"+name, "fail", fmt.Sprintf("missing factory for adaptor type %q", ac.Type))
			continue
		}
		a, aErr := factory(ctx, ac)
		if aErr != nil {
			add("adaptor:"+name, "fail", fmt.Sprintf("construct type %q failed: %v", ac.Type, aErr))
			continue
		}
		if a == nil {
			add("adaptor:"+name, "fail", fmt.Sprintf("factory for type %q returned nil", ac.Type))
			continue
		}
		if a.Name() != name {
			add("adaptor:"+name, "fail", fmt.Sprintf("mismatched Name()=%q (want %q)", a.Name(), name))
			continue
		}
		constructed[name] = a
		caps := describeAdaptorCapabilities(a)
		add("adaptor:"+name, "ok", fmt.Sprintf("type=%s capabilities=[%s]", ac.Type, strings.Join(caps, ",")))
	}

	// 6. Optional metadata-only Versioner probe (never reads or prints secret values).
	if strings.TrimSpace(probeRefRaw) != "" {
		probeRef, refErr := cfg.ParseRef(probeRefRaw)
		if refErr != nil {
			add("probe_ref", "fail", fmt.Sprintf("invalid --probe-ref %q: %v", probeRefRaw, refErr))
		} else {
			targetAdaptor, exists := constructed[probeRef.Adaptor]
			if !exists {
				add("probe_ref", "fail", fmt.Sprintf("adaptor %q for %s is not available", probeRef.Adaptor, formatCLIEventRef(probeRef)))
			} else if ver, ok := targetAdaptor.(secret.Versioner); ok {
				v, vErr := ver.Version(ctx, probeRef)
				if vErr != nil {
					add("probe_ref", "fail", fmt.Sprintf("Version(%s) failed: %v", formatCLIEventRef(probeRef), vErr))
				} else {
					add("probe_ref", "ok", fmt.Sprintf("ref=%s current_version=%q", formatCLIEventRef(probeRef), v))
				}
			} else {
				add("probe_ref", "ok", fmt.Sprintf("ref=%s adaptor=%s does not implement Versioner (read-only Get)", formatCLIEventRef(probeRef), probeRef.Adaptor))
			}
		}
	}

	// 7. Flag break-glass plaintext refs (DEC-20261217-090547): they store
	// raw plaintext in the backend, so every declaration is surfaced as a
	// warn — each addition must have recorded approval. Ref names are
	// logical metadata, never secret values.
	if len(cfg.PlaintextRefs) == 0 {
		add("break_glass_refs", "ok", "no break-glass plaintext refs declared")
	} else {
		add("break_glass_refs", "warn", fmt.Sprintf(
			"%d break-glass plaintext ref(s) declared (backend stores raw plaintext; require recorded approval): %s",
			len(cfg.PlaintextRefs), strings.Join(cfg.PlaintextRefs, ", ")))
	}

	return report
}

func readLinuxMemlockLimit(path string) (limit uint64, unlimited bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	return parseProcSelfLimits(f)
}

func parseProcSelfLimits(r io.Reader) (limit uint64, unlimited bool, err error) {
	const prefix = "Max locked memory"
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, prefix))
		if len(fields) == 0 {
			return 0, false, fmt.Errorf("malformed %q line", prefix)
		}
		if fields[0] == "unlimited" {
			return 0, true, nil
		}
		v, parseErr := strconv.ParseUint(fields[0], 10, 64)
		if parseErr != nil {
			return 0, false, fmt.Errorf("parse %q soft limit %q: %w", prefix, fields[0], parseErr)
		}
		return v, false, nil
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return 0, false, scanErr
	}
	return 0, false, fmt.Errorf("%q entry not found", prefix)
}

func readLinuxMemAvailable(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	return parseMemAvailable(f)
}

func parseMemAvailable(r io.Reader) (uint64, error) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("malformed MemAvailable line %q", line)
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, err
		}
		unit := "kb"
		if len(fields) >= 3 {
			unit = strings.ToLower(fields[2])
		}
		switch unit {
		case "b":
			return val, nil
		case "kb":
			return val * 1024, nil
		case "mb":
			return val * 1024 * 1024, nil
		case "gb":
			return val * 1024 * 1024 * 1024, nil
		default:
			return 0, fmt.Errorf("unsupported meminfo unit %q", unit)
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("MemAvailable not found")
}

func describeAdaptorCapabilities(a secret.Adaptor) []string {
	caps := []string{"Get"}
	if _, ok := a.(secret.Watcher); ok {
		caps = append(caps, "Watcher")
	}
	if _, ok := a.(secret.Versioner); ok {
		caps = append(caps, "Versioner")
	}
	if _, ok := a.(secret.Writer); ok {
		caps = append(caps, "Writer")
	}
	if _, ok := a.(secret.Rotator); ok {
		caps = append(caps, "Rotator")
	}
	if _, ok := a.(secret.CryptoAdaptor); ok {
		caps = append(caps, "CryptoAdaptor")
	}
	slices.Sort(caps[1:])
	return caps
}
