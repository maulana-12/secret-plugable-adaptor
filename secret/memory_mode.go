package secret

import "github.com/maulana-12/secret-plugable-adaptor/internal/locked"

// EnableBestEffortDarwinOnly switches locked-memory allocation to best-effort
// semantics so the library can run on darwin for testing: mlock, guard
// mprotect, and MADV_DONTDUMP failures are tolerated, meaning secrets are NOT
// protected from swap or core dumps. This is explicit configuration only —
// integrators own how the setting is sourced (config file, flags, or their own
// environment wiring); nothing here reads environment variables. It must be
// enabled before the first secret Buffer allocation, repeat calls are
// idempotent, and calls on non-darwin platforms are rejected so production
// hardening stays fail-closed.
func EnableBestEffortDarwinOnly() error {
	return locked.SetBestEffortDarwinOnly()
}

// BestEffortDarwinOnlyEnabled reports whether best-effort darwin memory mode
// is active.
func BestEffortDarwinOnlyEnabled() bool {
	return locked.BestEffortEnabled()
}
