package secret

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// pruneTarget is one Pruner-capable adaptor resolved for retention
// enforcement, carrying the policy that module adaptor declared.
type pruneTarget struct {
	name   string
	ref    Ref
	pruner Pruner
	policy RetentionPolicy
}

// resolvePruneTargets resolves the deduplicated list of Pruner-capable
// adaptors for Prune, using the same target-name semantics as Rotate:
// explicit targets first, then ref.Adaptor, then the Hub default.
func (h *Hub) resolvePruneTargets(ref Ref, targets []string) ([]pruneTarget, error) {
	names, err := h.resolveTargetNames(ref, targets)
	if err != nil {
		return nil, err
	}
	resolved := make([]pruneTarget, 0, len(names))
	for _, name := range names {
		if _, err := h.reg.resolve(Ref{Adaptor: name, Key: ref.Key}); err != nil {
			return nil, err
		}
		cs, ok := h.reg.capabilitiesFor(name)
		if !ok || cs.pruner == nil {
			return nil, fmt.Errorf("%w: %q", ErrPrunerNotSupported, name)
		}
		resolved = append(resolved, pruneTarget{
			name:   name,
			ref:    Ref{Adaptor: name, Key: ref.Key},
			pruner: cs.pruner,
			policy: cs.retention,
		})
	}
	return resolved, nil
}

// validateVersionOrder enforces the oldest-first ListVersions contract when
// the backend reports creation times: a non-zero CreatedAt that is earlier
// than a previously observed non-zero CreatedAt means the list is misordered
// (e.g. newest-first). The Hub then fails closed before deleting anything.
// Versions with unknown age are skipped; pure contract enforcement still
// relies on the adaptor honoring oldest-first when no timestamps exist.
func validateVersionOrder(infos []VersionInfo) error {
	var last time.Time
	for _, info := range infos {
		if info.CreatedAt.IsZero() {
			continue
		}
		if !last.IsZero() && info.CreatedAt.Before(last) {
			return fmt.Errorf("%w: version %q is older than a previously listed version", ErrInvalidVersionOrder, info.ID)
		}
		last = info.CreatedAt
	}
	return nil
}

// pruneVersions deletes backend versions of targetRef according to the
// Hub's retention policy, reporting the deleted version identifiers in
// deletion order. The version list contract is oldest first, so the count
// window is the tail. The newest version (the live value) is never retired
// for age reasons: even when MaxAge has elapsed for every version, the
// latest stays readable. A version is retired when it falls outside the
// newest KeepVersions window OR when its backend-reported age exceeds
// MaxAge; versions with unknown age are never retired for age reasons.
// Individual deletion failures are joined and reported after the remaining
// stale versions have still been attempted.
func (h *Hub) pruneVersions(ctx context.Context, targetRef Ref, pruner Pruner, policy RetentionPolicy) ([]string, error) {
	if !policy.active() {
		return nil, nil
	}
	infos, err := pruner.ListVersions(ctx, targetRef)
	if err != nil {
		return nil, fmt.Errorf("secret: %s: list versions: %w", formatRef(targetRef), err)
	}
	if err := validateVersionOrder(infos); err != nil {
		return nil, fmt.Errorf("secret: %s: %w", formatRef(targetRef), err)
	}
	if len(infos) == 0 {
		return nil, nil
	}
	keep := policy.KeepVersions
	now := time.Now()
	latest := len(infos) - 1
	var stale []VersionInfo
	for i, info := range infos {
		if i == latest {
			// Never retire the newest version: a key that has not rotated
			// within MaxAge must still have a readable latest value.
			continue
		}
		beyondCount := keep > 0 && i < len(infos)-keep
		expired := policy.MaxAge > 0 && !info.CreatedAt.IsZero() && now.Sub(info.CreatedAt) > policy.MaxAge
		if beyondCount || expired {
			stale = append(stale, info)
		}
	}
	if len(stale) == 0 {
		return nil, nil
	}
	deleted := make([]string, 0, len(stale))
	var errs []error
	for _, info := range stale {
		delErr := pruner.DeleteVersion(ctx, targetRef, info.ID)
		if delErr != nil {
			errs = append(errs, fmt.Errorf("secret: %s: delete version %q: %w", formatRef(targetRef), info.ID, delErr))
			h.RecordAudit(ctx, NewAuditEvent(AuditActionPrune, Ref{Adaptor: targetRef.Adaptor, Key: targetRef.Key, Version: info.ID}, "", AuditOutcomeFailure, delErr))
			continue
		}
		deleted = append(deleted, info.ID)
		h.RecordAudit(ctx, NewAuditEvent(AuditActionPrune, Ref{Adaptor: targetRef.Adaptor, Key: targetRef.Key, Version: info.ID}, "", AuditOutcomeSuccess, nil))
	}
	if len(errs) > 0 {
		return deleted, errors.Join(errs...)
	}
	return deleted, nil
}

// enforceRetention applies the target module adaptor's declared retention
// policy to one write target after a successful Put. It is a no-op when the
// backend lacks the Pruner capability or declares an inactive policy: an
// adaptor can never be forced into deletion it did not opt into. Errors never
// undo the already-committed write; Rotate/Relay surface them to the caller.
func (h *Hub) enforceRetention(ctx context.Context, targetRef Ref, name string) error {
	cs, ok := h.reg.capabilitiesFor(name)
	if !ok || cs.pruner == nil || !cs.retention.active() {
		return nil
	}
	pruneRef := Ref{Adaptor: name, Key: targetRef.Key}
	if _, err := h.pruneVersions(ctx, pruneRef, cs.pruner, cs.retention); err != nil {
		return fmt.Errorf("secret: %s: retention: %w", formatRef(pruneRef), err)
	}
	return nil
}

// Prune enforces the retention policies declared by the targeted module
// adaptors for ref immediately, instead of waiting for the next Rotate/Relay
// or ticker tick. It is the manual and scheduled entry point (cron) for
// applying a newly configured module policy to backends that accumulated
// versions before the policy existed, and for catching up on versions that
// aged out under a TTL between writes.
//
// It returns the version identifiers deleted across all targets (in deletion
// order) and a joined error covering any per-version deletion failure.
// ErrRetentionPolicyNotConfigured is returned when none of the targeted
// Pruners declares an active policy; targets with an inactive policy are
// skipped when another target is active. ErrPrunerNotSupported when a target
// lacks the capability.
func (h *Hub) Prune(ctx context.Context, ref Ref, targets ...string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.closedErr(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(ref.Key) == "" {
		return nil, fmt.Errorf("secret: prune requires a non-empty ref.Key: %w", envelope.ErrInvalidSecretKey)
	}

	pruneTargets, err := h.resolvePruneTargets(ref, targets)
	if err != nil {
		return nil, err
	}
	anyActive := false
	for _, t := range pruneTargets {
		if t.policy.active() {
			anyActive = true
			break
		}
	}
	if !anyActive {
		return nil, ErrRetentionPolicyNotConfigured
	}

	var deletedAll []string
	var errs []error
	for _, t := range pruneTargets {
		h.trackRef(t.name, t.ref.Key)
		if !t.policy.active() {
			continue
		}
		deleted, err := h.pruneVersions(ctx, t.ref, t.pruner, t.policy)
		deletedAll = append(deletedAll, deleted...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return deletedAll, err
	}
	return deletedAll, nil
}
