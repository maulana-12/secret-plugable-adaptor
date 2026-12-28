package secret

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/internal/envelope"
)

// pruneTarget is one VersionStore-capable vault adaptor resolved for
// lifecycle pruning against a module's LifecyclePolicy.
type pruneTarget struct {
	name   string
	ref    Ref
	store  VersionStore
	policy LifecyclePolicy
}

// validateVersionOrder enforces the oldest-first ListVersions contract when
// the backend reports creation times: a non-zero CreatedAt that is earlier
// than a previously observed non-zero CreatedAt means the list is misordered
// (e.g. newest-first). The Hub then fails closed before deleting anything.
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
// owning module's LifecyclePolicy (MaxKeep & GraceTTL). The version list
// contract is oldest first, so the newest (latest) version is always
// protected. Retired versions are deleted when they fall outside the
// newest MaxKeep window OR when their age exceeds GraceTTL. Versions with
// unknown CreatedAt are never retired for GraceTTL reasons.
func (h *Hub) pruneVersions(ctx context.Context, targetRef Ref, store VersionStore, policy LifecyclePolicy) ([]string, error) {
	if policy.MaxKeep < 1 && policy.GraceTTL == 0 {
		return nil, nil
	}
	infos, err := store.ListVersions(ctx, targetRef)
	if err != nil {
		return nil, fmt.Errorf("secret: %s: list versions: %w", formatRef(targetRef), err)
	}
	if err := validateVersionOrder(infos); err != nil {
		return nil, fmt.Errorf("secret: %s: %w", formatRef(targetRef), err)
	}
	if len(infos) == 0 {
		return nil, nil
	}
	keep := policy.MaxKeep
	now := time.Now()
	latest := len(infos) - 1
	var stale []VersionInfo
	for i, info := range infos {
		if i == latest {
			// Never retire the newest version.
			continue
		}
		beyondCount := keep > 0 && i < len(infos)-keep
		expired := policy.GraceTTL > 0 && !info.CreatedAt.IsZero() && now.Sub(info.CreatedAt) > policy.GraceTTL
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
		delErr := store.DeleteVersion(ctx, targetRef, info.ID)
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

// enforceRetention applies the owning module's LifecyclePolicy for
// targetRef when registered. If no module owns targetRef, it is a no-op.
// If the owning module requires GraceTTL > 0 and the vault lacks
// VersionStore, it fails closed with ErrVersionStoreNotSupported.
func (h *Hub) enforceRetention(ctx context.Context, targetRef Ref, name string) error {
	pruneRef := Ref{Adaptor: name, Key: targetRef.Key}
	entry, ok := h.reg.resolveOpByRef(pruneRef)
	if !ok {
		return nil
	}
	cs, ok := h.reg.capabilitiesFor(name)
	if !ok || cs.versionStore == nil {
		if entry.lifecycle.GraceTTL > 0 || entry.lifecycle.TTL > 0 {
			return fmt.Errorf("secret: %s: %w", formatRef(pruneRef), ErrVersionStoreNotSupported)
		}
		return nil
	}
	if _, err := h.pruneVersions(ctx, pruneRef, cs.versionStore, entry.lifecycle); err != nil {
		return fmt.Errorf("secret: %s: retention: %w", formatRef(pruneRef), err)
	}
	return nil
}

// Prune enforces the owning module's LifecyclePolicy (MaxKeep & GraceTTL)
// for ref immediately across the resolved vault target(s). It fails
// closed with ErrOpNotFound when no module owns ref, and with
// ErrVersionStoreNotSupported when a target lacks VersionStore.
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

	names, err := h.resolveTargetNames(ref, targets)
	if err != nil {
		return nil, err
	}
	pruneTargets := make([]pruneTarget, 0, len(names))
	for _, name := range names {
		if _, err := h.reg.resolve(Ref{Adaptor: name, Key: ref.Key}); err != nil {
			return nil, err
		}
		targetRef := Ref{Adaptor: name, Key: ref.Key}
		// Resolve the owning module per target so one module's lifecycle
		// policy can never be applied to a different module's vault secret.
		entry, ok := h.reg.resolveOpByRef(targetRef)
		if !ok {
			return nil, fmt.Errorf("%w: no module registered for ref %s", ErrOpNotFound, formatRef(targetRef))
		}
		cs, ok := h.reg.capabilitiesFor(name)
		if !ok || cs.versionStore == nil {
			return nil, fmt.Errorf("%w: %q", ErrVersionStoreNotSupported, name)
		}
		pruneTargets = append(pruneTargets, pruneTarget{
			name:   name,
			ref:    targetRef,
			store:  cs.versionStore,
			policy: entry.lifecycle,
		})
	}

	var deletedAll []string
	var errs []error
	for _, t := range pruneTargets {
		h.trackRef(t.name, t.ref.Key)
		deleted, err := h.pruneVersions(ctx, t.ref, t.store, t.policy)
		deletedAll = append(deletedAll, deleted...)
		if err != nil {
			errs = append(errs, err)
			h.RecordAudit(ctx, NewAuditEvent(AuditActionPrune, t.ref, "", AuditOutcomeFailure, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return deletedAll, err
	}
	return deletedAll, nil
}
