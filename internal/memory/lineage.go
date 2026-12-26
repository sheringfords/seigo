package memory

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// lineageLive is shared by every inference read and summary admission. The
// visiting set rejects cycles; memoization bounds work on shared ancestors.
func lineageLive(all []Entry, extra func(Entry) bool) func(string) bool {
	byID := map[string]Entry{}
	for _, e := range all {
		byID[e.ID] = e
	}
	done, visiting := map[string]bool{}, map[string]bool{}
	var live func(string) bool
	live = func(id string) bool {
		if result, ok := done[id]; ok {
			return result
		}
		e, ok := byID[id]
		if !ok || visiting[id] || e.Quarantined || (extra != nil && !extra(e)) {
			return false
		}
		visiting[id] = true
		result := true
		for _, parent := range e.DerivedFrom {
			if !live(parent) {
				result = false
				break
			}
		}
		delete(visiting, id)
		done[id] = result
		return result
	}
	return live
}
func quarantineDescendants(s *state) {
	live := lineageLive(s.Entries, nil)
	invalid := map[string]bool{}
	for _, e := range s.Entries {
		if !grounded(e) && !live(e.ID) {
			invalid[e.ID] = true
		}
	}
	for i := range s.Entries {
		if invalid[s.Entries[i].ID] {
			s.Entries[i].Quarantined = true
		}
	}
}

// AuthenticatedOrigin has no caller-selected component. Rotating sessions,
// payload origins, run IDs, or provenance labels cannot create new cap slots.
func AuthenticatedOrigin(tenant, principal string) string {
	return "principal:" + url.PathEscape(tenant) + "/" + url.PathEscape(principal)
}
func (m *Store) recordRead(ctx context.Context, tenant, principal, session string, entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	if session == "" {
		session = "principal:" + principal
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ID)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if audit, ok := m.be.(store.MemoryAuditStore); ok {
		return audit.RecordMemoryRead(ctx, tenant, principal, session, ids, now)
	}
	return m.update(ctx, func(s *state) error {
		for _, id := range ids {
			if !lineageLive(s.Entries, nil)(id) {
				return ErrRolledBack
			}
			found := false
			for _, r := range s.Reads {
				if r.Principal == principal && r.SessionID == session && r.MemoryID == id {
					found = true
					break
				}
			}
			if !found {
				s.Reads = append(s.Reads, store.MemoryInfluence{Principal: principal, SessionID: session, MemoryID: id, FirstReadAt: now})
			}
		}
		return nil
	})
}
func (m *Store) RevokeOrigin(ctx context.Context, tenant, origin, actor string, id *proof.Identity) (proof.Event, error) {
	if origin == "" || len(origin) > 1024 {
		return proof.Event{}, ErrInvalidEntry
	}
	if audit, ok := m.be.(store.MemoryAuditStore); ok {
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return proof.Event{}, err
		}
		return audit.RevokeMemoryOrigin(ctx, tenant, origin, id, actor, time.Now().UTC().Format(time.RFC3339Nano))
	}
	// Source revocation needs a durable indexed backend and an atomic signed
	// record. A host using only the compatibility KV API must not claim success.
	return proof.Event{}, errors.New("source revocation requires indexed storage")
}
func (m *Store) Influence(ctx context.Context, tenant, origin string) ([]store.MemoryInfluence, error) {
	if origin == "" || len(origin) > 1024 {
		return nil, ErrInvalidEntry
	}
	if audit, ok := m.be.(store.MemoryAuditStore); ok {
		return audit.MemoryInfluence(ctx, tenant, origin)
	}
	return nil, errors.New("influence audit requires indexed storage")
}
