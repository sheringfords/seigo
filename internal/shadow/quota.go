package shadow

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

// Every live session holds a copy of the repository and the database, so their
// number is limited: for the whole server, for a tenant and for a principal.
// The slots are one record that changes atomically; with a count alone, many
// agents that create sessions at once would all still see a free place.

const quotaNamespace = "shadow_quota"

// slot is the place of one session that is live or about to be recorded.
type slot struct {
	Tenant    string `json:"tenant"`
	Principal string `json:"principal"`
	// App and Branch belong to an unfinished session that takes pushes.
	App    string    `json:"app,omitempty"`
	Branch string    `json:"branch,omitempty"`
	At     time.Time `json:"at"`
}

func (s *Session) slot(at time.Time) slot {
	sl := slot{Tenant: s.Tenant, Principal: s.CreatedBy, At: at}
	if s.GitRemote && !s.finished() {
		sl.App, sl.Branch = s.App, s.Branch
	}
	return sl
}

// reserve takes a slot for a session that is not recorded yet. Slots of
// sessions that are gone are dropped here, so nothing has to give one back.
func (m *Manager) reserve(ctx context.Context, s *Session) error {
	recorded, err := m.Store.ListKV(ctx, kvNamespace)
	if err != nil {
		return err
	}
	now, live := m.Now(), map[string]slot{}
	for id, raw := range recorded {
		var old Session
		if err := json.Unmarshal(raw, &old); err != nil {
			return fmt.Errorf("shadow: session %s is unreadable", id)
		}
		if !old.CleanedUp {
			live[id] = old.slot(now)
		}
	}
	var limits config.ShadowLimits
	if m.Config != nil {
		limits = m.Config.Limits
	}
	return m.Store.UpdateKV(ctx, quotaNamespace, "live", func(cur []byte, exists bool) ([]byte, error) {
		slots := map[string]slot{}
		if exists {
			if err := json.Unmarshal(cur, &slots); err != nil {
				return nil, fmt.Errorf("shadow: the session slots are unreadable: %w", err)
			}
		}
		for id, sl := range slots {
			_, isRecorded := recorded[id]
			if _, isLive := live[id]; isRecorded && !isLive || !isRecorded && now.Sub(sl.At) > createTimeout {
				delete(slots, id)
			}
		}
		maps.Copy(slots, live)
		mine := s.slot(now)
		tenant, principal := 0, 0
		for _, sl := range slots {
			if sl.At = mine.At; mine.Branch != "" && sl == mine { // two pushes of one new branch
				return nil, fmt.Errorf("%w: another session of yours has this branch", ErrBusy)
			}
			if sl.Tenant == s.Tenant {
				tenant++
				if sl.Principal == s.CreatedBy {
					principal++
				}
			}
		}
		switch {
		case principal >= limits.PerPrincipal():
			return nil, fmt.Errorf("%w: %s already has %d live sessions; discard some", ErrQuota, s.CreatedBy, principal)
		case limits.MaxLiveSessionsPerTenant > 0 && tenant >= limits.MaxLiveSessionsPerTenant:
			return nil, fmt.Errorf("%w: the tenant already has %d live sessions; discard some", ErrQuota, tenant)
		case len(slots) >= limits.Total():
			return nil, fmt.Errorf("%w: the server has no place for another session", ErrQuota)
		}
		slots[s.ID] = mine
		return json.Marshal(slots)
	})
}
