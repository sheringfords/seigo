package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// How a session is stored: a row with its state (store.ShadowSession), and one
// row per event that is written once. Session.Events has the history only where a
// caller asked for it; Session.chain always knows where the next event goes.

// chain is the end of a session's hash chain, and the events that are not stored
// yet.
type chain struct {
	n     int    // number of events
	head  string // hash of the last one
	fresh []store.ShadowEvent
}

// body is what a list of sessions needs. The fields that it hides are stored
// elsewhere: the events in their table and the others in detail.
type body struct {
	*Session
	Events  *struct{} `json:"events,omitempty"`
	Changes *struct{} `json:"changes,omitempty"`
	Report  *struct{} `json:"last_verification,omitempty"`
	Replay  *struct{} `json:"last_replay,omitempty"`
}

type detail struct {
	Changes []Change      `json:"changes,omitempty"`
	Report  *Report       `json:"last_verification,omitempty"`
	Replay  *ReplayReport `json:"last_replay,omitempty"`
}

func (s *Session) row() (store.ShadowSession, error) {
	r := store.ShadowSession{ID: s.ID, Tenant: s.Tenant, CreatedBy: s.CreatedBy, App: s.App, State: s.State,
		Live: !s.CleanedUp, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt}
	if s.GitRemote && !s.finished() {
		r.Branch = s.Branch
	}
	if s.Receipt != nil && (s.State == StatePromoted || s.State == StatePartial) {
		r.PromotedAt = s.Receipt.PromotedAt
	}
	raw, err := json.Marshal(body{Session: s})
	if err != nil {
		return r, err
	}
	r.Body = string(raw)
	if raw, err = json.Marshal(detail{s.Changes, s.Report, s.Replay}); err != nil {
		return r, err
	}
	if r.Detail = string(raw); r.Detail == "{}" {
		r.Detail = ""
	}
	return r, nil
}

func sessionFrom(r store.ShadowSession) (*Session, error) {
	s := &Session{}
	err := json.Unmarshal([]byte(r.Body), s)
	if err == nil && r.Detail != "" {
		err = json.Unmarshal([]byte(r.Detail), s)
	}
	for _, raw := range r.History {
		var ev proof.Event
		err = errors.Join(err, json.Unmarshal([]byte(raw), &ev))
		s.Events = append(s.Events, ev)
	}
	if err != nil {
		return nil, fmt.Errorf("shadow: session %s is unreadable", r.ID)
	}
	s.chain = chain{n: r.Events, head: r.Head}
	return s, nil
}

func readSession(ctx context.Context, st store.ShadowSessionStore, id string, history bool) (*Session, error) {
	r, err := st.GetShadowSession(ctx, id, history)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return sessionFrom(r)
}

func listSessions(ctx context.Context, st store.ShadowSessionStore, f store.ShadowSessionFilter) ([]*Session, error) {
	rows, err := st.ListShadowSessions(ctx, f)
	if err != nil {
		return nil, err
	}
	out := make([]*Session, len(rows))
	for i, r := range rows {
		if out[i], err = sessionFrom(r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// update changes the stored session atomically and returns it with its history.
// With a nonce it also checks that the caller's operation still owns the session.
func (m *Manager) update(ctx context.Context, id, nonce string, fn func(*Session) error) (*Session, error) {
	return m.write(ctx, id, nonce, true, fn)
}

// change is update for steps whose caller does not show the session: it does not
// read the history, so it costs the same however long that is.
func (m *Manager) change(ctx context.Context, id, nonce string, fn func(*Session) error) error {
	_, err := m.write(ctx, id, nonce, false, fn)
	return err
}

func (m *Manager) write(ctx context.Context, id, nonce string, history bool, fn func(*Session) error) (*Session, error) {
	var out *Session
	err := m.Store.UpdateShadowSession(ctx, id, history, func(cur store.ShadowSession) (store.ShadowSession, []store.ShadowEvent, error) {
		s, err := sessionFrom(cur)
		if err != nil {
			return cur, nil, err
		}
		if nonce != "" && (s.Op == nil || s.Op.Nonce != nonce) {
			return cur, nil, ErrBusy
		}
		if err := fn(s); err != nil {
			return cur, nil, err
		}
		s.UpdatedAt = m.timestamp()
		out = s
		next, err := s.row()
		return next, s.chain.fresh, err
	})
	if errors.Is(err, store.ErrNotFound) {
		err = ErrNotFound
	}
	if out != nil {
		out.chain.fresh = nil
	}
	return out, err
}

// event appends to the session's signed hash chain.
func (m *Manager) event(s *Session, kind, actor, summary string, details map[string]any) error {
	ev, err := m.Identity.SignEvent(proof.Event{Seq: s.chain.n + 1, RunID: s.ID, ActionName: "shadow:" + s.App, IdempotencyKey: s.ID,
		EventType: "shadow." + kind, TimestampUTC: m.timestamp(), Actor: actor, Summary: summary, Details: details, PreviousEventHash: s.chain.head})
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	s.Events = append(s.Events, ev)
	s.chain.n, s.chain.head = ev.Seq, ev.EventHash
	s.chain.fresh = append(s.chain.fresh, store.ShadowEvent{JSON: string(raw), Hash: ev.EventHash})
	return nil
}

// insert stores a new session. Every live session holds a copy of the repository
// and the database, so their number is limited: for the whole server, for a
// tenant and for a principal. The store counts them and takes the place in one
// transaction, so that many agents that create sessions at once cannot all see
// the last free place.
func (m *Manager) insert(ctx context.Context, s *Session) error {
	var limits config.ShadowLimits
	if m.Config != nil {
		limits = m.Config.Limits
	}
	r, err := s.row()
	if err != nil {
		return err
	}
	err = m.Store.CreateShadowSession(ctx, r, s.chain.fresh, store.ShadowLimits{
		PerPrincipal: limits.PerPrincipal(), PerTenant: limits.MaxLiveSessionsPerTenant, Total: limits.Total()})
	var full *store.ShadowLimitError
	if !errors.As(err, &full) {
		return err
	}
	switch full.Scope {
	case "branch": // two pushes of one new branch
		return fmt.Errorf("%w: another session of yours has this branch", ErrBusy)
	case "principal":
		return fmt.Errorf("%w: %s already has %d live sessions; discard some", ErrQuota, s.CreatedBy, full.Live)
	case "tenant":
		return fmt.Errorf("%w: the tenant already has %d live sessions; discard some", ErrQuota, full.Live)
	}
	return fmt.Errorf("%w: the server has no place for another session", ErrQuota)
}

// Stored reads a session without a manager, for offline export. The caller
// checks what it relies on: see Session.CheckReceipt.
func Stored(ctx context.Context, st store.Backend, id string) (*Session, error) {
	sessions, ok := st.(store.ShadowSessionStore)
	if !ok {
		return nil, ErrNotFound
	}
	return readSession(ctx, sessions, id, true)
}

// StoredAll reads every session, without its history, for the owner of the
// store. Unreadable ones are an error.
func StoredAll(ctx context.Context, st store.Backend) ([]*Session, error) {
	sessions, ok := st.(store.ShadowSessionStore)
	if !ok {
		return nil, nil
	}
	return listSessions(ctx, sessions, store.ShadowSessionFilter{Detail: true})
}
