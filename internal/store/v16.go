package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Migration v16: shadow sessions have a row with indexed columns and their
// events a table that only grows. Before, a session was one JSON value in
// kv_state: each step wrote all of it again with its whole history, and a list or
// a count of live sessions read every session of every tenant.

// V16MigrationsSQL returns the statements of migration v16, the same for both
// databases. moveShadowSessions then moves what kv_state has.
func V16MigrationsSQL() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS shadow_sessions (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			created_by TEXT NOT NULL,
			app TEXT NOT NULL,
			state TEXT NOT NULL,
			branch TEXT NOT NULL DEFAULT '',
			live INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			promoted_at TEXT NOT NULL DEFAULT '',
			event_count BIGINT NOT NULL DEFAULT 0,
			head_hash TEXT NOT NULL DEFAULT '',
			body_json TEXT NOT NULL,
			detail_json TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_shadow_sessions_owner ON shadow_sessions(tenant_id, created_by, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_shadow_sessions_tenant ON shadow_sessions(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_shadow_sessions_live ON shadow_sessions(tenant_id, created_by, app, branch) WHERE live = 1`,
		`CREATE INDEX IF NOT EXISTS idx_shadow_sessions_promoted ON shadow_sessions(tenant_id, app, promoted_at) WHERE promoted_at <> ''`,
		`CREATE TABLE IF NOT EXISTS shadow_session_events (
			session_id TEXT NOT NULL REFERENCES shadow_sessions(id) ON DELETE RESTRICT,
			seq BIGINT NOT NULL,
			event_json TEXT NOT NULL,
			PRIMARY KEY (session_id, seq)
		)`,
	}
}

// migrationSteps are the parts of migrations that SQL alone cannot do. They run
// after the statements, in the same transaction.
var migrationSteps = map[int]func(context.Context, shadowTx) error{16: moveShadowSessions, 18: moveRateLimits}

// ShadowSession is the row of a shadow session. The columns are copies of what is
// in Body, for lookups: whoever writes a session derives them from it.
type ShadowSession struct {
	ID        string
	Tenant    string
	CreatedBy string
	App       string
	State     string
	// Branch is set while an unfinished session takes pushes.
	Branch string
	// Live is true until every copy of the session is gone. Live sessions count
	// against the limits.
	Live       bool
	CreatedAt  string
	UpdatedAt  string
	PromotedAt string // set when it promoted something
	// Events is the number of events and Head the hash of the last one.
	Events int
	Head   string
	// Body is the JSON of the session without its events and without Detail, the
	// large parts that lists do not show. Detail is written only when it changed.
	Body   string
	Detail string
	// History has the events, in order, where it was asked for. Writing a
	// session ignores it.
	History []string
}

// ShadowEvent is a signed event of a session, as the JSON that is stored, and
// its hash.
type ShadowEvent struct{ JSON, Hash string }

// ShadowLimits bound the live sessions. 0 means no limit.
type ShadowLimits struct{ PerPrincipal, PerTenant, Total int }

// ShadowLimitError says which limit has no place for a session, and how many
// live ones there are. Scope is "principal", "tenant", "total", or "branch" when
// the principal has an unfinished session for the branch.
type ShadowLimitError struct {
	Scope string
	Live  int
}

func (e *ShadowLimitError) Error() string {
	return fmt.Sprintf("store: %d live shadow sessions, limit of the %s reached", e.Live, e.Scope)
}

// ErrShadowSessionExists means that the ID of a new session is taken.
var ErrShadowSessionExists = errors.New("store: a shadow session with this ID exists")

// ShadowSessionFilter selects sessions. A nil tenant or creator selects those of
// all; an empty string selects those of nobody.
type ShadowSessionFilter struct {
	Tenant, CreatedBy *string
	App               string // empty: every app
	// Pushed selects the unfinished sessions that take pushes.
	Pushed bool
	// Detail also reads the large parts.
	Detail bool
}

// ShadowSessionStore is implemented by both backends.
type ShadowSessionStore interface {
	// CreateShadowSession stores a new session with its first events, if the
	// limits leave a place for it. Creations take turns, so the limits hold
	// however many come at once. The error is a *ShadowLimitError if they do not.
	CreateShadowSession(ctx context.Context, s ShadowSession, events []ShadowEvent, limits ShadowLimits) error
	// UpdateShadowSession changes a session and appends events, in one
	// transaction that holds the row. It sets Events and Head itself. With history
	// it reads the earlier events as well. When change returns an error, nothing
	// is written. change can be called more than once. ErrNotFound: there is no
	// such session.
	UpdateShadowSession(ctx context.Context, id string, history bool, change shadowChange) error
	// GetShadowSession reads a session, and with history its events as well.
	GetShadowSession(ctx context.Context, id string, history bool) (ShadowSession, error)
	// ListShadowSessions returns the selected sessions, newest first.
	ListShadowSessions(ctx context.Context, f ShadowSessionFilter) ([]ShadowSession, error)
	// ShadowPromotions returns when the sessions of an app were promoted.
	ShadowPromotions(ctx context.Context, tenant, app string) ([]string, error)
}

var (
	_ ShadowSessionStore = (*Store)(nil)
	_ ShadowSessionStore = (*PostgresStore)(nil)
)

const (
	shadowSessionColumns = `id, tenant_id, created_by, app, state, branch, live, created_at, updated_at, promoted_at, event_count, head_hash, body_json`
	insertShadowSession  = `INSERT INTO shadow_sessions (` + shadowSessionColumns + `, detail_json)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) ON CONFLICT (id) DO NOTHING`
	insertShadowEvent = `INSERT INTO shadow_session_events (session_id, seq, event_json) VALUES ($1, $2, $3)`
)

func liveFlag(b bool) int {
	if b {
		return 1
	}
	return 0
}

func scanShadowSession(scan func(...any) error, detail bool) (s ShadowSession, err error) {
	var live int
	dest := []any{&s.ID, &s.Tenant, &s.CreatedBy, &s.App, &s.State, &s.Branch, &live, &s.CreatedAt, &s.UpdatedAt, &s.PromotedAt, &s.Events, &s.Head, &s.Body}
	if detail {
		dest = append(dest, &s.Detail)
	}
	err = scan(dest...)
	s.Live = live == 1
	return s, err
}

func addShadowSession(ctx context.Context, tx shadowTx, s ShadowSession, events []ShadowEvent) error {
	if len(events) > 0 {
		s.Events, s.Head = len(events), events[len(events)-1].Hash
	}
	n, err := tx.exec(ctx, insertShadowSession, s.ID, s.Tenant, s.CreatedBy, s.App, s.State, s.Branch, liveFlag(s.Live),
		s.CreatedAt, s.UpdatedAt, s.PromotedAt, s.Events, s.Head, s.Body, s.Detail)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrShadowSessionExists
	}
	return addShadowEvents(ctx, tx, s.ID, 0, events)
}

// addShadowEvents appends events after the first have ones. The primary key
// refuses a second event with the same number, so a chain cannot fork.
func addShadowEvents(ctx context.Context, tx shadowTx, id string, have int, events []ShadowEvent) error {
	for i, ev := range events {
		if _, err := tx.exec(ctx, insertShadowEvent, id, have+i+1, ev.JSON); err != nil {
			return err
		}
	}
	return nil
}

func createShadowSession(ctx context.Context, tx shadowTx, s ShadowSession, events []ShadowEvent, limits ShadowLimits) error {
	count := func(where string, args ...any) (n int, err error) {
		err = tx.query(ctx, `SELECT COUNT(*) FROM shadow_sessions WHERE live = 1`+where, func(scan func(...any) error) error { return scan(&n) }, args...)
		return n, err
	}
	if s.Branch != "" {
		if n, err := count(` AND tenant_id = $1 AND created_by = $2 AND app = $3 AND branch = $4`, s.Tenant, s.CreatedBy, s.App, s.Branch); err != nil {
			return err
		} else if n > 0 {
			return &ShadowLimitError{Scope: "branch", Live: n}
		}
	}
	for _, l := range []struct {
		scope string
		limit int
		where string
		args  []any
	}{
		{"principal", limits.PerPrincipal, ` AND tenant_id = $1 AND created_by = $2`, []any{s.Tenant, s.CreatedBy}},
		{"tenant", limits.PerTenant, ` AND tenant_id = $1`, []any{s.Tenant}},
		{"total", limits.Total, ``, nil},
	} {
		if l.limit <= 0 {
			continue
		}
		if n, err := count(l.where, l.args...); err != nil {
			return err
		} else if n >= l.limit {
			return &ShadowLimitError{Scope: l.scope, Live: n}
		}
	}
	return addShadowSession(ctx, tx, s, events)
}

// shadowChange is the function that changes a session.
type shadowChange = func(cur ShadowSession) (ShadowSession, []ShadowEvent, error)

// updateShadowSession is UpdateShadowSession inside a transaction. lock is what
// the database needs after SELECT to keep the row.
func updateShadowSession(ctx context.Context, tx shadowTx, id, lock string, history bool, change shadowChange) error {
	cur, err := getShadowSession(ctx, tx, id, lock, history)
	if err != nil {
		return err
	}
	next, events, err := change(cur)
	if err != nil {
		return err
	}
	head := cur.Head
	if len(events) > 0 {
		head = events[len(events)-1].Hash
	}
	set := `tenant_id = $1, created_by = $2, app = $3, state = $4, branch = $5, live = $6, updated_at = $7, promoted_at = $8, event_count = $9, head_hash = $10, body_json = $11`
	args := []any{next.Tenant, next.CreatedBy, next.App, next.State, next.Branch, liveFlag(next.Live), next.UpdatedAt, next.PromotedAt, cur.Events + len(events), head, next.Body, id}
	where := ` WHERE id = $12`
	if next.Detail != cur.Detail {
		set += `, detail_json = $13`
		args = append(args, next.Detail)
	}
	if _, err := tx.exec(ctx, `UPDATE shadow_sessions SET `+set+where, args...); err != nil {
		return err
	}
	return addShadowEvents(ctx, tx, id, cur.Events, events)
}

func getShadowSession(ctx context.Context, tx shadowTx, id, lock string, history bool) (s ShadowSession, err error) {
	found := false
	if err := tx.query(ctx, `SELECT `+shadowSessionColumns+`, detail_json FROM shadow_sessions WHERE id = $1`+lock, func(scan func(...any) error) (err error) {
		found = true
		s, err = scanShadowSession(scan, true)
		return err
	}, id); err != nil {
		return s, err
	}
	if !found {
		return s, ErrNotFound
	}
	if !history {
		return s, nil
	}
	// Events are never changed or removed, so the first s.Events of them are what
	// belongs to the row, whatever was appended since.
	err = tx.query(ctx, `SELECT event_json FROM shadow_session_events WHERE session_id = $1 AND seq <= $2 ORDER BY seq`, func(scan func(...any) error) error {
		var raw string
		err := scan(&raw)
		s.History = append(s.History, raw)
		return err
	}, id, s.Events)
	if err == nil && len(s.History) != s.Events {
		err = fmt.Errorf("store: shadow session %s has %d of its %d events", id, len(s.History), s.Events)
	}
	return s, err
}

func listShadowSessions(ctx context.Context, tx shadowTx, f ShadowSessionFilter) (out []ShadowSession, err error) {
	columns, where, args := shadowSessionColumns, []string{}, []any{}
	if f.Detail {
		columns += `, detail_json`
	}
	only := func(column, value string) {
		args = append(args, value)
		where = append(where, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if f.Tenant != nil {
		only("tenant_id", *f.Tenant)
	}
	if f.CreatedBy != nil {
		only("created_by", *f.CreatedBy)
	}
	if f.App != "" {
		only("app", f.App)
	}
	if f.Pushed {
		where = append(where, `branch <> ''`)
	}
	q := `SELECT ` + columns + ` FROM shadow_sessions`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	err = tx.query(ctx, q+` ORDER BY created_at DESC, id`, func(scan func(...any) error) error {
		s, err := scanShadowSession(scan, f.Detail)
		out = append(out, s)
		return err
	}, args...)
	return out, err
}

func shadowPromotions(ctx context.Context, tx shadowTx, tenant, app string) (out []string, err error) {
	err = tx.query(ctx, `SELECT promoted_at FROM shadow_sessions WHERE tenant_id = $1 AND app = $2 AND promoted_at <> '' ORDER BY promoted_at`, func(scan func(...any) error) error {
		var at string
		err := scan(&at)
		out = append(out, at)
		return err
	}, tenant, app)
	return out, err
}

// The parts of a session that ShadowSession.Detail holds.
var shadowDetailKeys = []string{"changes", "last_verification", "last_replay"}

// moveShadowSessions moves the sessions of kv_state into their tables. Every
// value stays the JSON text that it was, because events and evidence are signed.
// A session that cannot be read keeps its text as its body: it stays unreadable
// and live, as before, and stops nobody from starting this version.
func moveShadowSessions(ctx context.Context, tx shadowTx) error {
	old := map[string]string{}
	if err := tx.query(ctx, `SELECT key, value_json FROM kv_state WHERE namespace = 'shadow_sessions'`, func(scan func(...any) error) error {
		var id, raw string
		err := scan(&id, &raw)
		old[id] = raw
		return err
	}); err != nil {
		return err
	}
	for id, raw := range old {
		s, events, err := splitShadowSession(id, raw)
		if err != nil {
			s, events = ShadowSession{ID: id, State: "unreadable", Live: true, Body: raw}, nil
		}
		if err := addShadowSession(ctx, tx, s, events); err != nil {
			return fmt.Errorf("move shadow session %s: %w", id, err)
		}
	}
	// The slots of the live sessions are what the rows say now.
	_, err := tx.exec(ctx, `DELETE FROM kv_state WHERE namespace IN ('shadow_sessions', 'shadow_quota')`)
	return err
}

func splitShadowSession(id, raw string) (ShadowSession, []ShadowEvent, error) {
	var c struct {
		Tenant    string `json:"tenant"`
		CreatedBy string `json:"created_by"`
		App       string `json:"app"`
		State     string `json:"state"`
		Branch    string `json:"branch"`
		GitRemote bool   `json:"git_remote"`
		CleanedUp bool   `json:"cleaned_up"`
		CreatedAt string `json:"created_at"`
		UpdatedAt string `json:"updated_at"`
		Receipt   *struct {
			At string `json:"promoted_at"`
		} `json:"receipt"`
	}
	parts := map[string]json.RawMessage{}
	if err := errors.Join(json.Unmarshal([]byte(raw), &c), json.Unmarshal([]byte(raw), &parts)); err != nil {
		return ShadowSession{}, nil, err
	}
	s := ShadowSession{ID: id, Tenant: c.Tenant, CreatedBy: c.CreatedBy, App: c.App, State: c.State, Live: !c.CleanedUp, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
	promoted := c.State == "PROMOTED" || c.State == "PROMOTED_PARTIAL"
	if c.GitRemote && !promoted && c.State != "DISCARDED" {
		s.Branch = c.Branch
	}
	if c.Receipt != nil && promoted {
		s.PromotedAt = c.Receipt.At
	}
	var events []ShadowEvent
	var list []json.RawMessage
	if ev := parts["events"]; ev != nil {
		if err := json.Unmarshal(ev, &list); err != nil {
			return ShadowSession{}, nil, err
		}
	}
	for _, ev := range list {
		var h struct {
			Hash string `json:"event_hash"`
		}
		if err := json.Unmarshal(ev, &h); err != nil {
			return ShadowSession{}, nil, err
		}
		events = append(events, ShadowEvent{JSON: string(ev), Hash: h.Hash})
	}
	delete(parts, "events")
	detail := map[string]json.RawMessage{}
	for _, key := range shadowDetailKeys {
		if v, ok := parts[key]; ok {
			detail[key] = v
			delete(parts, key)
		}
	}
	s.Body = joinRaw(parts)
	if len(detail) > 0 {
		s.Detail = joinRaw(detail)
	}
	return s, events, nil
}

// joinRaw writes an object without touching the text of its values, which
// json.Marshal would escape again.
func joinRaw(parts map[string]json.RawMessage) string {
	keys := make([]string, 0, len(parts))
	for k := range parts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		name, _ := json.Marshal(k)
		b.Write(name)
		b.WriteByte(':')
		b.Write(parts[k])
	}
	b.WriteByte('}')
	return b.String()
}

// CreateShadowSession implements ShadowSessionStore.
func (s *Store) CreateShadowSession(ctx context.Context, n ShadowSession, events []ShadowEvent, limits ShadowLimits) error {
	return s.shadowWrite(ctx, func(tx shadowTx) error { return createShadowSession(ctx, tx, n, events, limits) })
}

// UpdateShadowSession implements ShadowSessionStore.
func (s *Store) UpdateShadowSession(ctx context.Context, id string, history bool, change shadowChange) error {
	return s.shadowWrite(ctx, func(tx shadowTx) error { return updateShadowSession(ctx, tx, id, "", history, change) })
}

// GetShadowSession implements ShadowSessionStore.
func (s *Store) GetShadowSession(ctx context.Context, id string, history bool) (out ShadowSession, err error) {
	err = retryBusy(ctx, func() error {
		out, err = getShadowSession(ctx, sqliteShadowTx{s.rdb}, id, "", history)
		return err
	})
	return out, err
}

// ListShadowSessions implements ShadowSessionStore.
func (s *Store) ListShadowSessions(ctx context.Context, f ShadowSessionFilter) (out []ShadowSession, err error) {
	err = retryBusy(ctx, func() error {
		out, err = listShadowSessions(ctx, sqliteShadowTx{s.rdb}, f)
		return err
	})
	return out, err
}

// ShadowPromotions implements ShadowSessionStore.
func (s *Store) ShadowPromotions(ctx context.Context, tenant, app string) (out []string, err error) {
	err = retryBusy(ctx, func() error {
		out, err = shadowPromotions(ctx, sqliteShadowTx{s.rdb}, tenant, app)
		return err
	})
	return out, err
}

// pgShadowCreateLock makes the creations of sessions take turns ("seigshad").
const pgShadowCreateLock int64 = 0x73656967_73686164

// CreateShadowSession implements ShadowSessionStore on PostgreSQL.
func (p *PostgresStore) CreateShadowSession(ctx context.Context, n ShadowSession, events []ShadowEvent, limits ShadowLimits) error {
	return p.shadowWrite(ctx, func(tx shadowTx) error {
		if _, err := tx.exec(ctx, `SELECT pg_advisory_xact_lock($1)`, pgShadowCreateLock); err != nil {
			return err
		}
		return createShadowSession(ctx, tx, n, events, limits)
	})
}

// UpdateShadowSession implements ShadowSessionStore on PostgreSQL.
func (p *PostgresStore) UpdateShadowSession(ctx context.Context, id string, history bool, change shadowChange) error {
	return p.shadowWrite(ctx, func(tx shadowTx) error { return updateShadowSession(ctx, tx, id, " FOR UPDATE", history, change) })
}

// GetShadowSession implements ShadowSessionStore on PostgreSQL.
func (p *PostgresStore) GetShadowSession(ctx context.Context, id string, history bool) (out ShadowSession, err error) {
	err = p.shadowRead(ctx, func(tx shadowTx) error {
		out, err = getShadowSession(ctx, tx, id, "", history)
		return err
	})
	return out, err
}

// ListShadowSessions implements ShadowSessionStore on PostgreSQL.
func (p *PostgresStore) ListShadowSessions(ctx context.Context, f ShadowSessionFilter) (out []ShadowSession, err error) {
	err = p.shadowRead(ctx, func(tx shadowTx) error {
		out, err = listShadowSessions(ctx, tx, f)
		return err
	})
	return out, err
}

// ShadowPromotions implements ShadowSessionStore on PostgreSQL.
func (p *PostgresStore) ShadowPromotions(ctx context.Context, tenant, app string) (out []string, err error) {
	err = p.shadowRead(ctx, func(tx shadowTx) error {
		out, err = shadowPromotions(ctx, tx, tenant, app)
		return err
	})
	return out, err
}
