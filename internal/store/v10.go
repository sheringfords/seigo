package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
)

// Migration v10 (Shadow Production): recorded read-only traffic, records of
// steward interventions, and the rules made from them. Every row belongs to
// one (tenant, app). The JSON columns are opaque to the store.

// V10MigrationsSQL returns the statements of migration v10. They are the same
// for SQLite and PostgreSQL and may run again.
func V10MigrationsSQL() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS shadow_traffic (
			tenant_id TEXT NOT NULL,
			app TEXT NOT NULL,
			id TEXT NOT NULL,
			pinned INTEGER NOT NULL,
			recorded_by TEXT NOT NULL,
			recorded_at TEXT NOT NULL,
			exchange_json TEXT NOT NULL,
			PRIMARY KEY (tenant_id, app, id)
		)`,
		`CREATE TABLE IF NOT EXISTS shadow_disengagements (
			tenant_id TEXT NOT NULL,
			app TEXT NOT NULL,
			id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			record_json TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id)
		)`,
		`CREATE TABLE IF NOT EXISTS shadow_rules (
			tenant_id TEXT NOT NULL,
			app TEXT NOT NULL,
			id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			rule_json TEXT NOT NULL,
			retired_by TEXT NOT NULL DEFAULT '',
			retired_at TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (tenant_id, id)
		)`,
	}
}

// ShadowTraffic is one recorded request with its expected answer. ID is a
// digest of the request. Times are fixed-width UTC, so they sort as text.
type ShadowTraffic struct {
	Tenant, App, ID        string
	Pinned                 bool // registered by a steward: never evicted
	RecordedBy, RecordedAt string
	JSON                   string
}

// ShadowRecord is a stored disengagement or rule.
type ShadowRecord = model.ShadowRecord

// ErrShadowPinnedFull means that an app holds the most pinned traffic allowed.
var ErrShadowPinnedFull = errors.New("store: too many pinned traffic fixtures")

// ShadowStore is implemented by both backends.
type ShadowStore interface {
	RuleStore

	// PutShadowTraffic stores t. A captured sample never replaces a pinned one,
	// and at most keep captured samples stay per app: when there are more, the
	// oldest of the principals that recorded the most go first, so that one
	// caller cannot flush what others recorded. A sample stays with the
	// principal that recorded it first. maxPinned limits pinned ones.
	PutShadowTraffic(ctx context.Context, t ShadowTraffic, keep, maxPinned int) error
	ListShadowTraffic(ctx context.Context, tenant, app string) ([]ShadowTraffic, error)
	DeleteShadowTraffic(ctx context.Context, tenant, app, id string) (bool, error)

	AddShadowDisengagement(ctx context.Context, r ShadowRecord) error
	GetShadowDisengagement(ctx context.Context, tenant, id string) (ShadowRecord, error)
	ListShadowDisengagements(ctx context.Context, tenant, app string) ([]ShadowRecord, error)

	// AddShadowRule stores a rule once: added is false when its ID exists.
	AddShadowRule(ctx context.Context, r ShadowRecord) (added bool, err error)
	GetShadowRule(ctx context.Context, tenant, id string) (ShadowRecord, error)
	// ListShadowRules returns active and retired rules, in ID order.
	ListShadowRules(ctx context.Context, tenant, app string) ([]ShadowRecord, error)
	// RetireShadowRule ends an active rule. It keeps the row.
	RetireShadowRule(ctx context.Context, tenant, id, by, at string) (bool, error)
}

var (
	_ ShadowStore = (*Store)(nil)
	_ ShadowStore = (*PostgresStore)(nil)
)

// shadowTx is what the queries below need of either database. Placeholders are
// written $1; SQLite reads them as ?1.
type shadowTx interface {
	exec(ctx context.Context, q string, args ...any) (int64, error)
	query(ctx context.Context, q string, row func(scan func(...any) error) error, args ...any) error
	// now is the clock that leases go by: that of the server on PostgreSQL. All
	// processes that share a SQLite database are on one machine, so there it is own.
	now(ctx context.Context, own time.Time) (time.Time, error)
}

// eventTx is a transaction that can also append signed events.
type eventTx interface {
	shadowTx
	append(ctx context.Context, id *proof.Identity, ev proof.Event) error
}

var dollarParam = regexp.MustCompile(`\$(\d+)`)

type sqliteShadowTx struct {
	c interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	}
}

func (t sqliteShadowTx) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := t.c.ExecContext(ctx, dollarParam.ReplaceAllString(q, "?$1"), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t sqliteShadowTx) query(ctx context.Context, q string, row func(func(...any) error) error, args ...any) error {
	rows, err := t.c.QueryContext(ctx, dollarParam.ReplaceAllString(q, "?$1"), args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := row(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (t sqliteShadowTx) now(_ context.Context, own time.Time) (time.Time, error) {
	return own.UTC(), nil
}

// pgShadowTx runs statements in a transaction, or each on its own on the pool.
type pgShadowTx struct{ tx pgStatements }

func (t pgShadowTx) now(ctx context.Context, _ time.Time) (now time.Time, err error) {
	err = t.query(ctx, `SELECT clock_timestamp()`, func(scan func(...any) error) error { return scan(&now) })
	return now.UTC(), err
}

type pgStatements interface {
	Exec(ctx context.Context, q string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, q string, args ...any) (pgx.Rows, error)
}

func (t pgShadowTx) exec(ctx context.Context, q string, args ...any) (int64, error) {
	tag, err := t.tx.Exec(ctx, q, args...)
	return tag.RowsAffected(), err
}

func (t pgShadowTx) query(ctx context.Context, q string, row func(func(...any) error) error, args ...any) error {
	rows, err := t.tx.Query(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) shadowWrite(ctx context.Context, fn func(shadowTx) error) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error { return fn(sqliteShadowTx{conn}) })
}

func (s *Store) eventWrite(ctx context.Context, fn func(eventTx) error) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error { return fn(sqliteEventTx{sqliteShadowTx{conn}, conn}) })
}

func (p *PostgresStore) eventWrite(ctx context.Context, fn func(eventTx) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error { return fn(pgEventTx{pgShadowTx{tx}, tx}) })
}

func (s *Store) shadowRead(_ context.Context, fn func(shadowTx) error) error {
	return fn(sqliteShadowTx{s.rdb})
}

func (p *PostgresStore) shadowWrite(ctx context.Context, fn func(shadowTx) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error { return fn(pgShadowTx{tx}) })
}

func (p *PostgresStore) shadowRead(ctx context.Context, fn func(shadowTx) error) error {
	return p.shadowWrite(ctx, fn)
}

type shadowRunner func(ctx context.Context, fn func(shadowTx) error) error

func putShadowTraffic(ctx context.Context, read, write shadowRunner, t ShadowTraffic, keep, maxPinned int) error {
	// Most reads repeat an answer that is already stored: do not write then.
	same := false
	err := read(ctx, func(tx shadowTx) error {
		same = false
		return tx.query(ctx, `SELECT pinned, exchange_json FROM shadow_traffic WHERE tenant_id = $1 AND app = $2 AND id = $3`,
			func(scan func(...any) error) error {
				var pinned int
				var raw string
				err := scan(&pinned, &raw)
				same = !t.Pinned && (pinned == 1 || raw == t.JSON)
				return err
			}, t.Tenant, t.App, t.ID)
	})
	if err != nil || same {
		return err
	}
	return write(ctx, func(tx shadowTx) error {
		if _, err := tx.exec(ctx, `INSERT INTO shadow_traffic (tenant_id, app, id, pinned, recorded_by, recorded_at, exchange_json)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, app, id) DO UPDATE SET pinned = excluded.pinned,
				recorded_by = CASE WHEN excluded.pinned = 1 THEN excluded.recorded_by ELSE shadow_traffic.recorded_by END,
				recorded_at = excluded.recorded_at, exchange_json = excluded.exchange_json
			WHERE shadow_traffic.pinned <= excluded.pinned`,
			t.Tenant, t.App, t.ID, boolInt(t.Pinned), t.RecordedBy, t.RecordedAt, t.JSON); err != nil {
			return err
		}
		if t.Pinned {
			var n int
			if err := tx.query(ctx, `SELECT COUNT(*) FROM shadow_traffic WHERE tenant_id = $1 AND app = $2 AND pinned = 1`,
				func(scan func(...any) error) error { return scan(&n) }, t.Tenant, t.App); err != nil {
				return err
			}
			if n > maxPinned {
				return ErrShadowPinnedFull
			}
			return nil
		}
		// age ranks each principal's samples, newest first; the best keep ranks stay.
		_, err := tx.exec(ctx, `DELETE FROM shadow_traffic WHERE tenant_id = $1 AND app = $2 AND pinned = 0 AND id IN (
			SELECT id FROM (SELECT id, ROW_NUMBER() OVER (ORDER BY age, recorded_at DESC, id) AS place FROM (
				SELECT id, recorded_at, ROW_NUMBER() OVER (PARTITION BY recorded_by ORDER BY recorded_at DESC, id) AS age
				FROM shadow_traffic WHERE tenant_id = $1 AND app = $2 AND pinned = 0) AS a) AS b
			WHERE place > $3)`, t.Tenant, t.App, keep)
		return err
	})
}

func listShadowTraffic(ctx context.Context, read shadowRunner, tenant, app string) ([]ShadowTraffic, error) {
	var out []ShadowTraffic
	err := read(ctx, func(tx shadowTx) error {
		out = nil
		return tx.query(ctx, `SELECT id, pinned, recorded_by, recorded_at, exchange_json FROM shadow_traffic
			WHERE tenant_id = $1 AND app = $2 ORDER BY id`, func(scan func(...any) error) error {
			t := ShadowTraffic{Tenant: tenant, App: app}
			var pinned int
			if err := scan(&t.ID, &pinned, &t.RecordedBy, &t.RecordedAt, &t.JSON); err != nil {
				return err
			}
			t.Pinned = pinned == 1
			out = append(out, t)
			return nil
		}, tenant, app)
	})
	return out, err
}

func shadowExec(ctx context.Context, write shadowRunner, q string, args ...any) (bool, error) {
	var n int64
	err := write(ctx, func(tx shadowTx) (err error) {
		n, err = tx.exec(ctx, q, args...)
		return err
	})
	return n > 0, err
}

const (
	selectDisengagements = `SELECT app, id, created_at, record_json, '', '', '', '', '' FROM shadow_disengagements WHERE tenant_id = $1 `
	selectShadowRules    = `SELECT app, id, created_at, rule_json, retired_by, retired_at, mode, mode_by, mode_at FROM shadow_rules WHERE tenant_id = $1 `
	insertDisengagement  = `INSERT INTO shadow_disengagements (tenant_id, app, id, created_at, record_json) VALUES ($1, $2, $3, $4, $5)`
	insertShadowRule     = `INSERT INTO shadow_rules (tenant_id, app, id, created_at, rule_json, mode) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`
	deleteShadowTraffic  = `DELETE FROM shadow_traffic WHERE tenant_id = $1 AND app = $2 AND id = $3`
	retireShadowRule     = `UPDATE shadow_rules SET retired_by = $3, retired_at = $4 WHERE tenant_id = $1 AND id = $2 AND retired_at = ''`
)

func ruleMode(mode string) string {
	if mode == "" {
		return "enforce"
	}
	return mode
}

func shadowRecords(ctx context.Context, read shadowRunner, q, tenant, arg string) ([]ShadowRecord, error) {
	var out []ShadowRecord
	err := read(ctx, func(tx shadowTx) error {
		out = nil
		return tx.query(ctx, q, func(scan func(...any) error) error {
			r := ShadowRecord{Tenant: tenant}
			if err := scan(&r.App, &r.ID, &r.CreatedAt, &r.JSON, &r.RetiredBy, &r.RetiredAt, &r.Mode, &r.ModeBy, &r.ModeAt); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		}, tenant, arg)
	})
	return out, err
}

func oneShadowRecord(rs []ShadowRecord, err error) (ShadowRecord, error) {
	if err != nil {
		return ShadowRecord{}, err
	}
	if len(rs) == 0 {
		return ShadowRecord{}, ErrNotFound
	}
	return rs[0], nil
}

func (s *Store) PutShadowTraffic(ctx context.Context, t ShadowTraffic, keep, maxPinned int) error {
	return putShadowTraffic(ctx, s.shadowRead, s.shadowWrite, t, keep, maxPinned)
}
func (s *Store) ListShadowTraffic(ctx context.Context, tenant, app string) ([]ShadowTraffic, error) {
	return listShadowTraffic(ctx, s.shadowRead, tenant, app)
}
func (s *Store) DeleteShadowTraffic(ctx context.Context, tenant, app, id string) (bool, error) {
	return shadowExec(ctx, s.shadowWrite, deleteShadowTraffic, tenant, app, id)
}
func (s *Store) AddShadowDisengagement(ctx context.Context, r ShadowRecord) error {
	_, err := shadowExec(ctx, s.shadowWrite, insertDisengagement, r.Tenant, r.App, r.ID, r.CreatedAt, r.JSON)
	return err
}
func (s *Store) GetShadowDisengagement(ctx context.Context, tenant, id string) (ShadowRecord, error) {
	return oneShadowRecord(shadowRecords(ctx, s.shadowRead, selectDisengagements+`AND id = $2`, tenant, id))
}
func (s *Store) ListShadowDisengagements(ctx context.Context, tenant, app string) ([]ShadowRecord, error) {
	return shadowRecords(ctx, s.shadowRead, selectDisengagements+`AND app = $2 ORDER BY created_at DESC, id`, tenant, app)
}
func (s *Store) AddShadowRule(ctx context.Context, r ShadowRecord) (bool, error) {
	return shadowExec(ctx, s.shadowWrite, insertShadowRule, r.Tenant, r.App, r.ID, r.CreatedAt, r.JSON, ruleMode(r.Mode))
}
func (s *Store) GetShadowRule(ctx context.Context, tenant, id string) (ShadowRecord, error) {
	return oneShadowRecord(shadowRecords(ctx, s.shadowRead, selectShadowRules+`AND id = $2`, tenant, id))
}
func (s *Store) ListShadowRules(ctx context.Context, tenant, app string) ([]ShadowRecord, error) {
	return shadowRecords(ctx, s.shadowRead, selectShadowRules+`AND app = $2 ORDER BY id`, tenant, app)
}
func (s *Store) RetireShadowRule(ctx context.Context, tenant, id, by, at string) (bool, error) {
	return shadowExec(ctx, s.shadowWrite, retireShadowRule, tenant, id, by, at)
}

func (p *PostgresStore) PutShadowTraffic(ctx context.Context, t ShadowTraffic, keep, maxPinned int) error {
	return putShadowTraffic(ctx, p.shadowRead, p.shadowWrite, t, keep, maxPinned)
}
func (p *PostgresStore) ListShadowTraffic(ctx context.Context, tenant, app string) ([]ShadowTraffic, error) {
	return listShadowTraffic(ctx, p.shadowRead, tenant, app)
}
func (p *PostgresStore) DeleteShadowTraffic(ctx context.Context, tenant, app, id string) (bool, error) {
	return shadowExec(ctx, p.shadowWrite, deleteShadowTraffic, tenant, app, id)
}
func (p *PostgresStore) AddShadowDisengagement(ctx context.Context, r ShadowRecord) error {
	_, err := shadowExec(ctx, p.shadowWrite, insertDisengagement, r.Tenant, r.App, r.ID, r.CreatedAt, r.JSON)
	return err
}
func (p *PostgresStore) GetShadowDisengagement(ctx context.Context, tenant, id string) (ShadowRecord, error) {
	return oneShadowRecord(shadowRecords(ctx, p.shadowRead, selectDisengagements+`AND id = $2`, tenant, id))
}
func (p *PostgresStore) ListShadowDisengagements(ctx context.Context, tenant, app string) ([]ShadowRecord, error) {
	return shadowRecords(ctx, p.shadowRead, selectDisengagements+`AND app = $2 ORDER BY created_at DESC, id`, tenant, app)
}
func (p *PostgresStore) AddShadowRule(ctx context.Context, r ShadowRecord) (bool, error) {
	return shadowExec(ctx, p.shadowWrite, insertShadowRule, r.Tenant, r.App, r.ID, r.CreatedAt, r.JSON, ruleMode(r.Mode))
}
func (p *PostgresStore) GetShadowRule(ctx context.Context, tenant, id string) (ShadowRecord, error) {
	return oneShadowRecord(shadowRecords(ctx, p.shadowRead, selectShadowRules+`AND id = $2`, tenant, id))
}
func (p *PostgresStore) ListShadowRules(ctx context.Context, tenant, app string) ([]ShadowRecord, error) {
	return shadowRecords(ctx, p.shadowRead, selectShadowRules+`AND app = $2 ORDER BY id`, tenant, app)
}
func (p *PostgresStore) RetireShadowRule(ctx context.Context, tenant, id, by, at string) (bool, error) {
	return shadowExec(ctx, p.shadowWrite, retireShadowRule, tenant, id, by, at)
}
