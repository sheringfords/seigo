package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/model"
)

// Migration v18: what limits count.
//
// run_counts has the number of runs of each action that are UNCERTAIN or
// DISPATCHED. Triggers keep it in the transaction that changes the run, so
// whatever writes a run cannot forget it. A circuit breaker adds up a few rows
// where it counted runs before.
//
// rate_limits and rate_reservations replace a JSON list of times per action,
// which each admitted call read and wrote as a whole.

// countSlots spreads the counts of one action over rows, so that runs of a busy
// action rarely wait for each other. SQLite has one writer and uses one row.
const countSlots = 16

func v18Tables(identity string) []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS run_counts (
			action_name TEXT NOT NULL,
			slot INTEGER NOT NULL,
			uncertain BIGINT NOT NULL DEFAULT 0,
			dispatched BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (action_name, slot)
		)`,
		`CREATE TABLE IF NOT EXISTS rate_limits (
			limit_name TEXT NOT NULL,
			action_name TEXT NOT NULL,
			window_ns BIGINT NOT NULL DEFAULT 0,
			max_calls BIGINT NOT NULL DEFAULT 0,
			tat_ns BIGINT NOT NULL DEFAULT 0,
			reserved BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (limit_name, action_name)
		)`,
		`CREATE TABLE IF NOT EXISTS rate_reservations (
			id ` + identity + `,
			limit_name TEXT NOT NULL,
			action_name TEXT NOT NULL,
			at_ns BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rate_reservations ON rate_reservations(limit_name, action_name, at_ns)`,
	}
}

// V18SQLiteMigrationsSQL returns the statements of migration v18 for SQLite.
func V18SQLiteMigrationsSQL() []string {
	add := func(row, sign string) string {
		return `INSERT INTO run_counts (action_name, slot, uncertain, dispatched)
			SELECT ` + row + `.action_name, 0, ` + sign + `(` + row + `.state = 'UNCERTAIN'), ` + sign + `(` + row + `.state = 'DISPATCHED')
			WHERE ` + row + `.state IN ('UNCERTAIN', 'DISPATCHED')
			ON CONFLICT (action_name, slot) DO UPDATE SET
				uncertain = uncertain + excluded.uncertain, dispatched = dispatched + excluded.dispatched;`
	}
	return append(v18Tables(`INTEGER PRIMARY KEY`),
		`CREATE TRIGGER IF NOT EXISTS seigo_count_insert AFTER INSERT ON runs BEGIN `+add("NEW", "+")+` END`,
		`CREATE TRIGGER IF NOT EXISTS seigo_count_update AFTER UPDATE OF state ON runs WHEN OLD.state <> NEW.state BEGIN `+add("OLD", "-")+add("NEW", "+")+` END`,
		`CREATE TRIGGER IF NOT EXISTS seigo_count_delete AFTER DELETE ON runs BEGIN `+add("OLD", "-")+` END`,
		countRunsSQL("0"))
}

// V18PostgresMigrationsSQL returns the statements of migration v18 for
// PostgreSQL. Making the trigger waits for the writers of runs and keeps new ones
// out until the migration ends, so the first count misses nothing.
func V18PostgresMigrationsSQL() []string {
	return append(v18Tables(`BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY`),
		`CREATE OR REPLACE FUNCTION seigo_count_run() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
	u BIGINT := 0;
	d BIGINT := 0;
	r runs;
BEGIN
	IF TG_OP <> 'INSERT' THEN
		r := OLD;
		u := u - (OLD.state = 'UNCERTAIN')::int;
		d := d - (OLD.state = 'DISPATCHED')::int;
	END IF;
	IF TG_OP <> 'DELETE' THEN
		r := NEW;
		u := u + (NEW.state = 'UNCERTAIN')::int;
		d := d + (NEW.state = 'DISPATCHED')::int;
	END IF;
	IF u <> 0 OR d <> 0 THEN
		INSERT INTO run_counts AS c (action_name, slot, uncertain, dispatched) VALUES (r.action_name, `+slotSQL("r.id")+`, u, d)
		ON CONFLICT (action_name, slot) DO UPDATE SET uncertain = c.uncertain + excluded.uncertain, dispatched = c.dispatched + excluded.dispatched;
	END IF;
	RETURN NULL;
END $$`,
		`CREATE TRIGGER seigo_count_run AFTER INSERT OR DELETE OR UPDATE OF state ON runs FOR EACH ROW EXECUTE FUNCTION seigo_count_run()`,
		countRunsSQL(slotSQL("id")))
}

func slotSQL(id string) string { return `(hashtext(` + id + `) & 15)` }

func countRunsSQL(slot string) string {
	return `INSERT INTO run_counts (action_name, slot, uncertain, dispatched)
		SELECT action_name, ` + slot + `, SUM(CASE WHEN state = 'UNCERTAIN' THEN 1 ELSE 0 END), SUM(CASE WHEN state = 'DISPATCHED' THEN 1 ELSE 0 END)
		FROM runs WHERE state IN ('UNCERTAIN', 'DISPATCHED') GROUP BY 1, 2`
}

// moveRateLimits turns the lists of times in kv_state into reservations. A list
// had the calls of both limits of its action, so each of them gets all of it.
func moveRateLimits(ctx context.Context, tx shadowTx) error {
	old := map[string][]int64{}
	if err := tx.query(ctx, `SELECT key, value_json FROM kv_state WHERE namespace = 'rate_limits'`, func(scan func(...any) error) error {
		var action, raw string
		if err := scan(&action, &raw); err != nil {
			return err
		}
		stamps, err := decodeStamps([]byte(raw))
		if err != nil {
			return errors.Join(errors.New("read the rate limit of "+action), err)
		}
		old[action] = stamps
		return nil
	}); err != nil {
		return err
	}
	for action, stamps := range old {
		for _, name := range []string{model.TargetLimit, model.BreakerLimit} {
			if _, err := tx.exec(ctx, `INSERT INTO rate_limits (limit_name, action_name, reserved) VALUES ($1, $2, $3)`, name, action, len(stamps)); err != nil {
				return err
			}
			for _, at := range stamps {
				if _, err := tx.exec(ctx, insertReservation, name, action, at); err != nil {
					return err
				}
			}
		}
	}
	_, err := tx.exec(ctx, `DELETE FROM kv_state WHERE namespace = 'rate_limits'`)
	return err
}

// decodeStamps reads a list of times as Unix nanoseconds. Older versions wrote RFC
// 3339 strings.
func decodeStamps(raw []byte) ([]int64, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	out := make([]int64, len(items))
	for i, item := range items {
		if json.Unmarshal(item, &out[i]) == nil {
			continue
		}
		var ts time.Time
		if err := json.Unmarshal(item, &ts); err != nil {
			return nil, err
		}
		out[i] = ts.UnixNano()
	}
	return out, nil
}

const insertReservation = `INSERT INTO rate_reservations (limit_name, action_name, at_ns) VALUES ($1, $2, $3)`

// rateRow is the row of a rate limit, as it was for the limit window and max.
//
// tat is the theoretical arrival time of GCRA: before it, no call conforms. GCRA
// by itself derives it from an average rate, and then almost twice as many calls
// as allowed fit into some windows. Here it comes from the reservations: it is
// when the call that is max places back leaves the window. So one comparison
// refuses a call, and no window has more than max. All times are Unix nanoseconds.
type rateRow struct{ window, max, tat, reserved int64 }

// full reports that l has no place at now. After a change of the configuration
// the row does not know, and only the reservations count.
func (r rateRow) full(l model.RateLimit, now int64) bool {
	return r.window == int64(l.Window) && r.max == int64(l.Max) && now < r.tat
}

func readRate(ctx context.Context, tx shadowTx, l model.RateLimit, lock string) (r rateRow, err error) {
	err = tx.query(ctx, `SELECT window_ns, max_calls, tat_ns, reserved FROM rate_limits WHERE limit_name = $1 AND action_name = $2`+lock, func(scan func(...any) error) error {
		return scan(&r.window, &r.max, &r.tat, &r.reserved)
	}, l.Name, l.Action)
	return r, err
}

// takeRate gives a call one of the l.Max places of the window that ends now, if
// one is free. other is the number of runs in the window that is known from
// elsewhere. used is the number of places that others have.
func takeRate(ctx context.Context, tx shadowTx, l model.RateLimit, lock string, other int, clock func() (int64, error)) (used int, ok bool, err error) {
	if _, err := tx.exec(ctx, `INSERT INTO rate_limits (limit_name, action_name) VALUES ($1, $2) ON CONFLICT (limit_name, action_name) DO NOTHING`, l.Name, l.Action); err != nil {
		return 0, false, err
	}
	r, err := readRate(ctx, tx, l, lock)
	if err != nil {
		return 0, false, err
	}
	now, err := clock() // while the row is locked: later calls have later times
	if err != nil {
		return 0, false, err
	}
	gone, err := tx.exec(ctx, `DELETE FROM rate_reservations WHERE limit_name = $1 AND action_name = $2 AND at_ns < $3`, l.Name, l.Action, now-int64(l.Window))
	if err != nil {
		return 0, false, err
	}
	reserved := int(r.reserved - gone)
	used = max(reserved, other)
	if ok = used < l.Max; ok {
		if _, err := tx.exec(ctx, insertReservation, l.Name, l.Action, now); err != nil {
			return 0, false, err
		}
		reserved++
	}
	tat := int64(0)
	if reserved >= l.Max {
		if err := tx.query(ctx, `SELECT at_ns FROM rate_reservations WHERE limit_name = $1 AND action_name = $2 ORDER BY at_ns LIMIT 1 OFFSET $3`, func(scan func(...any) error) error {
			return scan(&tat)
		}, l.Name, l.Action, reserved-l.Max); err != nil {
			return 0, false, err
		}
		tat += int64(l.Window) + 1 // a call exactly one window old still counts
	}
	_, err = tx.exec(ctx, `UPDATE rate_limits SET window_ns = $1, max_calls = $2, tat_ns = $3, reserved = $4 WHERE limit_name = $5 AND action_name = $6`,
		int64(l.Window), l.Max, tat, reserved, l.Name, l.Action)
	return used, ok, err
}

func reserveRate(ctx context.Context, read, write shadowRunner, l model.RateLimit, lock string, clock func(shadowTx) (int64, error), runs func() (int, error)) (used int, ok bool, err error) {
	if l.Max <= 0 || l.Window <= 0 {
		return 0, false, errors.New("store: a rate limit needs a number of calls and a window")
	}
	// Calls over the limit are refused without a lock and without a write. If the
	// row changes meanwhile, this call came before the change.
	full := false
	if err := read(ctx, func(tx shadowTx) error {
		r, err := readRate(ctx, tx, l, "")
		if err != nil || r.tat == 0 {
			return err
		}
		now, err := clock(tx)
		full = err == nil && r.full(l, now)
		return err
	}); err != nil || full {
		return l.Max, false, err
	}
	other, err := runs()
	if err != nil {
		return 0, false, err
	}
	err = write(ctx, func(tx shadowTx) (err error) {
		used, ok, err = takeRate(ctx, tx, l, lock, other, func() (int64, error) { return clock(tx) })
		return err
	})
	return used, ok && err == nil, err
}

const createdAtFormat = "2006-01-02T15:04:05.000000Z"

// ReserveRate implements Backend. All processes that share a SQLite database are
// on one machine, so their clocks agree.
func (s *Store) ReserveRate(ctx context.Context, l model.RateLimit, now time.Time) (int, bool, error) {
	return reserveRate(ctx, s.shadowRead, s.shadowWrite, l, "",
		func(shadowTx) (int64, error) { return now.UnixNano(), nil },
		func() (int, error) {
			return s.CountRunsSince(ctx, l.Action, now.Add(-l.Window).UTC().Format(createdAtFormat))
		})
}

// ReserveRate implements Backend on PostgreSQL. The window is on the clock of the
// database, because those of the servers can differ. now is only compared with
// the times of runs, which servers write.
func (p *PostgresStore) ReserveRate(ctx context.Context, l model.RateLimit, now time.Time) (int, bool, error) {
	return reserveRate(ctx, func(_ context.Context, fn func(shadowTx) error) error { return fn(pgShadowTx{p.pool}) },
		func(ctx context.Context, fn func(shadowTx) error) error {
			return pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error { return fn(pgShadowTx{tx}) })
		}, l, pgForUpdate,
		func(tx shadowTx) (ns int64, err error) {
			err = tx.query(ctx, `SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint * 1000`, func(scan func(...any) error) error { return scan(&ns) })
			return ns, err
		},
		func() (int, error) {
			return p.CountRunsSince(ctx, l.Action, now.Add(-l.Window).UTC().Format(createdAtFormat))
		})
}

// circuitLocks returns the advisory locks of the scopes of limits, in one order
// for every claim, so that two claims never wait for each other.
func circuitLocks(limits []CircuitLimit) []int64 {
	var locks []int64
	for _, l := range limits {
		if l.Max > 0 {
			locks = append(locks, lockNumber("circuit", l.Scope))
		}
	}
	slices.Sort(locks)
	return slices.Compact(locks)
}

// lockNumber is the advisory lock of a name in a namespace.
func lockNumber(namespace, name string) int64 {
	hash := sha256.Sum256([]byte(namespace + "\x00" + name))
	return int64(binary.BigEndian.Uint64(hash[:8]))
}
