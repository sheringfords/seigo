package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Migration v20: the limits of a run. The deadline of an attempt and the interval
// of its heartbeats are stored with the claim, so a change of the configuration
// does not change what was agreed for a call that is on its way.

// V20MigrationsSQL returns the statements of migration v20, the same for both
// databases.
func V20MigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN attempt_deadline_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runs ADD COLUMN total_deadline_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runs ADD COLUMN heartbeat_timeout_ms BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE runs ADD COLUMN last_heartbeat_at TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_runs_overdue ON runs(id) WHERE ` + overdueStates,
	}
}

// Limits are the limits of a run in the store. A run of an older version has none.
type Limits struct {
	// AttemptDeadlineAt is when the present attempt is over. No renewal and no
	// heartbeat extends the lease beyond it.
	AttemptDeadlineAt string
	// TotalDeadlineAt is after what time the run is not sent any more. It has the
	// form of DeadlineTime, which sorts by time.
	TotalDeadlineAt string
	// HeartbeatTimeoutMS is how long the worker may be silent. 0 means that no
	// heartbeat is expected.
	HeartbeatTimeoutMS int64
	LastHeartbeatAt    string
}

// DeadlineTime is the form of total_deadline_at.
const DeadlineTime = "2006-01-02T15:04:05.000000Z"

// PastTotalDeadline reports whether r may not be sent any more. A deadline that
// cannot be read counts as past.
func (r RunRecord) PastTotalDeadline(now time.Time) bool {
	return r.TotalDeadlineAt != "" && !before(now, r.TotalDeadlineAt)
}

func before(now time.Time, limit string) bool {
	t, err := time.Parse(time.RFC3339Nano, limit)
	return err == nil && now.Before(t)
}

// Attempt has the limits of one dispatch, counted from its claim by the clock of the
// store.
type Attempt struct {
	Lasts     time.Duration // 0 is no limit
	Heartbeat time.Duration
}

func (a Attempt) heartbeatMS() int64 { return a.Heartbeat.Milliseconds() }

// lease is the part of a run that says who may record its outcome, and until when.
type lease struct {
	state, owner              string
	generation, spent, beatMS int64
	expiresAt, deadline       string
}

const leaseSQL = `SELECT state, dispatch_owner, dispatch_generation, dispatch_spent, heartbeat_timeout_ms, lease_expires_at, attempt_deadline_at FROM runs WHERE id = $1`

// readLease reads the lease of a run in the transaction that changes it. held is false
// when it is not that of owner and generation.
func readLease(ctx context.Context, tx shadowTx, lock, runID, owner string, generation int64) (l lease, held bool, err error) {
	err = tx.query(ctx, leaseSQL+lock, func(scan func(...any) error) error {
		return scan(&l.state, &l.owner, &l.generation, &l.spent, &l.beatMS, &l.expiresAt, &l.deadline)
	}, runID)
	return l, err == nil && l.state == StateDispatched && owner != "" && l.owner == owner && l.generation == generation, err
}

// lasts reports whether neither the lease nor the attempt is over at now.
func (l lease) lasts(now time.Time) bool {
	return before(now, l.expiresAt) && (l.deadline == "" || before(now, l.deadline))
}

// capped is until, but not after the deadline of the attempt.
func (l lease) capped(until time.Time) string {
	if l.deadline != "" && !before(until, l.deadline) {
		return l.deadline
	}
	return until.UTC().Format(time.RFC3339Nano)
}

// Renew asks for more time for the claim of Owner and Generation.
type Renew struct {
	RunID      string
	Owner      string
	Generation int64
	For        time.Duration
	// Now is the clock of the caller. Only SQLite uses it.
	Now time.Time
}

// renewLease returns how much time the lease has left. It is counted by the clock of
// the store and says nothing about the time of day, so the holder can measure it with
// a clock that never jumps. A lease that is over is not renewed, also when nobody has
// ended the claim yet. A worker that has to send heartbeats gets no more time here.
func renewLease(ctx context.Context, tx shadowTx, lock string, r Renew) (left time.Duration, ok bool, err error) {
	l, held, err := readLease(ctx, tx, lock, r.RunID, r.Owner, r.Generation)
	if err != nil || !held {
		return 0, false, err
	}
	now, err := tx.now(ctx, r.Now)
	if err != nil || !l.lasts(now) {
		return 0, false, err
	}
	until := l.expiresAt
	if l.beatMS == 0 {
		until = l.capped(now.Add(r.For))
		if _, err := tx.exec(ctx, `UPDATE runs SET lease_expires_at = $1, updated_at = $2 WHERE id = $3`, until, now.Format(DeadlineTime), r.RunID); err != nil {
			return 0, false, err
		}
	}
	end, err := time.Parse(time.RFC3339Nano, until)
	return end.Sub(now), err == nil, err
}

// Heartbeat is a sign of life of the worker that holds a dispatch.
type Heartbeat struct {
	RunID      string
	Owner      string
	Generation int64
	Now        time.Time // the clock of the caller: only SQLite uses it
}

// Beat is what a heartbeat achieved.
type Beat struct {
	LeaseExpiresAt    string
	AttemptDeadlineAt string
}

func recordHeartbeat(ctx context.Context, tx shadowTx, lock string, h Heartbeat) (Beat, error) {
	l, held, err := readLease(ctx, tx, lock, h.RunID, h.Owner, h.Generation)
	if err != nil {
		return Beat{}, err
	}
	now, err := tx.now(ctx, h.Now)
	if err != nil {
		return Beat{}, err
	}
	if !held || !l.lasts(now) {
		return Beat{}, fmt.Errorf("%w: heartbeat for run %s, generation %d", ErrLeaseLost, h.RunID, h.Generation)
	}
	b := Beat{LeaseExpiresAt: l.expiresAt, AttemptDeadlineAt: l.deadline}
	// A heartbeat never shortens a lease. A run of an older version has no deadline,
	// so nothing would bound its lease, and it keeps the one it has.
	if until := now.Add(time.Duration(l.beatMS) * time.Millisecond); l.deadline != "" && !before(until, l.expiresAt) {
		b.LeaseExpiresAt = l.capped(until)
	}
	_, err = tx.exec(ctx, `UPDATE runs SET lease_expires_at = $1, last_heartbeat_at = $2 WHERE id = $3`,
		b.LeaseExpiresAt, now.Format(DeadlineTime), h.RunID)
	return b, err
}

const forUpdate = ` FOR UPDATE`

// RenewDispatchLease implements Backend.
func (s *Store) RenewDispatchLease(ctx context.Context, r Renew) (left time.Duration, ok bool, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) error {
		left, ok, err = renewLease(ctx, tx, "", r)
		return err
	})
	return left, ok && err == nil, err
}

// RenewDispatchLease implements Backend on PostgreSQL.
func (p *PostgresStore) RenewDispatchLease(ctx context.Context, r Renew) (left time.Duration, ok bool, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) error {
		left, ok, err = renewLease(ctx, tx, forUpdate, r)
		return err
	})
	return left, ok && err == nil, err
}

// RecordHeartbeat implements Backend.
func (s *Store) RecordHeartbeat(ctx context.Context, h Heartbeat) (b Beat, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) error {
		b, err = recordHeartbeat(ctx, tx, "", h)
		return err
	})
	return b, err
}

// RecordHeartbeat implements Backend on PostgreSQL.
func (p *PostgresStore) RecordHeartbeat(ctx context.Context, h Heartbeat) (b Beat, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) error {
		b, err = recordHeartbeat(ctx, tx, forUpdate, h)
		return err
	})
	return b, err
}

// overdueStates is the condition of the partial index idx_runs_overdue.
const overdueStates = `state = 'AWAITING_APPROVAL' AND total_deadline_at <> ''`

// ListOverdueApprovals implements Backend.
func (s *Store) ListOverdueApprovals(ctx context.Context, now time.Time, afterID string, limit int) (out []RunRecord, err error) {
	err = retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, selectRunSQL+` INDEXED BY idx_runs_overdue WHERE `+overdueStates+` AND total_deadline_at <= ? AND id > ? ORDER BY id LIMIT ?`,
			now.UTC().Format(DeadlineTime), afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		out, err = overdue(rows, func() (*RunRecord, error) { return scanRunRow(rows) })
		return err
	})
	return out, err
}

// ListOverdueApprovals implements Backend on PostgreSQL.
func (p *PostgresStore) ListOverdueApprovals(ctx context.Context, now time.Time, afterID string, limit int) ([]RunRecord, error) {
	rows, err := p.pool.Query(ctx, pgSelectRunSQL+` WHERE `+overdueStates+` AND total_deadline_at <= $1 AND id > $2 ORDER BY id LIMIT $3`,
		now.UTC().Format(DeadlineTime), afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return overdue(rows, func() (*RunRecord, error) { return scanPGRunRow(rows) })
}

// overdue collects the rows. One that cannot be read is returned with the reason in
// Malformed, so that it does not hide the others.
func overdue(rows interface {
	Next() bool
	Err() error
}, scan func() (*RunRecord, error)) (out []RunRecord, err error) {
	for rows.Next() {
		r, err := scan()
		if err != nil && !errors.Is(err, ErrMalformedRun) {
			return nil, err
		}
		r.Malformed = err
		out = append(out, *r)
	}
	return out, rows.Err()
}
