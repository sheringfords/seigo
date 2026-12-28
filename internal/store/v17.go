package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Migration v17: the order in which PostgreSQL's events are read. A sequence
// gives a transaction its number before it commits, so a reader that goes by the
// number passes the event of a transaction that commits late and never comes
// back for it.
//
// Each event therefore has the ID of its transaction. Every transaction below the
// oldest one that still runs has ended, and no new one can get a lower ID. A
// reader that stays below it, and goes by transaction and then by number, sees
// every event exactly once.
//
// SQLite has one writer at a time: there the numbers are the order of the commits.

// V17PostgresMigrationsSQL returns the statements of migration v17. Events that
// exist get transaction 0, without a rewrite of the table: they have all
// committed, and their numbers are their order.
func V17PostgresMigrationsSQL() []string {
	return []string{
		`ALTER TABLE events ADD COLUMN IF NOT EXISTS xid xid8 NOT NULL DEFAULT '0'`,
		`ALTER TABLE events ALTER COLUMN xid SET DEFAULT pg_current_xact_id()`,
		`CREATE INDEX IF NOT EXISTS idx_events_xid ON events(xid, id)`,
	}
}

// EventCursor is a place in the order of events. The zero value is before all of
// them. XID is 0 on SQLite.
type EventCursor struct {
	XID uint64
	ID  int64
}

// Before reports whether c comes before d.
func (c EventCursor) Before(d EventCursor) bool {
	return c.XID < d.XID || c.XID == d.XID && c.ID < d.ID
}

func (c EventCursor) String() string { return fmt.Sprintf("%d-%d", c.XID, c.ID) }

// resetForeignXIDs gives transaction 0 to events that a dump brought from another
// database cluster, which counts transactions on its own. Their IDs can be ahead
// of this one, and readers would wait for them and get them out of order.
func resetForeignXIDs(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
UPDATE events SET xid = '0'
WHERE xid <> '0' AND id <= (SELECT MAX(id) FROM events WHERE xid >= pg_snapshot_xmax(pg_current_snapshot()))`)
	return err
}

// LatestEvent returns the cursor of the last event that readers can have. Events
// of transactions that still run come after it.
func (p *PostgresStore) LatestEvent(ctx context.Context) (EventCursor, error) {
	var c EventCursor
	err := p.pool.QueryRow(ctx, `
SELECT xid, id FROM events WHERE xid < pg_snapshot_xmin(pg_current_snapshot()) ORDER BY xid DESC, id DESC LIMIT 1`).Scan(&c.XID, &c.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return c, err
}

// ListEventsSince returns the events after a cursor, in the order of cursors. It
// leaves out what committed while an older transaction of the database cluster
// still runs: that comes when the older one has ended.
func (p *PostgresStore) ListEventsSince(ctx context.Context, after EventCursor, limit int) ([]StoredEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx, `
SELECT e.xid, e.id, r.state, r.tenant_id, e.seq, e.schema_version, e.run_id, e.action_name, e.idempotency_key,
       e.event_type, e.timestamp_utc, e.actor, e.summary, e.details_json, e.key_id,
       e.previous_event_hash, e.event_hash, e.signature
FROM events e
JOIN runs r ON r.id = e.run_id
WHERE (e.xid, e.id) > ($1::xid8, $2::bigint) AND e.xid < pg_snapshot_xmin(pg_current_snapshot())
ORDER BY e.xid ASC, e.id ASC
LIMIT $3`, after.XID, after.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []StoredEvent
	for rows.Next() {
		var se StoredEvent
		var detailsJSON string
		if err := rows.Scan(
			&se.Cursor.XID, &se.ID, &se.RunState, &se.TenantID,
			&se.Event.Seq, &se.Event.SchemaVersion, &se.Event.RunID, &se.Event.ActionName, &se.Event.IdempotencyKey,
			&se.Event.EventType, &se.Event.TimestampUTC, &se.Event.Actor, &se.Event.Summary, &detailsJSON, &se.Event.KeyID,
			&se.Event.PreviousEventHash, &se.Event.EventHash, &se.Event.Signature,
		); err != nil {
			return nil, err
		}
		se.Cursor.ID = se.ID
		if detailsJSON != "" && detailsJSON != "{}" && detailsJSON != "null" {
			var d map[string]any
			if err := json.Unmarshal([]byte(detailsJSON), &d); err != nil {
				return nil, err
			}
			se.Event.Details = d
		}
		out = append(out, se)
	}
	return out, rows.Err()
}
