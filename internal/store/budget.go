package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// LeaseHold names the charge of a capability lease for one dispatch. Key says for
// which: every holder that competes for it uses the same key, and the leases are
// charged once for all of them. Holder says who asks. The charge ends only when
// the last holder gives it back, so nobody returns a call that another one sends.
type LeaseHold struct{ Key, Holder string }

// leaseHolds is the namespace of the charges that are neither spent nor given back.
const leaseHolds = "lease_holds"

// staleHold is after what time a charge that nobody settled is forgotten. Its call
// stays spent.
const staleHold = 7 * 24 * time.Hour

type leaseHoldRow struct {
	Leases  []string `json:"leases"`
	Holders []string `json:"holders"`
}

// chargeOrder is the lease after its ancestors, each once.
func chargeOrder(leaseID string, ancestorIDs []string) []string {
	var ids []string
	for _, id := range append(slices.Clone(ancestorIDs), leaseID) {
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

type budgetRow struct {
	used, maxCalls, revoked int
	expires                 string
}

// lockLeases reads the rows of ids and locks them in one order for every charge
// and refund. A lease can be a leaf for one call and an ancestor for another, so
// in the order of the chain two calls could wait for each other.
func lockLeases(ctx context.Context, tx shadowTx, forUpdate string, ids []string) (map[string]budgetRow, error) {
	rows := make(map[string]budgetRow, len(ids))
	for _, id := range slices.Sorted(slices.Values(ids)) {
		if err := tx.query(ctx, `SELECT used_calls, max_calls, revoked, expires_at FROM capability_leases WHERE lease_id = $1`+forUpdate, func(scan func(...any) error) error {
			var r budgetRow
			err := scan(&r.used, &r.maxCalls, &r.revoked, &r.expires)
			rows[id] = r
			return err
		}, id); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// reserveLeaseCall charges the leases ids unless hold did already. forUpdate locks
// a row on PostgreSQL.
func reserveLeaseCall(ctx context.Context, tx shadowTx, forUpdate string, hold LeaseHold, ids []string, nowUTC string) error {
	now, err := time.Parse(time.RFC3339Nano, nowUTC)
	if err != nil {
		return err
	}
	held, err := readHold(ctx, tx, hold.Key)
	if err != nil {
		return err
	}
	charged := held != nil
	rows, err := lockLeases(ctx, tx, forUpdate, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		row, found := rows[id]
		if !found {
			return ErrLeaseNotFound
		}
		if row.revoked != 0 {
			return ErrLeaseRevoked
		}
		if exp, err := time.Parse(time.RFC3339Nano, row.expires); err != nil || now.After(exp) {
			return ErrLeaseExpired
		}
		if !charged && row.used >= row.maxCalls {
			return ErrLeaseExhausted
		}
	}
	if !charged {
		for _, id := range ids {
			if _, err := tx.exec(ctx, `UPDATE capability_leases SET used_calls = used_calls + 1, updated_at = $1 WHERE lease_id = $2`, nowUTC, id); err != nil {
				return err
			}
		}
		held = &leaseHoldRow{Leases: ids}
	}
	if hold.Key == "" || slices.Contains(held.Holders, hold.Holder) {
		return nil
	}
	held.Holders = append(held.Holders, hold.Holder)
	return writeHold(ctx, tx, hold.Key, held, nowUTC)
}

// settleLeaseCall ends the part of one holder. A charge that is spent stays, and
// nobody can give it back any more. Settling again changes nothing.
func settleLeaseCall(ctx context.Context, tx shadowTx, forUpdate string, hold LeaseHold, spent bool, nowUTC string) error {
	held, err := readHold(ctx, tx, hold.Key)
	if err != nil || held == nil || !slices.Contains(held.Holders, hold.Holder) {
		return err
	}
	if held.Holders = slices.DeleteFunc(held.Holders, func(h string) bool { return h == hold.Holder }); !spent && len(held.Holders) > 0 {
		return writeHold(ctx, tx, hold.Key, held, nowUTC)
	}
	if !spent {
		if _, err := lockLeases(ctx, tx, forUpdate, held.Leases); err != nil {
			return err
		}
		for _, id := range held.Leases {
			if _, err := tx.exec(ctx, `UPDATE capability_leases SET used_calls = used_calls - 1, updated_at = $1 WHERE lease_id = $2 AND used_calls > 0`, nowUTC, id); err != nil {
				return err
			}
		}
	}
	_, err = tx.exec(ctx, `DELETE FROM kv_state WHERE namespace = $1 AND key = $2`, leaseHolds, hold.Key)
	return err
}

func readHold(ctx context.Context, tx shadowTx, key string) (*leaseHoldRow, error) {
	if key == "" {
		return nil, nil
	}
	var held *leaseHoldRow
	err := tx.query(ctx, `SELECT value_json FROM kv_state WHERE namespace = $1 AND key = $2`, func(scan func(...any) error) error {
		var raw string
		if err := scan(&raw); err != nil {
			return err
		}
		held = &leaseHoldRow{}
		return json.Unmarshal([]byte(raw), held)
	}, leaseHolds, key)
	return held, err
}

func writeHold(ctx context.Context, tx shadowTx, key string, held *leaseHoldRow, nowUTC string) error {
	raw, err := json.Marshal(held)
	if err != nil {
		return err
	}
	_, err = tx.exec(ctx, `INSERT INTO kv_state (namespace, key, value_json, updated_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (namespace, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`, leaseHolds, key, string(raw), nowUTC)
	return err
}

// pruneLeases deletes the leases that are over, and the charges that nobody will
// settle any more.
func pruneLeases(ctx context.Context, tx shadowTx, nowUTC string) (int64, error) {
	if err := fixedTimes(&nowUTC); err != nil {
		return 0, err
	}
	now, err := time.Parse(time.RFC3339Nano, nowUTC)
	if err != nil {
		return 0, err
	}
	if _, err := tx.exec(ctx, `DELETE FROM kv_state WHERE namespace = $1 AND updated_at < $2`, leaseHolds, now.Add(-staleHold).UTC().Format(time.RFC3339Nano)); err != nil {
		return 0, err
	}
	return tx.exec(ctx, `DELETE FROM capability_leases WHERE expires_at <= $1 AND revoked = 0`, nowUTC)
}

var errNoHold = errors.New("store: a lease charge needs a key and a holder to be settled")

func (h LeaseHold) check() error {
	if h.Key == "" || h.Holder == "" {
		return errNoHold
	}
	return nil
}

// ConsumeLeaseCall implements RelationalStore.
func (s *Store) ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error {
	return s.shadowWrite(ctx, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, "", LeaseHold{}, chargeOrder(leaseID, ancestorIDs), nowUTC)
	})
}

// ReserveLeaseCall implements RelationalStore.
func (s *Store) ReserveLeaseCall(ctx context.Context, hold LeaseHold, leaseID string, ancestorIDs []string, nowUTC string) error {
	if err := hold.check(); err != nil {
		return err
	}
	return s.shadowWrite(ctx, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, "", hold, chargeOrder(leaseID, ancestorIDs), nowUTC)
	})
}

// SettleLeaseCall implements RelationalStore.
func (s *Store) SettleLeaseCall(ctx context.Context, hold LeaseHold, spent bool, nowUTC string) error {
	if err := hold.check(); err != nil {
		return err
	}
	return s.shadowWrite(ctx, func(tx shadowTx) error { return settleLeaseCall(ctx, tx, "", hold, spent, nowUTC) })
}

// PruneExpiredLeases implements RelationalStore.
func (s *Store) PruneExpiredLeases(ctx context.Context, nowUTC string) (n int64, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) error { n, err = pruneLeases(ctx, tx, nowUTC); return err })
	return n, err
}

const (
	pgForUpdate = ` FOR UPDATE`
	pgLockHold  = `SELECT pg_advisory_xact_lock(hashtext('` + leaseHolds + `'), hashtext($1))`
)

// ConsumeLeaseCall implements RelationalStore on PostgreSQL.
func (p *PostgresStore) ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error {
	return p.shadowWrite(ctx, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, pgForUpdate, LeaseHold{}, chargeOrder(leaseID, ancestorIDs), nowUTC)
	})
}

// ReserveLeaseCall implements RelationalStore on PostgreSQL.
func (p *PostgresStore) ReserveLeaseCall(ctx context.Context, hold LeaseHold, leaseID string, ancestorIDs []string, nowUTC string) error {
	return p.withHold(ctx, hold, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, pgForUpdate, hold, chargeOrder(leaseID, ancestorIDs), nowUTC)
	})
}

// SettleLeaseCall implements RelationalStore on PostgreSQL.
func (p *PostgresStore) SettleLeaseCall(ctx context.Context, hold LeaseHold, spent bool, nowUTC string) error {
	return p.withHold(ctx, hold, func(tx shadowTx) error {
		return settleLeaseCall(ctx, tx, pgForUpdate, hold, spent, nowUTC)
	})
}

// PruneExpiredLeases implements RelationalStore on PostgreSQL.
func (p *PostgresStore) PruneExpiredLeases(ctx context.Context, nowUTC string) (n int64, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) error { n, err = pruneLeases(ctx, tx, nowUTC); return err })
	return n, err
}

func (p *PostgresStore) withHold(ctx context.Context, hold LeaseHold, fn func(shadowTx) error) error {
	if err := hold.check(); err != nil {
		return err
	}
	return p.shadowWrite(ctx, func(tx shadowTx) error {
		if _, err := tx.exec(ctx, pgLockHold, hold.Key); err != nil {
			return err
		}
		return fn(tx)
	})
}
