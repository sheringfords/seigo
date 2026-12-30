package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/model"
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
	// Spent is what each lease with a total was charged besides the call.
	Spent map[string]LeaseSpend `json:"spent,omitempty"`
}

// LeaseSpend is an amount of money and a number of tokens. As a limit, zero is none.
type LeaseSpend struct {
	Amount model.Decimal `json:"amount,omitzero"`
	Tokens int64         `json:"tokens,omitempty"`
}

// LeaseCharge is what one dispatch takes from its lease and from every ancestor:
// a call, and Spend from those that Totals limits.
type LeaseCharge struct {
	LeaseID     string
	AncestorIDs []string
	Spend       LeaseSpend
	// Totals are the limits by lease, from the signed leases. The row does not have
	// them, so whoever can change it cannot raise them.
	Totals map[string]LeaseSpend
}

// order is the lease after its ancestors, each once.
func (c LeaseCharge) order() []string {
	var ids []string
	for _, id := range append(slices.Clone(c.AncestorIDs), c.LeaseID) {
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// Limited is the part of spend that limit counts.
func (spend LeaseSpend) Limited(limit LeaseSpend) LeaseSpend {
	if limit.Amount.IsZero() {
		spend.Amount = model.Decimal{}
	}
	if limit.Tokens == 0 {
		spend.Tokens = 0
	}
	return spend
}

// Within reports whether spend still fits below limit after used. An amount below
// zero never does: it would give back what others spent.
func (spend LeaseSpend) Within(used, limit LeaseSpend) bool {
	if spend.Amount.Sign() < 0 || spend.Tokens < 0 {
		return false
	}
	if !limit.Amount.IsZero() && used.Amount.Add(spend.Amount).Cmp(limit.Amount) > 0 {
		return false
	}
	return limit.Tokens == 0 || spend.Tokens <= limit.Tokens-used.Tokens
}

type budgetRow struct {
	used, maxCalls, revoked int
	expires                 string
	spent                   LeaseSpend
}

// lockLeases reads the rows of ids and locks them in one order for every charge
// and refund. A lease can be a leaf for one call and an ancestor for another, so
// in the order of the chain two calls could wait for each other.
func lockLeases(ctx context.Context, tx shadowTx, forUpdate string, ids []string) (map[string]budgetRow, error) {
	rows := make(map[string]budgetRow, len(ids))
	for _, id := range slices.Sorted(slices.Values(ids)) {
		if err := tx.query(ctx, `SELECT used_calls, max_calls, revoked, expires_at, used_amount, used_tokens FROM capability_leases WHERE lease_id = $1`+forUpdate, func(scan func(...any) error) error {
			var r budgetRow
			err := scan(&r.used, &r.maxCalls, &r.revoked, &r.expires, &r.spent.Amount, &r.spent.Tokens)
			rows[id] = r
			return err
		}, id); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// reserveLeaseCall charges the leases of charge unless hold did already. forUpdate
// locks a row on PostgreSQL.
func reserveLeaseCall(ctx context.Context, tx shadowTx, forUpdate string, hold LeaseHold, charge LeaseCharge, nowUTC string) error {
	ids := charge.order()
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
		if !charged && !charge.Spend.Limited(charge.Totals[id]).Within(row.spent, charge.Totals[id]) {
			return ErrLeaseTotal
		}
	}
	if !charged {
		held = &leaseHoldRow{Leases: ids, Spent: map[string]LeaseSpend{}}
		for _, id := range ids {
			spend, before := charge.Spend.Limited(charge.Totals[id]), rows[id].spent
			if _, err := tx.exec(ctx, `UPDATE capability_leases SET used_calls = used_calls + 1, used_amount = $1, used_tokens = $2, updated_at = $3 WHERE lease_id = $4`,
				before.Amount.Add(spend.Amount).String(), before.Tokens+spend.Tokens, nowUTC, id); err != nil {
				return err
			}
			if spend != (LeaseSpend{}) {
				held.Spent[id] = spend
			}
		}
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
		rows, err := lockLeases(ctx, tx, forUpdate, held.Leases)
		if err != nil {
			return err
		}
		for _, id := range held.Leases {
			before, back := rows[id].spent, held.Spent[id]
			if _, err := tx.exec(ctx, `UPDATE capability_leases SET used_calls = used_calls - 1, used_amount = $1, used_tokens = $2, updated_at = $3 WHERE lease_id = $4 AND used_calls > 0`,
				before.Amount.Sub(back.Amount).String(), before.Tokens-back.Tokens, nowUTC, id); err != nil {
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

// checkReserve also takes no hold at all: that charge is spent at once.
func (h LeaseHold) checkReserve() error {
	if h == (LeaseHold{}) {
		return nil
	}
	return h.check()
}

// ConsumeLeaseCall implements RelationalStore.
func (s *Store) ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error {
	return s.shadowWrite(ctx, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, "", LeaseHold{}, LeaseCharge{LeaseID: leaseID, AncestorIDs: ancestorIDs}, nowUTC)
	})
}

// ReserveLeaseCall implements RelationalStore.
func (s *Store) ReserveLeaseCall(ctx context.Context, hold LeaseHold, charge LeaseCharge, nowUTC string) error {
	if err := hold.checkReserve(); err != nil {
		return err
	}
	return s.shadowWrite(ctx, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, "", hold, charge, nowUTC)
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
		return reserveLeaseCall(ctx, tx, pgForUpdate, LeaseHold{}, LeaseCharge{LeaseID: leaseID, AncestorIDs: ancestorIDs}, nowUTC)
	})
}

// ReserveLeaseCall implements RelationalStore on PostgreSQL.
func (p *PostgresStore) ReserveLeaseCall(ctx context.Context, hold LeaseHold, charge LeaseCharge, nowUTC string) error {
	if hold == (LeaseHold{}) {
		return p.shadowWrite(ctx, func(tx shadowTx) error {
			return reserveLeaseCall(ctx, tx, pgForUpdate, hold, charge, nowUTC)
		})
	}
	return p.withHold(ctx, hold, func(tx shadowTx) error {
		return reserveLeaseCall(ctx, tx, pgForUpdate, hold, charge, nowUTC)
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
