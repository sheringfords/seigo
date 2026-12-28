package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// Migration v19: a random nonce for each incarnation. The number of an incarnation
// comes from a clock. A database that was restored forgets the last ones, and a
// server whose clock is behind could give the same number again. Then a token that
// was spent in the forgotten life would work once more. No second life gets the
// same 64 random bits.

// V19MigrationsSQL returns the statements of migration v19, the same for both
// databases.
func V19MigrationsSQL() []string {
	return []string{`ALTER TABLE leader_leases ADD COLUMN authority_nonce TEXT NOT NULL DEFAULT ''`}
}

// Life is one incarnation of a store. The zero value is a store that no server
// has started on. Numbers grow, and Nonce is random. Lives that an older version
// began have no nonce.
type Life struct {
	Number uint64
	Nonce  string
}

// String is "number" or "number-nonce". It is what tokens carry.
func (l Life) String() string {
	if l.Nonce == "" {
		return fmt.Sprint(l.Number)
	}
	return fmt.Sprintf("%d-%s", l.Number, l.Nonce)
}

// NewLifeNonce returns 64 random bits in hexadecimal.
func NewLifeNonce() (string, error) {
	var b [8]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}

func beginLife(ctx context.Context, tx shadowTx, name, greatest string, now time.Time) (l Life, err error) {
	nonce, err := NewLifeNonce()
	if err != nil {
		return l, err
	}
	if _, err := tx.exec(ctx, `
		INSERT INTO leader_leases (name, owner, epoch, expires_at, authority_incarnation, authority_nonce, updated_at)
		VALUES ($1, '', 0, '', $2, $3, $4)
		ON CONFLICT(name) DO UPDATE SET authority_incarnation = `+greatest+`(leader_leases.authority_incarnation + 1, excluded.authority_incarnation),
			authority_nonce = excluded.authority_nonce, updated_at = excluded.updated_at`,
		name, incarnationFloor(now), nonce, now.UTC().Format(time.RFC3339Nano)); err != nil {
		return l, err
	}
	return readLife(ctx, tx, name)
}

func readLife(ctx context.Context, tx shadowTx, name string) (l Life, err error) {
	err = tx.query(ctx, `SELECT authority_incarnation, authority_nonce FROM leader_leases WHERE name = $1`, func(scan func(...any) error) error {
		return scan(&l.Number, &l.Nonce)
	}, name)
	return l, err
}

// BeginLife implements RelationalStore.
func (s *Store) BeginLife(ctx context.Context, name string, now time.Time) (l Life, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) error {
		l, err = beginLife(ctx, tx, name, "MAX", now)
		return err
	})
	return l, err
}

// BeginLife implements RelationalStore on PostgreSQL.
func (p *PostgresStore) BeginLife(ctx context.Context, name string, now time.Time) (l Life, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) error {
		l, err = beginLife(ctx, tx, name, "GREATEST", now)
		return err
	})
	return l, err
}

// Life implements Backend.
func (s *Store) Life(ctx context.Context) (l Life, err error) {
	err = retryBusy(ctx, func() error {
		l, err = readLife(ctx, sqliteShadowTx{s.rdb}, AuthorityLease)
		return err
	})
	return l, err
}

// Life implements Backend on PostgreSQL.
func (p *PostgresStore) Life(ctx context.Context) (Life, error) {
	return readLife(ctx, pgShadowTx{p.pool}, AuthorityLease)
}

// Clock implements Backend. All processes that share a SQLite database are on one
// machine and have its clock.
func (s *Store) Clock(_ context.Context, own time.Time) (time.Time, error) { return own, nil }

// Clock implements Backend on PostgreSQL.
func (p *PostgresStore) Clock(ctx context.Context, _ time.Time) (now time.Time, err error) {
	err = p.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}
