package store

import (
	"context"
	"time"
)

// WaitForTurn measures how long a transaction that began now would wait: in SQLite
// until it is the one writer, in PostgreSQL for a connection of the pool.
// It changes nothing. It gives up after a while and says how long that was.
func (s *Store) WaitForTurn(ctx context.Context) (time.Duration, error) {
	begun := time.Now()
	if err := s.mu.lock(ctx); err != nil {
		return 0, err
	}
	defer s.mu.unlock()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	return time.Since(begun), conn.Close()
}

const longTurn = time.Second

// WaitForTurn is Store.WaitForTurn.
func (p *PostgresStore) WaitForTurn(ctx context.Context) (time.Duration, error) {
	begun := time.Now()
	// Of the pool that agents use, whoever asks. The answer of an operator does not wait
	// for it longer than this.
	short, cancel := context.WithTimeout(ctx, longTurn)
	defer cancel()
	conn, err := p.pool.Pool.Acquire(short)
	if err == nil {
		conn.Release()
	} else if ctx.Err() != nil || short.Err() == nil {
		return 0, err
	}
	return time.Since(begun), nil
}
