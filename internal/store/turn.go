package store

import (
	"context"
	"time"
)

// WaitForTurn measures how long a transaction that began now would wait: in SQLite
// until it is the one writer, in PostgreSQL for a connection of the pool.
// It changes nothing.
func (s *Store) WaitForTurn(ctx context.Context) (time.Duration, error) {
	begun := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	return time.Since(begun), conn.Close()
}

// WaitForTurn is Store.WaitForTurn.
func (p *PostgresStore) WaitForTurn(ctx context.Context) (time.Duration, error) {
	begun := time.Now()
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	conn.Release()
	return time.Since(begun), nil
}
