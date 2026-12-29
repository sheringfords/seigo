package store

import "context"

// lockChannel is where servers tell each other on PostgreSQL that a lock is free.
const lockChannel = "seigo_resource_locks"

// NotifyLock tells everybody who listens that the lock of that name is free. Whoever
// can connect to the database can read name.
func (p *PostgresStore) NotifyLock(ctx context.Context, name string) error {
	_, err := p.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, lockChannel, name)
	return err
}

// ListenLocks calls free for each name until ctx ends or the connection breaks. The
// connection is not one of the pool, which a wait must not take away from others.
func (p *PostgresStore) ListenLocks(ctx context.Context, free func(name string)) error {
	return p.listen(ctx, lockChannel, func() {}, free)
}
