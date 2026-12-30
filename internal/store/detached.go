package store

import (
	"context"
	"time"
)

// detachedFor bounds what is written after its caller may have gone. It is longer than
// the wait for a lock in the database.
const detachedFor = 15 * time.Second

// Detached returns a context for a write that has to be tried also when the caller of
// ctx has gone: what became of an effect, or a lock that is given back. It keeps the
// values of ctx, so an operator keeps the connections of operators, and it has a time
// limit of its own. A write that does not end in time may have been stored or not, and
// is never taken for done.
func Detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), detachedFor)
}

// rollback ends a transaction, also when ctx is over. After a commit it does nothing.
func rollback(ctx context.Context, tx interface{ Rollback(context.Context) error }) {
	ctx, cancel := Detached(ctx)
	defer cancel()
	_ = tx.Rollback(ctx)
}
