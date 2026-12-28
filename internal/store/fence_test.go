package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// kvLeaders is a backend whose leaders are in kv_state.
type kvLeaders struct{ Backend }

// The database refuses a write under a leadership that is not in force, in whichever
// table the leader is.
func TestLeadershipFencesWrites(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, ctx := open(), context.Background()
		for name, leads := range map[string]Backend{"table": be, "kv": kvLeaders{be}} {
			write := func(ctx context.Context) error {
				return be.UpdateKV(ctx, "work", name, func([]byte, bool) ([]byte, error) { return []byte(`1`), nil })
			}
			acquire := func(l *Leader) Leadership {
				t.Helper()
				token, won, err := l.TryAcquire(ctx)
				if err != nil || !won {
					t.Fatalf("%s: %v %v", name, won, err)
				}
				return token
			}
			leader, err := NewLeader(leads, name, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			first := acquire(leader)
			if left := time.Until(first.Deadline); first.Name != name || left <= 0 || left > time.Minute {
				t.Fatalf("%s: leadership %+v", name, first)
			}
			if err := write(WithLeadership(ctx, first)); err != nil {
				t.Fatalf("%s: the leader: %v", name, err)
			}
			if next, err := leader.Renew(ctx); err != nil || next.Name != name || next.Deadline.Before(first.Deadline) {
				t.Fatalf("%s: renewed %+v %v", name, next, err)
			}
			if err := leader.Release(ctx); err != nil {
				t.Fatal(err)
			}
			if err := write(WithLeadership(ctx, first)); !errors.Is(err, ErrLeadershipLost) {
				t.Errorf("%s: after the release: %v", name, err)
			}
			second := acquire(leader) // the same owner, another epoch
			if err := write(WithLeadership(ctx, first)); !errors.Is(err, ErrLeadershipLost) {
				t.Errorf("%s: under epoch %d of %d: %v", name, first.Epoch, second.Epoch, err)
			}
			other := second
			other.Owner = "somebody"
			none := second
			none.Name = ""
			for what, l := range map[string]Leadership{"another owner": other, "no lease": none, "nothing": {}} {
				if err := write(WithLeadership(ctx, l)); !errors.Is(err, ErrLeadershipLost) {
					t.Errorf("%s: %s: %v", name, what, err)
				}
			}
			if err := write(WithoutLeadership(WithLeadership(ctx, first))); err != nil {
				t.Errorf("%s: without a leadership: %v", name, err)
			}
			if err := write(WithLeadership(ctx, second)); err != nil {
				t.Errorf("%s: the leader again: %v", name, err)
			}
		}
	})
}

// Nobody takes the lead over between the check of a write and its commit.
func TestSuccessorWaitsForTheWrite(t *testing.T) {
	ctx := context.Background()
	pg, err := OpenPostgres(ctx, TestPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	leader, err := NewLeader(pg, "lead", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	l, _, err := leader.TryAcquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pg.pool.Begin(WithLeadership(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	released := make(chan error, 1)
	go func() { released <- leader.Release(ctx) }()
	select {
	case err := <-released:
		t.Fatalf("the lead changed during a write: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	reading, err := pg.pool.BeginTx(WithLeadership(ctx, l), pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatalf("whoever led may still read: %v", err)
	}
	_ = reading.Rollback(ctx)
}
