package permit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

const at = "2026-01-02T03:04:05.000000Z"

var lease = Lease{Owner: "server-a", ExpiresAt: "2099-01-01T00:00:00Z", Now: at}

// onStores runs test on a new database of each kind. open opens it, again after
// it was closed: what a process does that is started anew.
func onStores(t *testing.T, test func(t *testing.T, open func() store.Backend)) {
	t.Run("sqlite", func(t *testing.T) {
		dir := t.TempDir()
		test(t, func() store.Backend {
			st, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("SEIGO_TEST_PG_DSN")
		if dsn == "" {
			t.Skip("SEIGO_TEST_PG_DSN not set")
		}
		ctx := context.Background()
		admin, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		schema := fmt.Sprintf("permit_%d", time.Now().UnixNano())
		if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
			admin.Close()
		})
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		test(t, func() store.Backend {
			pg, err := store.OpenPostgres(ctx, dsn+sep+"search_path="+schema)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.Close() })
			return pg
		})
	})
}

func newRun(t *testing.T, be store.Backend, id string) store.RunRecord {
	t.Helper()
	run := store.RunRecord{ID: id, ActionName: "http:pay", IdempotencyKey: "key-" + id, InputHash: "hash-" + id, State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if err := be.CreateRun(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	return run
}

func dispatch(t *testing.T, be store.Backend, run *store.RunRecord) *DispatchClaim {
	t.Helper()
	c, err := Dispatch(context.Background(), be, run, store.StatePending, lease)
	if err != nil || c == nil {
		t.Fatalf("claim: %v %v", c, err)
	}
	return c
}

// again is the claim that another process would hold if it knew all of c: the
// memory of the first one is gone.
func again(be store.Backend, c *DispatchClaim) *DispatchClaim {
	return &DispatchClaim{be: be, use: c.use}
}

func TestDispatchClaimIsUsedOnceAcrossReopen(t *testing.T) {
	onStores(t, func(t *testing.T, open func() store.Backend) {
		ctx := context.Background()
		be := open()
		spent, unspent := newRun(t, be, "spent"), newRun(t, be, "unspent")
		c1, c2 := dispatch(t, be, &spent), dispatch(t, be, &unspent)
		if spent.State != store.StateDispatched || spent.DispatchGeneration != 1 || spent.DispatchOwner != lease.Owner || spent.LeaseExpiresAt != lease.ExpiresAt {
			t.Fatalf("the run does not show its claim: %+v", spent)
		}
		// A second claim of the same run is not given.
		copied := spent
		if c, err := Dispatch(ctx, be, &copied, store.StatePending, lease); c != nil || err != nil {
			t.Fatalf("second claim: %v %v", c, err)
		}
		if err := c1.Use(ctx, spent); err != nil {
			t.Fatal(err)
		}
		if err := c1.Use(ctx, spent); !errors.Is(err, ErrUsed) || Unsent(err) {
			t.Fatalf("second use: %v", err)
		}
		if err := be.(interface{ Close() error }).Close(); err != nil {
			t.Fatal(err)
		}

		be = open()
		if err := again(be, c1).Use(ctx, spent); !errors.Is(err, ErrUsed) || Unsent(err) {
			t.Fatalf("use after a restart: %v", err)
		}
		// What was not used before the restart is still good, and once only.
		if err := again(be, c2).Use(ctx, unspent); err != nil {
			t.Fatal(err)
		}
		if err := again(be, c2).Use(ctx, unspent); !errors.Is(err, ErrUsed) {
			t.Fatalf("second use after a restart: %v", err)
		}
	})
}

// Many goroutines use one claim, and claims that are equal but do not share
// memory, as in two processes. One of all wins.
func TestDispatchClaimRace(t *testing.T) {
	onStores(t, func(t *testing.T, open func() store.Backend) {
		ctx := context.Background()
		be := open()
		run := newRun(t, be, "raced")
		c := dispatch(t, be, &run)
		others := []*DispatchClaim{c, again(be, c), again(open(), c)}
		var won atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 24 {
			wg.Go(func() {
				<-start
				switch err := others[i%len(others)].Use(ctx, run); {
				case err == nil:
					won.Add(1)
				case !errors.Is(err, ErrUsed):
					t.Errorf("use: %v", err)
				}
			})
		}
		close(start)
		wg.Wait()
		if won.Load() != 1 {
			t.Fatalf("%d uses succeeded", won.Load())
		}
	})
}

func TestDispatchClaimIsBound(t *testing.T) {
	onStores(t, func(t *testing.T, open func() store.Backend) {
		ctx := context.Background()
		be := open()
		run, other := newRun(t, be, "bound"), newRun(t, be, "other")
		c := dispatch(t, be, &run)
		dispatch(t, be, &other)

		// In memory: the claim of one run is not good for another one.
		for name, change := range map[string]func(*store.RunRecord){
			"run":        func(r *store.RunRecord) { r.ID = other.ID },
			"owner":      func(r *store.RunRecord) { r.DispatchOwner = "server-b" },
			"generation": func(r *store.RunRecord) { r.DispatchGeneration++ },
			"operation":  func(r *store.RunRecord) { r.ActionName = "http:refund" },
			"resource":   func(r *store.RunRecord) { r.InputHash = "hash-changed" },
		} {
			changed := run
			change(&changed)
			if err := c.Use(ctx, changed); !errors.Is(err, ErrOther) {
				t.Errorf("another %s: %v", name, err)
			}
		}
		// In the store: the same, for a claim that says so itself.
		for name, tc := range map[string]struct {
			change func(*store.DispatchUse)
			want   error
		}{
			"run":         {func(u *store.DispatchUse) { u.RunID = "none" }, store.ErrLeaseLost},
			"owner":       {func(u *store.DispatchUse) { u.Owner = "server-b" }, store.ErrLeaseLost},
			"generation":  {func(u *store.DispatchUse) { u.Generation++ }, store.ErrLeaseLost},
			"operation":   {func(u *store.DispatchUse) { u.Operation = "http:refund" }, store.ErrClaimMismatch},
			"resource":    {func(u *store.DispatchUse) { u.Resource = "hash-changed" }, store.ErrClaimMismatch},
			"incarnation": {func(u *store.DispatchUse) { u.Incarnation++ }, store.ErrClaimMismatch},
			"no owner":    {func(u *store.DispatchUse) { u.Owner = "" }, store.ErrLeaseLost},
		} {
			u := c.use
			tc.change(&u)
			if err := be.UseDispatch(ctx, u); !errors.Is(err, tc.want) {
				t.Errorf("another %s in the store: %v, want %v", name, err, tc.want)
			}
		}
		// None of these used it up.
		if err := c.Use(ctx, run); err != nil {
			t.Fatal(err)
		}
	})
}

// A claim ends with the life of the store that gave it, and with its lease.
func TestDispatchClaimEnds(t *testing.T) {
	onStores(t, func(t *testing.T, open func() store.Backend) {
		ctx := context.Background()
		be := open()
		rel := be.(store.RelationalStore)
		run, swept := newRun(t, be, "old-life"), newRun(t, be, "swept")
		c1, c2 := dispatch(t, be, &run), dispatch(t, be, &swept)

		swept.State, swept.ErrorSummary = store.StateUncertain, "lease expired"
		if err := be.CompleteDispatchedRun(ctx, lease.Owner, 1, swept); err != nil {
			t.Fatal(err)
		}
		swept.State = store.StateDispatched
		if err := c2.Use(ctx, swept); !errors.Is(err, store.ErrLeaseLost) || Unsent(err) {
			t.Fatalf("a claim whose run was swept: %v", err)
		}

		if _, err := rel.BumpLeaderAuthorityIncarnation(ctx, store.AuthorityLease, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := c1.Use(ctx, run); !errors.Is(err, store.ErrClaimMismatch) || !Unsent(err) {
			t.Fatalf("a claim of the life before: %v", err)
		}
		next := newRun(t, be, "new-life")
		if err := dispatch(t, be, &next).Use(ctx, next); err != nil {
			t.Fatal(err)
		}
	})
}

// countingStore counts what reaches the store, and can fail.
type countingStore struct {
	store.Backend
	uses atomic.Int32
	err  error
}

func (s *countingStore) UseDispatch(ctx context.Context, u store.DispatchUse) error {
	s.uses.Add(1)
	if s.err != nil {
		return s.err
	}
	return s.Backend.UseDispatch(ctx, u)
}

// Whoever does not know whether the store took the claim must not send, and
// must not try again either.
func TestDispatchClaimIsSpentInMemoryFirst(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	be := &countingStore{Backend: st, err: errors.New("connection lost")}
	run := newRun(t, be, "failed")
	c := dispatch(t, be, &run)
	if err := c.Use(ctx, run); err == nil || !Unsent(err) {
		t.Fatalf("a store that fails: %v", err)
	}
	be.err = nil
	if err := c.Use(ctx, run); !errors.Is(err, ErrUsed) || be.uses.Load() != 1 {
		t.Fatalf("after a failure: %v, the store was asked %d times", err, be.uses.Load())
	}

	// Nothing that was not made here is good.
	for _, none := range []*DispatchClaim{nil, {}} {
		if err := none.Use(ctx, run); !errors.Is(err, ErrNone) {
			t.Fatalf("a claim from nowhere: %v", err)
		}
	}
}

func TestRetryClaim(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	run := newRun(t, st, "retried")
	first := dispatch(t, st, &run)
	if err := first.Use(ctx, run); err != nil {
		t.Fatal(err)
	}
	old := run
	run.State, run.ErrorSummary = store.StateUncertain, "no answer"
	if err := st.CompleteDispatchedRun(ctx, lease.Owner, 1, run); err != nil {
		t.Fatal(err)
	}
	evidence := proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: at, Actor: "probe", Summary: "absent"}
	second, err := Retry(ctx, st, id, &run, lease, 1, evidence)
	if err != nil || second == nil || run.DispatchGeneration != 2 {
		t.Fatalf("retry: %v %v generation=%d", second, err, run.DispatchGeneration)
	}
	// The first claim does not become good again, and the second is one more use.
	if err := again(st, first).Use(ctx, old); !errors.Is(err, ErrUsed) {
		t.Fatalf("the claim before the retry: %v", err)
	}
	if err := second.Use(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := again(st, second).Use(ctx, run); !errors.Is(err, ErrUsed) {
		t.Fatalf("second use of the retry: %v", err)
	}
}

func TestApprovalPermitIsUsedOnceAcrossReopen(t *testing.T) {
	onStores(t, func(t *testing.T, open func() store.Backend) {
		ctx := context.Background()
		be := open()
		run := store.RunRecord{ID: "r1", InputHash: "h1"}
		a := Approval{TokenID: "jti-1", RunID: "r1", InputHash: "h1", Approver: "ann", Now: at}

		var won atomic.Pointer[ApprovalPermit]
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				p, err := Redeem(ctx, be, a)
				if err == nil {
					won.Store(p)
					wins.Add(1)
				} else if !errors.Is(err, ErrUsed) {
					t.Errorf("redeem: %v", err)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("the token was redeemed %d times", wins.Load())
		}
		if err := be.(interface{ Close() error }).Close(); err != nil {
			t.Fatal(err)
		}
		if p, err := Redeem(ctx, open(), a); p != nil || !errors.Is(err, ErrUsed) {
			t.Fatalf("redeemed again after a restart: %v %v", p, err)
		}

		p := won.Load()
		if err := p.Use(store.RunRecord{ID: "r2", InputHash: "h1"}, "ann"); !errors.Is(err, ErrOther) {
			t.Errorf("another run: %v", err)
		}
		if err := p.Use(store.RunRecord{ID: "r1", InputHash: "h2"}, "ann"); !errors.Is(err, ErrOther) {
			t.Errorf("another input: %v", err)
		}
		if err := p.Use(run, "bob"); !errors.Is(err, ErrOther) {
			t.Errorf("another approver: %v", err)
		}
		var used atomic.Int32
		for range 12 {
			wg.Go(func() {
				if p.Use(run, "ann") == nil {
					used.Add(1)
				}
			})
		}
		wg.Wait()
		if used.Load() != 1 {
			t.Fatalf("the permit was used %d times", used.Load())
		}
		for _, none := range []*ApprovalPermit{nil, {}} {
			if err := none.Use(run, "ann"); !errors.Is(err, ErrNone) {
				t.Errorf("a permit from nowhere: %v", err)
			}
		}
		if _, err := Redeem(ctx, open(), Approval{RunID: "r1", Approver: "ann"}); !errors.Is(err, ErrNone) {
			t.Errorf("no token: %v", err)
		}
	})
}
