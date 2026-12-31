package store

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/model"
)

// The counts are what counting the runs gives, whatever changes them.
func TestRunCountsAreExact(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		ctx := context.Background()
		actions := []string{"http:pay:*", "http:pay:x", "http:mail:*"}
		check := func(when string) {
			t.Helper()
			for _, scope := range []string{"", "http:pay:*", "http:pay:x", "http:mail:*", "other"} {
				want := db.count(`SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN' AND ` + scopeCondition(scope))
				if got, err := db.b.CountOpenUncertain(ctx, scope); err != nil || got != want {
					t.Fatalf("%s: %d UNCERTAIN in %q, want %d (%v)", when, got, scope, want, err)
				}
			}
			if got, want := db.count(`SELECT CAST(COALESCE(SUM(dispatched), 0) AS INTEGER) FROM run_counts`), db.count(`SELECT COUNT(*) FROM runs WHERE state = 'DISPATCHED'`); got != want {
				t.Fatalf("%s: %d DISPATCHED, want %d", when, got, want)
			}
		}
		var wg sync.WaitGroup
		for w := range 6 {
			wg.Go(func() {
				rng := rand.New(rand.NewPCG(uint64(w), 7))
				for i := range 15 {
					id := fmt.Sprintf("r%d-%d", w, i)
					run := RunRecord{ID: id, ActionName: actions[rng.IntN(3)], IdempotencyKey: id, InputHash: "h", State: []string{StatePending, StateUncertain}[rng.IntN(2)], CreatedAt: "t", UpdatedAt: "t"}
					if err := db.b.CreateRun(ctx, run); err != nil {
						t.Error(err)
						return
					}
					if run.State != StatePending || rng.IntN(4) == 0 {
						continue
					}
					gen, ok, err := db.b.ClaimDispatchLease(ctx, id, StatePending, "o", "2099-01-01T00:00:00Z", "t")
					if err != nil || !ok {
						t.Error(ok, err)
						return
					}
					if rng.IntN(3) > 0 {
						run.State = []string{StateReported, StateUncertain}[rng.IntN(2)]
						if err := db.b.CompleteDispatchedRun(ctx, "o", gen, run); err != nil {
							t.Error(err)
						}
					}
				}
			})
		}
		wg.Wait()
		check("after many writers")
		for _, q := range []string{`DELETE FROM runs WHERE id LIKE 'r1-%'`, `UPDATE runs SET state = 'UNCERTAIN' WHERE id LIKE 'r2-%'`} {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
			check(q)
		}
		// The upgrade counts what is there.
		for _, q := range []string{`DROP TABLE run_counts`, `DROP TABLE rate_limits`, `DROP TABLE rate_reservations`, `DELETE FROM schema_migrations WHERE version = 18`} {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		if _, ok := db.b.(*PostgresStore); ok {
			if err := db.exec(`DROP TRIGGER seigo_count_run ON runs`); err != nil {
				t.Fatal(err)
			}
		}
		for _, q := range []string{
			`INSERT INTO kv_state(namespace, key, value_json, updated_at) VALUES ('rate_limits', 'a', '["2030-01-01T12:00:00Z",1893499200500000000]', 'x')`,
			`INSERT INTO kv_state(namespace, key, value_json, updated_at) VALUES ('rate_limits', 'none', '[]', 'x')`,
		} {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		all := sqliteMigrations()
		if _, ok := db.b.(*PostgresStore); ok {
			all = postgresMigrations()
		}
		if err := db.migrate(all...); err != nil {
			t.Fatal(err)
		}
		check("after the upgrade")
		for _, limit := range []string{model.TargetLimit, model.BreakerLimit} {
			if n := db.count(`SELECT COUNT(*) FROM rate_reservations WHERE action_name = 'a' AND at_ns IN (1893499200000000000, 1893499200500000000) AND limit_name = '` + limit + `'`); n != 2 {
				t.Errorf("%d of 2 calls of the %s limit are left", n, limit)
			}
		}
		if n := db.count(`SELECT COUNT(*) FROM kv_state WHERE namespace = 'rate_limits'`); n != 0 {
			t.Error("the lists are still there")
		}
	})
}

func scopeCondition(scope string) string {
	if scope == "" {
		return `1 = 1`
	}
	if scope[len(scope)-1] == '*' {
		return fmt.Sprintf(`substr(action_name, 1, %d) = '%s'`, len(scope)-1, scope[:len(scope)-1])
	}
	return `action_name = '` + scope + `'`
}

// Claims of different scopes do not wait for each other, and claims that share
// scopes take them in one order.
func TestPostgresCircuitLocksPerScope(t *testing.T) {
	be, err := OpenPostgres(t.Context(), TestPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	a, b := CircuitLimit{Scope: "a", Max: 100}, CircuitLimit{Scope: "b", Max: 100}
	hold, err := be.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, circuitLocks([]CircuitLimit{a})[0]); err != nil {
		t.Fatal(err)
	}
	claim := func(ctx context.Context, id string, limits ...CircuitLimit) error {
		run := claimRun(t, be, id, StatePending)
		_, ok, err := be.ClaimDispatchLease(ctx, run.ID, run.State, "o", "2099-01-01T00:00:00Z", run.CreatedAt, limits...)
		if err == nil && !ok {
			err = errors.New("not claimed")
		}
		return err
	}
	if err := claim(ctx, "other scope", b); err != nil {
		t.Errorf("a claim waited for another scope: %v", err)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if err := claim(short, "same scope", b, a); err == nil {
		t.Error("a claim did not wait for its scope")
	}
	_ = hold.Rollback(ctx)

	if x, y := circuitLocks([]CircuitLimit{a, b, {}, a}), circuitLocks([]CircuitLimit{b, a}); !slices.Equal(x, y) || len(x) != 2 {
		t.Errorf("%v and %v", x, y)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		limits := []CircuitLimit{a, b}
		if i%2 == 1 {
			limits = []CircuitLimit{b, a}
		}
		wg.Go(func() {
			if err := claim(ctx, fmt.Sprint("both ", i), limits...); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// The decisions are those of a full list of calls, at any times and through
// changes of the limit.
func TestReserveRateKeepsTheWindow(t *testing.T) {
	st, err := OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rng := rand.New(rand.NewPCG(3, 4))
	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	admitted, refused := 0, 0
	for c := range 25 {
		l := model.RateLimit{Name: model.TargetLimit, Action: fmt.Sprint("a", c), Max: 1 + rng.IntN(5), Window: time.Duration(5 + rng.IntN(40))}
		now := base
		var log []time.Time
		for range 60 {
			now = now.Add(time.Duration(rng.IntN(int(l.Window)/l.Max + 2)))
			switch rng.IntN(40) {
			case 0:
				l.Max = 1 + rng.IntN(5)
			case 1:
				now = now.Add(-time.Duration(rng.IntN(int(l.Window))))
			}
			log = slices.DeleteFunc(log, func(at time.Time) bool { return at.Before(now.Add(-l.Window)) })
			used, ok, err := st.ReserveRate(t.Context(), l, now)
			if err != nil || ok != (len(log) < l.Max) || ok && used != len(log) || !ok && used < l.Max {
				t.Fatalf("%+v: %d of %d are in the window, got used=%d ok=%v err=%v", l, len(log), l.Max, used, ok, err)
			}
			if ok {
				log = append(log, now)
				admitted++
			} else {
				refused++
			}
		}
	}
	if admitted < 200 || refused < 200 {
		t.Errorf("%d admitted and %d refused show little", admitted, refused)
	}
}

func TestReserveRateHoldsForSimultaneousCalls(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		stores := []Backend{open(), open()}
		if _, ok := stores[0].(*Store); ok {
			stores = stores[:1]
		}
		const calls, limit = 40, 7
		var admitted atomic.Int32
		var wg sync.WaitGroup
		now := time.Now()
		for i := range calls {
			for _, name := range []string{model.TargetLimit, model.BreakerLimit} {
				wg.Go(func() {
					// The clocks of the servers are hours apart.
					at := now
					if _, ok := stores[0].(*PostgresStore); ok {
						at = at.Add(time.Duration(i-calls/2) * time.Hour)
					}
					_, ok, err := stores[i%len(stores)].ReserveRate(context.Background(), model.RateLimit{Name: name, Action: "a", Max: limit, Window: time.Minute}, at)
					if err != nil {
						t.Error(err)
					}
					if ok {
						admitted.Add(1)
					}
				})
			}
		}
		wg.Wait()
		if n := admitted.Load(); n != 2*limit {
			t.Errorf("%d calls were admitted under two limits of %d", n, limit)
		}
	})
}

// Under a flood, calls that are over the limit do not wait for the row.
func TestPostgresFloodIsRefusedWithoutALock(t *testing.T) {
	be, err := OpenPostgres(t.Context(), TestPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	l := model.RateLimit{Name: model.TargetLimit, Action: "a", Max: 3, Window: time.Hour}
	for range l.Max {
		if _, ok, err := be.ReserveRate(t.Context(), l, time.Now()); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	hold, err := be.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(context.Background()) }()
	mustExec(t, hold, `SELECT 1 FROM rate_limits FOR UPDATE`)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if used, ok, err := be.ReserveRate(ctx, l, time.Now()); ok || err != nil || used != l.Max {
		t.Errorf("used=%d ok=%v err=%v", used, ok, err)
	}
}

// The age of the oldest UNCERTAIN run counts from when it became so, and only runs that
// still are UNCERTAIN count.
func TestOldestUncertain(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be := open()
		want := func(when string) {
			t.Helper()
			at := time.Time{}
			if when != "" {
				at, _ = time.Parse(time.RFC3339Nano, when)
			}
			if got, err := be.OldestUncertain(t.Context()); err != nil || !got.Equal(at) {
				t.Fatalf("%v, %v, want %q", got, err, when)
			}
		}
		want("")
		for id, r := range map[string][2]string{
			"new": {StateUncertain, "2026-02-03T00:00:00.000000Z"}, "old": {StateUncertain, "2026-02-01T00:00:00.000000Z"},
			"done": {StateVerified, "2026-01-01T00:00:00.000000Z"}, "open": {StateDispatched, "2026-01-01T00:00:00.000000Z"}} {
			if err := be.CreateRun(t.Context(), RunRecord{ID: id, ActionName: "a", IdempotencyKey: id, InputHash: "h", State: r[0], CreatedAt: "2025-01-01T00:00:00Z", UpdatedAt: r[1]}); err != nil {
				t.Fatal(err)
			}
		}
		want("2026-02-01T00:00:00Z")
	})
}

// The limit counts the runs of the tenant, and not those of a busy one beside it.
func TestTenantRunsAreCountedAlone(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be := open()
		for i, tenant := range []string{"quiet", "quiet", "busy", "busy", "busy"} {
			at := time.Date(2026, 1, 1, 0, i, 0, 0, time.UTC).Format(time.RFC3339Nano)
			r := RunRecord{ID: fmt.Sprint(tenant, i), ActionName: "a", IdempotencyKey: fmt.Sprint("k", i), InputHash: "h", State: StateFailed, TenantID: tenant, CreatedAt: at, UpdatedAt: at}
			if _, _, err := be.CreateRunIfNotExists(t.Context(), r); err != nil {
				t.Fatal(err)
			}
		}
		for tenant, want := range map[string]string{"quiet": "[quiet1 quiet0]", "busy": "[busy4 busy3]"} {
			runs, err := be.ListTenantRuns(t.Context(), tenant, 2)
			var ids []string
			for _, r := range runs {
				ids = append(ids, r.ID)
			}
			if err != nil || fmt.Sprint(ids) != want {
				t.Errorf("%s has %v, want %s, %v", tenant, ids, want, err)
			}
		}
	})
}
