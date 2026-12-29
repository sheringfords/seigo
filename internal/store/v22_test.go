package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const awakeURL = "https://hooks.example.com/seigo/secret"

// awakeStore is what the tests of awakeables need of either database.
type awakeStore interface {
	Backend
	RelationalStore
}

func onEachAwakeStore(t *testing.T, test func(t *testing.T, st awakeStore)) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) { test(t, open().(awakeStore)) })
}

func awakeRun(t *testing.T, st Backend, id, url string) RunRecord {
	t.Helper()
	r := RunRecord{ID: id, TenantID: "acme", PrincipalID: "agent", ActionName: "pay", IdempotencyKey: "k-" + id, InputHash: "h",
		Inputs: map[string]string{}, State: StatePending, CreatedAt: awakeAt(0), UpdatedAt: awakeAt(0), CallbackURL: url}
	if err := st.CreateRun(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	return r
}

func awakeAt(seconds int) string {
	return time.Date(2026, 1, 1, 0, 0, seconds, 0, time.UTC).Format(createdAtFormat)
}

func moveRun(t *testing.T, st Backend, id string, states ...string) {
	t.Helper()
	for i, to := range states[1:] {
		if ok, err := st.TransitionRunState(t.Context(), id, states[i], to, "", awakeAt(i+1)); err != nil || !ok {
			t.Fatalf("%s to %s: %v %v", states[i], to, ok, err)
		}
	}
}

// claimCallbacks returns the callbacks that are due, and their rows.
func claimCallbacks(t *testing.T, st RelationalStore) (bodies []Callback, rows []OutboxRow) {
	t.Helper()
	rows, err := st.ClaimDueCallbacks(t.Context(), awakeAt(30), "token", time.Minute, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		var c Callback
		if err := json.Unmarshal([]byte(r.EventJSON), &c); err != nil {
			t.Fatal(err)
		}
		if r.URL != awakeURL || r.ID != c.ID || r.EventID != c.ID || r.Kind != c.Kind || r.ExpiresAt <= r.CreatedAt {
			t.Errorf("%+v", r)
		}
		bodies = append(bodies, c)
	}
	return bodies, rows
}

// Each way out of a wait leaves one callback, with the state it led to. What the
// caller saw in the answer to its own call leaves none.
func TestCallbacksOfARun(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		life, err := st.BeginLife(t.Context(), AuthorityLease, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]struct{ moves, told []string }{
			"approved":  {[]string{StatePending, StateAwaitingApproval, StateDispatched, StateVerified}, []string{StateDispatched, StateVerified}},
			"denied":    {[]string{StatePending, StateAwaitingApproval, StateFailed}, []string{StateFailed}},
			"unclear":   {[]string{StatePending, StateDispatched, StateUncertain, StateReconciled}, []string{StateReconciled}},
			"answered":  {[]string{StatePending, StateDispatched, StateVerified}, nil},
			"conflict":  {[]string{StatePending, StateRetryableConflict, StateDispatched, StateFailed}, nil},
			"a retried": {[]string{StatePending, StateDispatched, StateUncertain, StateDispatched, StateUncertain}, []string{StateDispatched, StateUncertain}},
		} {
			id := strings.ReplaceAll(name, " ", "-")
			awakeRun(t, st, id, awakeURL)
			moveRun(t, st, id, c.moves...)
			got, _ := claimCallbacks(t, st)
			if len(got) != len(c.told) {
				t.Errorf("%s: %+v", name, got)
				continue
			}
			for i, cb := range got {
				want := Callback{ID: fmt.Sprintf("cb:%s:%d:%d", id, life.Number, i+1), Kind: CallbackRunChanged, RunID: id, TenantID: "acme", State: c.told[i],
					PreviousState: cb.PreviousState, Settled: IsTerminal(c.told[i]), AuthorityIncarnation: int64(life.Number), At: cb.At}
				if cb != want || cb.At == "" || cb.PreviousState == "" {
					t.Errorf("%s: %+v, not %+v", name, cb, want)
				}
			}
		}
	})
}

// A transaction that does not commit leaves neither the change nor the callback.
func TestCallbackCommitsWithTheChange(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		awakeRun(t, st, "r", awakeURL)
		moveRun(t, st, "r", StatePending, StateAwaitingApproval)
		failed := errors.New("rolled back")
		write := func(ctx context.Context, fn func(shadowTx) error) error {
			if s, ok := st.(*Store); ok {
				return s.shadowWrite(ctx, fn)
			}
			return st.(*PostgresStore).shadowWrite(ctx, fn)
		}
		if err := write(t.Context(), func(tx shadowTx) error {
			if _, err := tx.exec(t.Context(), `UPDATE runs SET state = 'FAILED' WHERE id = 'r'`); err != nil {
				return err
			}
			return failed
		}); !errors.Is(err, failed) {
			t.Fatal(err)
		}
		if got, _ := claimCallbacks(t, st); len(got) != 0 {
			t.Fatalf("%+v", got)
		}
		// Now the insert of the callback fails, and the change with it.
		breakIt := `ALTER TABLE webhook_outbox RENAME TO outbox_gone`
		if _, ok := st.(*Store); ok {
			breakIt = `CREATE TRIGGER no_outbox BEFORE INSERT ON webhook_outbox BEGIN SELECT RAISE(ABORT, 'no outbox'); END`
		}
		if err := write(t.Context(), func(tx shadowTx) error {
			_, err := tx.exec(t.Context(), breakIt)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if ok, err := st.TransitionRunState(t.Context(), "r", StateAwaitingApproval, StateFailed, "", awakeAt(2)); err == nil {
			t.Fatalf("%v: the run changed without its callback", ok)
		}
		if r, err := st.GetRunByID(t.Context(), "r"); err != nil || r.State != StateAwaitingApproval {
			t.Fatalf("%+v %v", r, err)
		}
	})
}

// A new authority incarnation ends the awakeables of the one before. They announce no
// change any more; the caller hears once that it must look again.
func TestNewIncarnationRetiresAwakeables(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		begin := func() int64 {
			l, err := st.BeginLife(t.Context(), AuthorityLease, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return int64(l.Number)
		}
		retire := func(want int) {
			t.Helper()
			if n, err := st.RetireAwakeables(t.Context(), time.Date(2026, 1, 1, 0, 0, 20, 0, time.UTC)); err != nil || n != want {
				t.Fatalf("%d retired, not %d: %v", n, want, err)
			}
		}
		first := begin()
		for _, id := range []string{"moved", "waits", "again"} {
			awakeRun(t, st, id, awakeURL)
			moveRun(t, st, id, StatePending, StateAwaitingApproval)
		}
		awakeRun(t, st, "plain", "")
		moveRun(t, st, "plain", StatePending, StateAwaitingApproval)
		if _, err := st.RegisterAwakeable(t.Context(), Awakeable{RunID: "plain", Now: awakeAt(1)}); err != nil {
			t.Fatal(err)
		}
		retire(0)
		second := begin()
		moveRun(t, st, "moved", StateAwaitingApproval, StateFailed)
		if got, _ := claimCallbacks(t, st); len(got) != 0 {
			t.Fatalf("an awakeable of incarnation %d spoke in %d: %+v", first, second, got)
		}
		if state, err := st.RegisterAwakeable(t.Context(), Awakeable{RunID: "again", CallbackURL: awakeURL, Now: awakeAt(3)}); err != nil || state != StateAwaitingApproval {
			t.Fatal(state, err)
		}
		retire(4)
		retire(0)
		got, _ := claimCallbacks(t, st)
		states := map[string]string{}
		for _, c := range got {
			states[c.RunID] = c.State
			if c.Kind != CallbackStale || c.AuthorityIncarnation != first {
				t.Errorf("%+v", c)
			}
		}
		if len(got) != 2 || states["moved"] != StateFailed || states["waits"] != StateAwaitingApproval {
			t.Fatalf("%+v", got)
		}
		// Whoever registered again hears of the change in the new incarnation.
		moveRun(t, st, "again", StateAwaitingApproval, StateFailed)
		if got, _ := claimCallbacks(t, st); len(got) != 1 || got[0].Kind != CallbackRunChanged || got[0].AuthorityIncarnation != second {
			t.Fatalf("%+v", got)
		}
	})
}

// A change during a registration is in the state that comes back, or it finds the
// awakeable.
func TestRegistrationLosesNoChange(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		seen, told := 0, 0
		for i := range 60 {
			id := fmt.Sprint("r", i)
			awakeRun(t, st, id, "")
			moveRun(t, st, id, StatePending, StateDispatched)
			var wg sync.WaitGroup
			var state string
			wg.Go(func() {
				var err error
				if state, err = st.RegisterAwakeable(t.Context(), Awakeable{RunID: id, CallbackURL: awakeURL, Now: awakeAt(2)}); err != nil {
					t.Error(err)
				}
			})
			wg.Go(func() {
				if _, err := st.TransitionRunState(t.Context(), id, StateDispatched, StateVerified, "", awakeAt(3)); err != nil {
					t.Error(err)
				}
			})
			wg.Wait()
			got, _ := claimCallbacks(t, st)
			switch {
			case state == StateVerified && len(got) == 0:
				seen++
			case state == StateDispatched && len(got) == 1 && got[0].State == StateVerified:
				told++
			default:
				t.Fatalf("%s: saw %s and was told %+v", id, state, got)
			}
		}
		t.Logf("%d saw the change, %d were told", seen, told)
	})
}

// Callbacks and the notifications of the operator are claimed apart.
func TestCallbacksAndNotificationsAreClaimedApart(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		awakeRun(t, st, "r", awakeURL)
		moveRun(t, st, "r", StatePending, StateAwaitingApproval, StateFailed)
		if err := st.EnqueueWebhookOutbox(t.Context(), OutboxRow{ID: "n", URL: "https://operator.example.com", Format: "generic", EventJSON: "{}", Status: "pending",
			MaxAttempts: 8, NextAttemptAt: awakeAt(0), ExpiresAt: awakeAt(59)}); err != nil {
			t.Fatal(err)
		}
		rows, err := st.ClaimDueWebhookOutbox(t.Context(), awakeAt(10), "a", time.Minute, 10)
		if err != nil || len(rows) != 1 || rows[0].ID != "n" {
			t.Fatalf("%+v %v", rows, err)
		}
		if got, _ := claimCallbacks(t, st); len(got) != 1 {
			t.Fatalf("%+v", got)
		}
	})
}

// A run that has settled gets no awakeable, and one that is not there an error.
func TestRegisterNothingForASettledRun(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		awakeRun(t, st, "r", "")
		moveRun(t, st, "r", StatePending, StateFailed)
		if state, err := st.RegisterAwakeable(t.Context(), Awakeable{RunID: "r", CallbackURL: awakeURL, Now: awakeAt(1)}); err != nil || state != StateFailed {
			t.Fatal(state, err)
		}
		if _, err := st.RegisterAwakeable(t.Context(), Awakeable{RunID: "none", Now: awakeAt(1)}); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		if _, err := st.BeginLife(t.Context(), AuthorityLease, time.Now()); err != nil {
			t.Fatal(err)
		}
		if n, err := st.RetireAwakeables(t.Context(), time.Now()); err != nil || n != 0 {
			t.Fatal(n, err)
		}
		if states, err := st.RunStates(t.Context(), []string{"r", "none"}); err != nil || len(states) != 1 || states["r"] != StateFailed {
			t.Fatal(states, err)
		}
	})
}

// A run from before the migration can be waited for after it, and a time that nobody
// can read stops no change.
func TestMigrationV22KeepsOldRuns(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		stmts := []string{`DROP TRIGGER seigo_awaken`}
		if _, pg := db.b.(*PostgresStore); pg {
			stmts = []string{`DROP TRIGGER seigo_awaken ON runs`, `DROP FUNCTION seigo_awaken`}
		}
		for _, q := range append(stmts, `DROP TABLE run_awakeables`, `DELETE FROM schema_migrations WHERE version = 22`) {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		awakeRun(t, db.b, "old", "")
		moveRun(t, db.b, "old", StatePending, StateAwaitingApproval)
		b, err := db.reopen()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = b.Close() }()
		if _, err := b.RegisterAwakeable(t.Context(), Awakeable{RunID: "old", CallbackURL: awakeURL, Now: awakeAt(2)}); err != nil {
			t.Fatal(err)
		}
		if ok, err := b.TransitionRunState(t.Context(), "old", StateAwaitingApproval, StateFailed, "", "no time"); err != nil || !ok {
			t.Fatal(ok, err)
		}
		rows, err := b.(awakeStore).ClaimDueCallbacks(t.Context(), awakeAt(9), "t", time.Minute, 9)
		if err != nil || len(rows) != 1 || !strings.HasPrefix(rows[0].ExpiresAt, "9999") {
			t.Fatalf("%+v %v", rows, err)
		}
	})
}
