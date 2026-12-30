package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
)

var testLeaders sync.Map // store.Backend: *store.Leader

// testLeadership makes a server win the lead of be, and returns its leadership.
// The one of the call before is given up, so the epochs follow on each other.
func testLeadership(t *testing.T, be store.Backend) store.Leadership {
	t.Helper()
	ctx := context.Background()
	if old, ok := testLeaders.Load(be); ok {
		if err := old.(*store.Leader).Release(ctx); err != nil {
			t.Fatal(err)
		}
	}
	leader, err := store.NewLeader(be, "serve-maintenance", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l, won, err := leader.TryAcquire(ctx)
	if err != nil || !won {
		t.Fatalf("no leadership: %v %v", won, err)
	}
	testLeaders.Store(be, leader)
	return l
}

// onEachDatabase runs f on a new SQLite and PostgreSQL database. rows returns what
// is in each table.
func onEachDatabase(t *testing.T, f func(t *testing.T, be store.Backend, rows func() map[string][]string)) {
	t.Run("sqlite", func(t *testing.T) {
		dir := t.TempDir()
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		db, err := sql.Open("sqlite", filepath.Join(dir, store.DBFilename))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		read := func(q string, row func(*sql.Rows) error) {
			rows, err := db.Query(q)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				if err := row(rows); err != nil {
					t.Fatal(err)
				}
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
		}
		f(t, st, func() map[string][]string {
			var tables []string
			read(`SELECT name FROM sqlite_master WHERE type = 'table'`, func(r *sql.Rows) error {
				var name string
				err := r.Scan(&name)
				tables = append(tables, name)
				return err
			})
			all := map[string][]string{}
			for _, table := range tables {
				read(`SELECT * FROM "`+table+`"`, func(r *sql.Rows) error {
					cols, err := r.Columns()
					if err != nil {
						return err
					}
					row, into := make([]any, len(cols)), make([]any, len(cols))
					for i := range row {
						into[i] = &row[i]
					}
					err = r.Scan(into...)
					all[table] = append(all[table], fmt.Sprintf("%s", row))
					return err
				})
				slices.Sort(all[table])
			}
			return all
		})
	})
	t.Run("postgres", func(t *testing.T) {
		ctx, dsn := context.Background(), store.TestPostgres(t)
		pg, err := store.OpenPostgres(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.Close() })
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(ctx) })
		read := func(q string) []string {
			rows, err := conn.Query(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			out, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			return out
		}
		f(t, pg, func() map[string][]string {
			all := map[string][]string{}
			for _, table := range read(`SELECT table_name::text FROM information_schema.tables WHERE table_schema = current_schema()`) {
				q := pgx.Identifier{table}.Sanitize()
				if rows := read(`SELECT row_to_json(x)::text FROM ` + q + ` x ORDER BY 1`); len(rows) > 0 {
					all[table] = rows
				}
			}
			return all
		})
	})
}

// sweepWork is a server whose sweep has something to do in each of its parts.
type sweepWork struct {
	s        *Server
	sent     atomic.Int32 // calls that reached the target
	hooks    atomic.Int32 // notifications that were sent
	onSend   func()
	approved string // the run that an accepted callback approves
}

func newSweepWork(t *testing.T, be store.Backend) *sweepWork {
	t.Helper()
	ctx, w := context.Background(), &sweepWork{onSend: func() {}}
	target := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.sent.Add(1)
		w.onSend()
		_, _ = io.WriteString(rw, `{"ok":true}`)
	}))
	t.Cleanup(target.Close)
	in := []byte(strings.Repeat("i", 32))
	hook, err := notify.NewWebhook(be, []byte(strings.Repeat("o", 32)), in)
	if err != nil {
		t.Fatal(err)
	}
	anchor := authority.New(be, filepath.Join(t.TempDir(), "checkpoint.json"), nil)
	if err := anchor.Start(ctx, 0); err != nil {
		t.Fatal(err)
	}
	s := v07ServerOn(t, Options{Store: be, Authority: anchor, NotifyWebhook: hook, WebhookURL: "https://127.0.0.1:1/unavailable",
		Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"approval": {BaseURL: target.URL, RequireApproval: true}}}}, nil)
	w.s = s
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put := func(namespace, key string, v any) {
		t.Helper()
		must(be.UpdateKV(ctx, namespace, key, func([]byte, bool) ([]byte, error) { return json.Marshal(v) }))
	}
	old := s.now().Add(-time.Hour).Format(time.RFC3339Nano)
	run := func(id, state string) {
		t.Helper()
		must(be.CreateRun(ctx, store.RunRecord{ID: id, ActionName: "http:approval:post:/write", IdempotencyKey: id, InputHash: "h",
			Inputs: map[string]string{}, State: state, CreatedAt: old, UpdatedAt: old}))
	}
	// Runs that a stopped server left.
	run("stale-pending", store.StatePending)
	run("lost-dispatch", store.StatePending)
	if _, ok, err := be.ClaimDispatchLease(ctx, "lost-dispatch", store.StatePending, "gone", old, old); err != nil || !ok {
		t.Fatal(ok, err)
	}
	// A rollback of a session, stopped between its two parts.
	_, err = s.epochs.StartSession(ctx, "rolled")
	must(err)
	_, err = s.epochs.Advance(ctx, "rolled")
	must(err)
	_, err = s.memory.Write(ctx, memory.Entry{ID: "from-epoch-2", Content: "x", Principal: "supervisor", Provenance: memory.TrustedUser,
		SessionID: "rolled", BranchID: "main", Epoch: 2, EntryKind: memory.Fact})
	must(err)
	_, _, err = s.prepareMemoryRollback(ctx, "rolled", 1)
	must(err)
	_, err = s.epochs.RollbackAndFork(ctx, "rolled", 1, "again")
	must(err)
	// A saga that was undone, and its memory was not.
	put("sagas", "tx-1", map[string]any{"tx_id": "tx-1", "state": "ABORTED"})
	// A run whose epoch was abandoned.
	run("cancelled", store.StateAwaitingApproval)
	put(epoch.AbandonNamespace, "left", epoch.SessionLedger{Current: 2, Intents: map[string]*epoch.IntentRecord{
		"cancelled": {ID: "cancelled", Epoch: 1, Phase: epoch.PhaseCancelled}}})
	// An approval that was accepted, and a denial.
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	for i, decision := range []string{"approve", "deny"} {
		status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/approval/write", "agent-test-token", map[string]any{"amount": i}, nil)
		v07Status(t, status, http.StatusAccepted)
		var p struct {
			RunID string `json:"run_id"`
		}
		must(json.Unmarshal(body, &p))
		if decision == "approve" {
			w.approved = p.RunID
		}
		put(webhookNamespace(t, be), "accepted-"+decision, map[string]any{"event_id": p.RunID, "kind": notify.ApprovalPending, "expires_at": s.now().Add(time.Hour), "consumed": true,
			"callback": notify.Callback{Kind: notify.ApprovalPending, EventID: p.RunID, Decision: decision, Approver: "supervisor"}})
	}
	// Notifications: one of an old version, and the ones of the two runs, which are due.
	ev, err := hook.Prepare(ctx, w.approved, notify.ApprovalPending, "x", time.Hour)
	must(err)
	put("server_notify_outbox", "legacy", notificationDelivery{Event: ev})
	return w
}

// webhookNamespace is where the webhook of newSweepWork keeps its callbacks: it has
// prepared one for each run that waits.
func webhookNamespace(t *testing.T, be store.Backend) string {
	t.Helper()
	hook, err := notify.NewWebhook(be, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return reflect.ValueOf(hook).Elem().FieldByName("namespace").String()
}

// A leader that was paused goes on with its sweep after another server took over.
// The database refuses every write of it.
func TestStaleLeaderChangesNothing(t *testing.T) {
	onEachDatabase(t, func(t *testing.T, be store.Backend, rows func() map[string][]string) {
		ctx, w := context.Background(), newSweepWork(t, be)
		stale := testLeadership(t, be)
		lead := testLeadership(t, be)

		before := rows()
		if err := w.s.Sweep(ctx, stale); err == nil || !strings.Contains(err.Error(), store.ErrLeadershipLost.Error()) {
			t.Errorf("the sweep of a stale leader: %v", err)
		}
		after := rows()
		for table := range after {
			if !slices.Equal(before[table], after[table]) {
				t.Errorf("a stale leader changed %s:\n%v\n%v", table, before[table], after[table])
			}
		}
		if n := w.sent.Load(); n != 0 {
			t.Errorf("a stale leader sent %d calls", n)
		}
		// What the sweep of an approval writes before its call goes out is refused too.
		ctxStale := store.WithLeadership(ctx, stale)
		if _, err := w.s.guards.CheckExecutionAndAcquire(guard.Request{Context: ctxStale, AgentID: "a", ResourceKey: "r"}, config.GuardPolicy{}, nil); err == nil {
			t.Error("a stale leader took a lock")
		}
		if err := w.s.guards.RecordProvenance("r", guard.Request{Context: ctxStale, AgentID: "a"}); err == nil {
			t.Error("a stale leader recorded a provenance")
		}

		// Control: for the leader in force, all of it is work.
		if err := w.s.Sweep(ctx, lead); err != nil {
			t.Fatal(err)
		}
		after = rows()
		for _, table := range []string{"runs", "events", "kv_state", "memory_entries", "webhook_outbox"} {
			if slices.Equal(before[table], after[table]) {
				t.Errorf("control: the leader left %s as it was", table)
			}
		}
		if n := w.sent.Load(); n != 1 {
			t.Errorf("control: the leader sent %d calls", n)
		}
		for id, want := range map[string]string{"stale-pending": store.StateRetryableConflict, "lost-dispatch": store.StateFailed,
			"cancelled": store.StateFailed, w.approved: store.StateReported} {
			if run, err := be.GetRunByID(ctx, id); err != nil || run.State != want {
				t.Errorf("control: run %s is %+v %v, want %s", id, run, err, want)
			}
		}
	})
}

// The lead goes to another server while a call of the sweep is at its target. The
// call was sent, so its outcome is recorded: the claim protects it.
func TestSweepRecordsACallThatItSent(t *testing.T) {
	onEachDatabase(t, func(t *testing.T, be store.Backend, _ func() map[string][]string) {
		w := newSweepWork(t, be)
		lead := testLeadership(t, be)
		w.onSend = func() { testLeadership(t, be) }
		if err := w.s.Sweep(context.Background(), lead); err == nil {
			t.Error("control: the sweep did not notice")
		}
		if run, err := be.GetRunByID(context.Background(), w.approved); err != nil || run.State != store.StateReported || w.sent.Load() != 1 {
			t.Fatalf("%d calls, and the run is %+v %v", w.sent.Load(), run, err)
		}
	})
}

// A leadership that names no lease, or that is over, sweeps nothing.
func TestSweepNeedsALeadership(t *testing.T) {
	s := v07DurableServer(t, Options{})
	good := testLeadership(t, s.store)
	for name, change := range map[string]func(*store.Leadership){
		"no name":  func(l *store.Leadership) { l.Name = "" },
		"no owner": func(l *store.Leadership) { l.Owner = "" },
		"no epoch": func(l *store.Leadership) { l.Epoch = 0 },
		"over":     func(l *store.Leadership) { l.Deadline = time.Now() },
		"never":    func(l *store.Leadership) { l.Deadline = time.Time{} },
	} {
		l := good
		change(&l)
		if err := s.Sweep(context.Background(), l); err == nil {
			t.Errorf("%s: it swept", name)
		}
	}
	// The clock of the database may be far from the one of this server.
	good.ExpiresAt = time.Now().Add(-time.Hour)
	if err := s.Sweep(context.Background(), good); err != nil {
		t.Fatal(err)
	}
}
