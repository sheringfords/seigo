package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// One row that cannot be read is skipped and logged once. All other recovery
// work goes on, in the same sweep and in the next one.
func TestSweepSkipsMalformedRows(t *testing.T) {
	base, applied := phaseCUpstream(t)
	dir := t.TempDir()
	log := &bytes.Buffer{}
	e, _ := openPhaseC(t, dir, base, applied, func(o *Options) { o.Warnings = log })
	ctx := context.Background()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, id := range []string{"run_1", "run_2", "run_3", "run_4"} {
		if _, _, err := e.st.CreateRunIfNotExists(ctx, store.RunRecord{ID: id, ActionName: "a", IdempotencyKey: id, State: store.StatePending, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := e.st.ClaimDispatchLease(ctx, id, store.StatePending, "dead", "2020-01-01T00:00:00Z", now); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, store.DBFilename))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`UPDATE runs SET input_json = '{' WHERE id = 'run_1'`, `UPDATE runs SET dispatch_pid = 'x' WHERE id = 'run_2'`, `UPDATE runs SET lease_expires_at = 'soon' WHERE id = 'run_3'`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for ns, raw := range map[string]string{"sagas": `{"tx_id":7}`, "server_memory_rollbacks": `[`, epoch.AbandonNamespace: `{"intents":{"run_4":null}}`} {
		if err := e.st.UpdateKV(ctx, ns, "bad", func([]byte, bool) ([]byte, error) { return []byte(raw), nil }); err != nil {
			t.Fatal(err)
		}
	}
	good, _ := json.Marshal(tx.Saga{TxID: "good", State: tx.StateCompensated})
	if err := e.st.UpdateKV(ctx, "sagas", "good", func([]byte, bool) ([]byte, error) { return good, nil }); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		phaseBSweep(t, e.s)
	}
	run, err := e.st.GetRunByID(ctx, "run_4")
	if err != nil || run.State != store.StateFailed { // nobody used its claim
		t.Fatalf("%+v %v", run, err)
	}
	if evs, _ := e.st.ListEvents(ctx, "run_4"); len(evs) != 1 || evs[0].EventType != proof.EventFailed {
		t.Fatalf("%+v", evs)
	}
	if _, ok, _ := e.st.GetKV(ctx, "server_saga_memory_rollbacks", "good"); !ok {
		t.Error("the memory of the readable saga was not rolled back")
	}
	for _, want := range []string{"run key=run_1", "run key=run_2", "run key=run_3", "sagas key=bad", "server_memory_rollbacks key=bad", epoch.AbandonNamespace + " key=bad"} {
		if n := strings.Count(log.String(), `"recovery skips a row that it cannot read" kind=`+want+" "); n != 1 {
			t.Errorf("%s was logged %d times:\n%s", want, n, log)
		}
	}
}

// The server and its engine use one guard kernel.
func TestServerSharesGuardKernel(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for name, eng := range map[string]*engine.Engine{"own": nil, "handed in": engine.New(&config.Config{Version: 1}, st, id, dir)} {
		s := New(Options{InsecureLocalDev: true, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Engine: eng, Warnings: &bytes.Buffer{}})
		if g := s.engine.Guards; g == nil || g.Airlock != s.airlock || g.Concurrency != s.concurrency {
			t.Errorf("%s: two guard kernels in one process", name)
		}
	}
}

// Over HTTP: a run that nobody reported to the saga holds compensation, found
// by its operation key or attached by hand, and only by its own tenant.
func TestTxSeesRunsOfOpenSteps(t *testing.T) {
	e := openSaga(t, true)
	send := func(path, key string) string {
		t.Helper()
		if st, out := e.req(t, "POST", "/proxy/plain"+path, "agent", `{}`, map[string]string{"X-Seigo-Key": key}); st != 200 {
			t.Fatalf("send %s: %d %v", path, st, out)
		}
		runs, err := e.st.ListRuns(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return runs[0].ID
	}
	const step = `{"id":"s","action":"http:plain:post:/s","compensate_action":"undo-a","operation_key":"k1"`
	e.must(t, 201, "POST", "/v1/tx", "op", `{"tx_id":"t1"}`)
	e.must(t, 400, "POST", "/v1/tx/t1/step", "op", step+`}`)
	e.must(t, 201, "POST", "/v1/tx/t1/step", "op", step+`,"operation_principal":"worker"}`)
	e.must(t, 201, "POST", "/v1/tx/t1/step", "op", `{"id":"u","action":"http:plain:post:/u","compensate_action":"undo-b"}`)
	run := send("/s", "k1")
	const fail = `{"failed_step_id":"u","reason":"x"}`
	if out := e.must(t, 409, "POST", "/v1/tx/t1/compensate", "op", fail); !strings.Contains(out["error"].(string), run) {
		t.Fatalf("%v", out)
	}
	e.must(t, 200, "POST", "/v1/tx/t1/commit-step", "op", `{"step_id":"s","run_id":"`+run+`"}`)

	other := send("/u", "k2")
	const attach = "/v1/tx/t1/steps/u/run"
	e.must(t, 403, "POST", attach, "agent", `{"run_id":"`+other+`"}`)
	e.must(t, 404, "POST", attach, "globex-op", `{"run_id":"`+other+`"}`)
	e.must(t, 404, "POST", attach, "op", `{"run_id":"run_none"}`)
	e.must(t, 409, "POST", attach, "op", `{"run_id":"`+run+`"}`)
	e.must(t, 200, "POST", attach, "op", `{"run_id":"`+other+`"}`)
	if out := e.must(t, 409, "POST", "/v1/tx/t1/compensate", "op", fail); !strings.Contains(out["error"].(string), other) {
		t.Fatalf("%v", out)
	}
	e.must(t, 200, "POST", "/v1/tx/t1/commit-step", "op", `{"step_id":"u","run_id":"`+other+`"}`)
	e.must(t, 200, "POST", "/v1/tx/t1/compensate", "op", fail)
	wantSent(t, e.dir, "comp:t1:u", "comp:t1:s")
}

func TestTxRepairAcceptsOrphansOnlyWhenAsked(t *testing.T) {
	e := openSaga(t, true)
	e.begin(t, "t1")
	st, _ := e.req(t, "POST", "/proxy/plain/keep", "agent", `{}`, nil)
	runs, err := e.st.ListRuns(context.Background(), 1)
	if err != nil || st != 200 {
		t.Fatal(st, err)
	}
	e.must(t, 201, "POST", "/v1/tx/t1/step", "op", `{"id":"keep","action":"http:plain:post:/keep","depends_on":["d"],"policy":{"compensate":"retain"}}`)
	e.must(t, 200, "POST", "/v1/tx/t1/commit-step", "op", `{"step_id":"keep","run_id":"`+runs[0].ID+`"}`)
	if out := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"d","plan_only":true}`); !slices.Equal(out["plan"].(map[string]any)["orphans"].([]any), []any{"keep"}) {
		t.Fatalf("%v", out)
	}
	e.must(t, 409, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"d","reason":"x"}`)
	wantSent(t, e.dir)
	if out := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"d","reason":"x","accept_orphans":true}`); out["complete"] != true {
		t.Fatalf("%v", out)
	}
	wantSent(t, e.dir, "comp:t1:d")
}
