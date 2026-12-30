package server

// Minimal-region saga repair and operator resolution through the real HTTP
// routes, the real engine and real shell commands on a SQLite store.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
	"github.com/sheringfords/seigo/internal/tx"
)

// sagaConfig: undo-<step> appends its operation key to undo.log and is
// verified unless the file block-<step> exists.
func sagaConfig(base string) *config.Config {
	cfg := &config.Config{Version: 1, Actions: map[string]config.Action{}, Targets: map[string]config.TargetConfig{"plain": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base}}}
	for _, id := range []string{"a", "b", "c", "d", "f"} {
		cfg.Actions["undo-"+id] = config.Action{Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command:   `echo "$SEIGO_IDEMPOTENCY_KEY" >> undo.log; if [ -e slow-` + id + ` ]; then sleep 4; fi`,
			VerifyCmd: "test ! -e block-" + id, Timeout: "20s",
		}
	}
	return cfg
}

type sagaEnv struct {
	*phaseCEnv
	dir string
}

func openSaga(t *testing.T, allowShell bool) *sagaEnv {
	t.Helper()
	base, applied := phaseCUpstream(t)
	dir := t.TempDir()
	e, _ := openPhaseC(t, dir, base, applied, func(o *Options) {
		o.Config = sagaConfig(base)
		o.AllowShellActions = allowShell
		o.Warnings = &strings.Builder{}
		o.Auth = AuthConfig{
			AgentTokens:      map[string]string{"agent": "worker", "globex-agent": "globex-worker"},
			OperatorTokens:   map[string]string{"op": "supervisor", "globex-op": "globex-boss"},
			PrincipalTenants: map[string]string{"worker": "default", "supervisor": "default", "globex-worker": "globex", "globex-boss": "globex"},
		}
	})
	return &sagaEnv{phaseCEnv: e, dir: dir}
}

func (e *sagaEnv) must(t *testing.T, want int, method, path, token, body string) map[string]any {
	t.Helper()
	st, out := e.req(t, method, path, token, body, nil)
	if st != want {
		t.Fatalf("%s %s as %s: %d %v, want %d", method, path, token, st, out, want)
	}
	return out
}

// begin commits a <- b <- d, a <- c and the independent f, each step bound to
// a run that went through the proxy.
func (e *sagaEnv) begin(t *testing.T, txID string) {
	t.Helper()
	e.must(t, 201, "POST", "/v1/tx", "op", `{"tx_id":"`+txID+`"}`)
	for _, st := range [][2]string{{"a", `[]`}, {"b", `["a"]`}, {"c", `["a"]`}, {"d", `["b"]`}, {"f", `[]`}} {
		req, _ := http.NewRequest("POST", e.ts.URL+"/proxy/plain/"+txID+"/"+st[0], strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer agent")
		req.Header.Set("Content-Type", "application/json")
		resp, err := testintent.Do(e.ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		run, err := e.st.GetRunByID(context.Background(), resp.Header.Get("X-Seigo-Run-Id"))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("forward %s: %d %v", st[0], resp.StatusCode, err)
		}
		step, _ := json.Marshal(map[string]any{"id": st[0], "action": run.ActionName, "depends_on": json.RawMessage(st[1]), "compensate_action": "undo-" + st[0]})
		e.must(t, 201, "POST", "/v1/tx/"+txID+"/step", "op", string(step))
		e.must(t, 200, "POST", "/v1/tx/"+txID+"/commit-step", "op", `{"step_id":"`+st[0]+`","run_id":"`+run.ID+`"}`)
	}
}

func (e *sagaEnv) states(t *testing.T, txID string) map[string]string {
	t.Helper()
	s, err := e.s.txCoord.Get(t.Context(), txID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for id, st := range s.Steps {
		out[id] = st.State
	}
	return out
}

func (e *sagaEnv) touch(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// sent lists the operation keys of the inverses that really ran.
func sent(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "undo.log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return strings.Fields(string(raw))
}

func wantSent(t *testing.T, dir string, want ...string) {
	t.Helper()
	if got := sent(t, dir); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("inverses sent: %v, want %v", got, want)
	}
}

func (e *sagaEnv) event(t *testing.T, txID, typ string) *proof.Event {
	t.Helper()
	if v, err := e.s.txCoord.VerifyProof(t.Context(), txID); err != nil || !v.Valid {
		t.Fatalf("saga event chain: %+v %v", v, err)
	}
	s, _ := e.s.txCoord.Get(t.Context(), txID)
	for i := len(s.Events) - 1; i >= 0; i-- {
		if s.Events[i].EventType == typ {
			return &s.Events[i]
		}
	}
	return nil
}

func TestTxRepairKeepsIndependentBranches(t *testing.T) {
	e := openSaga(t, true)
	e.begin(t, "t1")
	before := e.states(t, "t1")

	e.must(t, 403, "POST", "/v1/tx/t1/repair", "agent", `{"failed_step_id":"b","reason":"x"}`)
	e.must(t, 404, "POST", "/v1/tx/t1/repair", "globex-op", `{"failed_step_id":"b","reason":"x"}`)
	e.must(t, 404, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"nope","reason":"x"}`)
	e.must(t, 400, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"b"}`)
	plan, _ := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"b","plan_only":true}`)["plan"].(map[string]any)
	if !reflect.DeepEqual(plan["compensate"], []any{"d", "b"}) || !reflect.DeepEqual(plan["untouched"], []any{"a", "c", "f"}) {
		t.Fatalf("plan %v", plan)
	}
	if got := e.states(t, "t1"); !reflect.DeepEqual(got, before) || e.event(t, "t1", "saga_repair_planned") != nil {
		t.Fatalf("a refusal or a plan changed the saga: %v", got)
	}
	wantSent(t, e.dir)

	rep := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"b","reason":"wrong price"}`)
	if rep["complete"] != true || !reflect.DeepEqual(rep["compensated"], []any{"d", "b"}) {
		t.Fatalf("report %v", rep)
	}
	wantSent(t, e.dir, "comp:t1:d", "comp:t1:b")
	want := map[string]string{"a": tx.StepCommitted, "b": tx.StepCompensated, "c": tx.StepCommitted, "d": tx.StepCompensated, "f": tx.StepCommitted}
	if got := e.states(t, "t1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("states %v", got)
	}
	if ev := e.event(t, "t1", "saga_repair_planned"); ev == nil || ev.Actor != "supervisor" || ev.Details["reason"] != "wrong price" {
		t.Fatalf("signed plan %+v", ev)
	}
	e.must(t, 200, "POST", "/v1/tx/t1/commit", "op", "")
}

func TestTxRepairNeedsShellActions(t *testing.T) {
	e := openSaga(t, false)
	e.begin(t, "t1")
	before := e.states(t, "t1")
	if out := e.must(t, 403, "POST", "/v1/tx/t1/repair", "op", `{"failed_step_id":"b","reason":"x"}`); out["error"] != "shell_actions_disabled" {
		t.Fatalf("%v", out)
	}
	if got := e.states(t, "t1"); !reflect.DeepEqual(got, before) {
		t.Fatalf("states %v", got)
	}
	wantSent(t, e.dir)
}

// An inverse whose verification fails has no known outcome. It is not sent
// again until an operator says what happened, and that answer is the same in
// the saga and in the run behind it.
func TestTxResolveHeldInverse(t *testing.T) {
	const repair = `{"failed_step_id":"b","reason":"bad"}`
	hold := func(t *testing.T) (*sagaEnv, string, store.RunRecord) {
		e := openSaga(t, true)
		e.begin(t, "t1")
		e.touch(t, "block-d")
		for i := 0; i < 2; i++ { // the second call resumes and must not send d again
			rep := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", repair)
			if rep["complete"] == true || !reflect.DeepEqual(rep["uncertain"], []any{"d"}) {
				t.Fatalf("pass %d: %v", i, rep)
			}
		}
		wantSent(t, e.dir, "comp:t1:d")
		if got := e.states(t, "t1"); got["d"] != tx.StepCompensationUncertain || got["b"] != tx.StepCommitted {
			t.Fatalf("states %v", got)
		}
		s, _ := e.s.txCoord.Get(t.Context(), "t1")
		run, err := e.st.GetRunByIdempotencyKey(context.Background(), "comp:t1:d")
		if err != nil || run.State != store.StateUncertain {
			t.Fatalf("run %+v %v", run, err)
		}
		return e, s.Steps["d"].CompAttemptID, *run
	}

	t.Run("applied", func(t *testing.T) {
		e, attempt, run := hold(t)
		const path = "/v1/tx/t1/steps/d/resolve"
		ok := `{"outcome":"applied","reason":"seen in the ledger","attempt_id":"` + attempt + `"}`
		e.must(t, 403, "POST", path, "agent", ok)
		e.must(t, 404, "POST", path, "globex-op", ok)
		e.must(t, 400, "POST", path, "op", `{"outcome":"maybe","reason":"x"}`)
		e.must(t, 400, "POST", path, "op", `{"outcome":"applied","reason":" "}`)
		e.must(t, 409, "POST", path, "op", `{"outcome":"applied","reason":"x","attempt_id":"comp:t1:d:1"}`)
		e.must(t, 404, "POST", "/v1/tx/t1/steps/zz/resolve", "op", ok)
		e.must(t, 409, "POST", "/v1/tx/t1/steps/b/resolve", "op", `{"outcome":"applied","reason":"x"}`)
		if r, _ := e.st.GetRunByID(context.Background(), run.ID); r.State != store.StateUncertain {
			t.Fatalf("a refused resolution settled the run: %s", r.State)
		}
		out := e.must(t, 200, "POST", path, "op", ok)
		if out["step_state"] != tx.StepCompensated || out["repair_step"] != "b" {
			t.Fatalf("%v", out)
		}
		r, _ := e.st.GetRunByID(context.Background(), run.ID)
		if r.State != "RECONCILED" || r.ReconciliationDisposition != "succeeded" || r.ReconciliationActor != "supervisor" {
			t.Fatalf("run %+v", r)
		}
		ev := e.event(t, "t1", "saga_step_resolved")
		if ev == nil || ev.Actor != "supervisor" || ev.Details["reason"] != "seen in the ledger" || ev.Details["outcome"] != "applied" {
			t.Fatalf("event %+v", ev)
		}
		if rep := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", repair); rep["complete"] != true || rep["resumed"] != true {
			t.Fatalf("%v", rep)
		}
		wantSent(t, e.dir, "comp:t1:d", "comp:t1:b")
		e.must(t, 409, "POST", path, "op", ok) // nothing is held any more
	})
	t.Run("not applied", func(t *testing.T) {
		e, _, _ := hold(t)
		// The request can still arrive: absent now is not absent for good.
		e.must(t, 409, "POST", "/v1/tx/t1/steps/d/resolve", "op", `{"outcome":"not_applied","reason":"absent"}`)
		if s, _ := e.s.txCoord.Get(t.Context(), "t1"); s.Steps["d"].Resolving != nil || s.Steps["d"].State != tx.StepCompensationUncertain {
			t.Fatalf("the refused resolution stayed: %+v", s.Steps["d"])
		}
		e.s.engine.Now = func() time.Time { return time.Now().Add(time.Hour) }
		out := e.must(t, 200, "POST", "/v1/tx/t1/steps/d/resolve", "op", `{"outcome":"not_applied","reason":"absent"}`)
		if out["step_state"] != tx.StepCompensationFailed {
			t.Fatalf("%v", out)
		}
		_ = os.Remove(filepath.Join(e.dir, "block-d"))
		if rep := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", repair); rep["complete"] != true {
			t.Fatalf("%v", rep)
		}
		wantSent(t, e.dir, "comp:t1:d", "comp:t1:d:2", "comp:t1:b")
	})
	// The state a crash leaves between the end of the run and the saga record;
	// the run's part of it is written by the test.
	t.Run("contradicts a finished run", func(t *testing.T) {
		e, _, run := hold(t)
		db, err := sql.Open("sqlite", filepath.Join(e.dir, store.DBFilename))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`UPDATE runs SET state = 'VERIFIED' WHERE id = ?`, run.ID)
		if err = errors.Join(err, db.Close()); err != nil {
			t.Fatal(err)
		}
		const path = "/v1/tx/t1/steps/d/resolve"
		e.must(t, 409, "POST", path, "op", `{"outcome":"not_applied","reason":"x"}`)
		e.must(t, 200, "POST", path, "op", `{"outcome":"applied","reason":"x"}`)
	})
	t.Run("contradicts the run", func(t *testing.T) {
		e, _, run := hold(t)
		e.must(t, 200, "POST", "/v1/runs/"+run.ID+"/reconcile", "op", `{"disposition":"succeeded","reason":"seen"}`)
		e.must(t, 409, "POST", "/v1/tx/t1/steps/d/resolve", "op", `{"outcome":"not_applied","reason":"x"}`)
		if got := e.states(t, "t1"); got["d"] != tx.StepCompensationUncertain {
			t.Fatalf("states %v", got)
		}
	})
}

// TestSagaRepairHelper is the server process TestTxRepairSurvivesSIGKILL kills.
func TestSagaRepairHelper(t *testing.T) {
	dir := os.Getenv("SEIGO_SAGA_HELPER_DIR")
	if dir == "" {
		return
	}
	e, _ := openPhaseC(t, dir, "http://127.0.0.1:1", new(atomic.Int64), sagaCrashOptions)
	if err := os.WriteFile(filepath.Join(dir, "addr"), []byte(e.ts.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute)
}

func sagaCrashOptions(o *Options) {
	o.Config = sagaConfig("http://127.0.0.1:1")
	o.AllowShellActions = true
	o.Warnings = &strings.Builder{}
	o.Auth = AuthConfig{OperatorTokens: map[string]string{"op": "supervisor"}}
}

// The server is killed with SIGKILL while the inverse of d runs. A restarted
// server keeps the plan, does not take over a live lease, does not send d
// again, and finishes once the operator has settled d.
func TestTxRepairSurvivesSIGKILL(t *testing.T) {
	first := openSaga(t, true)
	first.begin(t, "t1")
	first.touch(t, "slow-d")
	first.ts.Close()
	_ = first.st.Close()
	dir := first.dir

	cmd := exec.Command(os.Args[0], "-test.run=^TestSagaRepairHelper$")
	cmd.Env = append(os.Environ(), "SEIGO_SAGA_HELPER_DIR="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatal("timed out waiting for " + what)
	}
	var addr string
	wait("the server", func() bool { b, _ := os.ReadFile(filepath.Join(dir, "addr")); addr = string(b); return addr != "" })
	const repair = `{"failed_step_id":"b","reason":"bad"}`
	go func() {
		req, _ := http.NewRequest("POST", addr+"/v1/tx/t1/repair", strings.NewReader(repair))
		req.Header.Set("Authorization", "Bearer op")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	wait("the inverse of d", func() bool { return len(sent(t, dir)) == 1 })
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_, _ = cmd.Process.Wait()

	e2, _ := openPhaseC(t, dir, "http://127.0.0.1:1", new(atomic.Int64), sagaCrashOptions)
	e := &sagaEnv{phaseCEnv: e2, dir: dir}
	if got := e.states(t, "t1"); got["d"] != tx.StepCompensating {
		t.Fatalf("states after the crash: %v", got)
	}
	e.must(t, 409, "POST", "/v1/tx/t1/repair", "op", repair)
	e.must(t, 409, "POST", "/v1/tx/t1/steps/d/resolve", "op", `{"outcome":"applied","reason":"x"}`)

	// The lease of the dead process runs out (its clock is moved, not waited for).
	if err := e.st.UpdateKV(context.Background(), "sagas", "t1", func(cur []byte, _ bool) ([]byte, error) {
		var s tx.Saga
		if err := json.Unmarshal(cur, &s); err != nil {
			return nil, err
		}
		s.Repair.LeaseExpiresAt = time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
		return json.Marshal(&s)
	}); err != nil {
		t.Fatal(err)
	}
	rep := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", repair)
	if rep["resumed"] != true || rep["complete"] == true || !reflect.DeepEqual(rep["uncertain"], []any{"d"}) {
		t.Fatalf("resume: %v", rep)
	}
	if ev := e.event(t, "t1", "saga_repair_resumed"); ev == nil || ev.Actor != "supervisor" {
		t.Fatalf("resume event %+v", ev)
	}
	e.must(t, 200, "POST", "/v1/tx/t1/steps/d/resolve", "op", `{"outcome":"applied","reason":"seen"}`)
	if rep := e.must(t, 200, "POST", "/v1/tx/t1/repair", "op", repair); rep["complete"] != true {
		t.Fatalf("finish: %v", rep)
	}
	wantSent(t, dir, "comp:t1:d", "comp:t1:b")
}

// Compensating a whole saga over HTTP runs shell inverses too, so it needs the
// same opt-in as repairing a part of it. A refusal changes nothing, and what
// has no inverse to run still works.
func TestTxCompensateNeedsShellActions(t *testing.T) {
	e := openSaga(t, false)
	e.begin(t, "t1")
	before := e.states(t, "t1")
	out := e.must(t, 403, "POST", "/v1/tx/t1/compensate", "op", `{"failed_step_id":"b","reason":"bad"}`)
	if out["error"] != "shell_actions_disabled" || len(out["pending_inverses"].([]any)) != 5 {
		t.Fatalf("%v", out)
	}
	wantSent(t, e.dir)
	saga, err := e.s.txCoord.Get(t.Context(), "t1")
	if after := e.states(t, "t1"); err != nil || saga.State != tx.StateOpen || !maps.Equal(before, after) {
		t.Fatalf("the refusal changed the saga: %v %v -> %v", err, before, after)
	}
	// The saga gained a step after the check: the executor itself refuses.
	if err := e.s.inverses("t1", true)(t.Context(), *saga.Steps["a"]); !errors.Is(err, errShellActionsDisabled) {
		t.Fatalf("%v", err)
	}
	wantSent(t, e.dir)

	// Nothing to run: a saga whose only step never happened is closed.
	e.must(t, 201, "POST", "/v1/tx", "op", `{"tx_id":"t2"}`)
	e.must(t, 201, "POST", "/v1/tx/t2/step", "op", `{"id":"a","action":"proxy:plain","compensate_action":"undo-a"}`)
	if out := e.must(t, 200, "POST", "/v1/tx/t2/compensate", "op", `{"failed_step_id":"a","reason":"never sent"}`); out["final_state"] != tx.StateCompensated {
		t.Fatalf("%v", out)
	}
	wantSent(t, e.dir)
}

func TestTxCompensateRunsWithShellActions(t *testing.T) {
	e := openSaga(t, true)
	e.begin(t, "t1")
	if out := e.must(t, 200, "POST", "/v1/tx/t1/compensate", "op", `{"failed_step_id":"b","reason":"bad"}`); out["final_state"] != tx.StateCompensated {
		t.Fatalf("%v", out)
	}
	if got := sent(t, e.dir); len(got) != 5 || got[4] != "comp:t1:a" {
		t.Fatalf("inverses sent: %v", got)
	}
	// Repeated, it answers from the record.
	e.must(t, 200, "POST", "/v1/tx/t1/compensate", "op", `{"failed_step_id":"b","reason":"bad"}`)
	if got := sent(t, e.dir); len(got) != 5 {
		t.Fatalf("an inverse ran twice: %v", got)
	}
}
