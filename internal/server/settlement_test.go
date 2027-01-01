package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// forgetful is a store that takes no outcome while its switches are on.
type forgetful struct {
	store.Backend
	outcome, late atomic.Bool
}

func (f *forgetful) CompleteWithEvents(ctx context.Context, id *proof.Identity, owner string, gen int64, r store.RunRecord, evs ...proof.Event) error {
	if f.outcome.Load() {
		return errors.New("the database is away")
	}
	return f.Backend.CompleteWithEvents(ctx, id, owner, gen, r, evs...)
}

func (f *forgetful) AutoReconcile(ctx context.Context, id *proof.Identity, r store.RunRecord, a, b proof.Event) (bool, error) {
	if f.late.Load() {
		return false, errors.New("the database is away")
	}
	return f.Backend.AutoReconcile(ctx, id, r, a, b)
}

type settleWorld struct {
	t      *testing.T
	be     *forgetful
	srv    *Server
	ts     *httptest.Server
	calls  atomic.Int64
	during func() // while the target has the call
	answer func(http.ResponseWriter)
}

func newSettleWorld(t *testing.T, be store.Backend) *settleWorld {
	t.Helper()
	w := &settleWorld{t: t, be: &forgetful{Backend: be}, during: func() {}, answer: func(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"paid":true}`) }}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.calls.Add(1)
		w.during()
		w.answer(rw)
	}))
	t.Cleanup(up.Close)
	w.srv = v07Server(t, Options{Store: w.be, Now: time.Now, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}}}})
	w.ts = httptest.NewServer(w.srv)
	t.Cleanup(w.ts.Close)
	return w
}

func (w *settleWorld) pay(key string) (int, http.Header, []byte) {
	w.t.Helper()
	return v07Request(w.t, w.ts.Client(), w.ts.URL, "POST", "/proxy/pay/v1/pay", "agent-test-token", map[string]any{"key": key}, map[string]string{protocol.HeaderKey: key})
}

func (w *settleWorld) run(h http.Header) store.RunRecord {
	w.t.Helper()
	run, err := w.be.GetRunByID(context.Background(), h.Get(protocol.HeaderRunID))
	if err != nil {
		w.t.Fatal(err)
	}
	return *run
}

// The target did it. Whatever goes wrong with the record of that, the caller gets the
// answer of the target, and a header when it is not recorded.
func TestCallerGetsTheSuccess(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		w := newSettleWorld(t, open())
		loseClaim := func() {
			runs, err := w.be.ListRuns(context.Background(), 1)
			if err != nil || len(runs) != 1 {
				t.Error(err)
				return
			}
			run := runs[0]
			store.AgeClaim(t, w.be.Backend, run.ID, time.Hour)
			if err := w.srv.kernel().Recover(context.Background(), &run); err != nil {
				t.Error(err)
			}
			// This process sends the run, so only another one would take it for abandoned.
			other := w.srv.kernel()
			other.Owner, other.Active = "another", nil
			fresh, err := w.be.GetRunByID(context.Background(), run.ID)
			if err != nil {
				t.Error(err)
				return
			}
			if err := other.Recover(context.Background(), fresh); err != nil || fresh.State != store.StateUncertain {
				t.Errorf("the claim is not lost: %s, %v", fresh.State, err)
			}
		}
		for _, c := range []struct {
			name          string
			outcome, late bool
			during        func()
			state         string
			warned        bool
		}{
			{"recorded", false, false, func() {}, store.StateReported, false},
			{"the claim is lost", false, false, loseClaim, store.StateReconciled, false},
			{"the claim is lost and the database is away", false, true, loseClaim, store.StateUncertain, true},
			{"the database is away", true, false, func() {}, store.StateDispatched, true},
		} {
			w.be.outcome.Store(c.outcome)
			w.be.late.Store(c.late)
			w.during = c.during
			before := w.calls.Load()
			code, h, body := w.pay(c.name)
			run := w.run(h)
			if code != http.StatusOK || string(body) != `{"paid":true}` || run.State != c.state {
				t.Errorf("%s: %d %s, the run is %s", c.name, code, body, run.State)
			}
			if got := h.Get(protocol.HeaderSettlementWarning); (got == protocol.NotRecorded) != c.warned || !c.warned && got != "" {
				t.Errorf("%s: the warning is %q", c.name, got)
			}
			w.be.outcome.Store(false)
			w.be.late.Store(false)
			w.during = func() { t.Errorf("%s: the target got the call again", c.name) }
			code, h, body = w.pay(c.name)
			if w.calls.Load() != before+1 {
				t.Errorf("%s: %d calls", c.name, w.calls.Load()-before)
			}
			if c.state == store.StateReconciled {
				// Reconciled by whoever: the answer says that it is done.
				if code != http.StatusOK || h.Get(protocol.HeaderReconciled) != "true" {
					t.Errorf("%s, again: %d %s", c.name, code, body)
				}
			} else if !c.warned && (code != http.StatusOK || string(body) != `{"paid":true}` || h.Get(protocol.HeaderDeduplicated) != "true") {
				t.Errorf("%s, again: %d %s", c.name, code, body)
			}
			if c.warned && code != http.StatusConflict {
				t.Errorf("%s, again: %d %s", c.name, code, body)
			}
		}
	})
}

// An answer that is no text comes back byte by byte and with its type, also the second time, and an
// operator sees it in base64 and is told so.
func TestBinaryAnswerOverHTTP(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		w := newSettleWorld(t, open())
		for name, answer := range map[string]string{"pdf": "%PDF-1.7\n%\xe2\xe3\xcf\xd3\x00", "protobuf": "\x0a\x03\x00\x01\xff"} {
			w.answer = func(rw http.ResponseWriter) {
				rw.Header().Set("Content-Type", "application/x-"+name)
				_, _ = io.WriteString(rw, answer)
			}
			code, h, body := w.pay(name)
			if code != http.StatusOK || string(body) != answer || h.Get("Content-Type") != "application/x-"+name || h.Get(protocol.HeaderSettlementWarning) != "" {
				t.Errorf("%s: %d %q %v", name, code, body, h)
			}
			if run := w.run(h); run.State != store.StateReported || run.TargetOutput != answer {
				t.Errorf("%s: the run is %s with %q", name, run.State, run.TargetOutput)
			}
			id := h.Get(protocol.HeaderRunID)
			code, h, body = w.pay(name)
			if code != http.StatusOK || string(body) != answer || h.Get("Content-Type") != "application/x-"+name || h.Get(protocol.HeaderDeduplicated) != "true" {
				t.Errorf("%s, again: %d %q %v", name, code, body, h)
			}
			code, _, body = v07Request(t, w.ts.Client(), w.ts.URL, "GET", "/v1/runs/"+id, "operator-test-token", nil, nil)
			var shown struct {
				Run store.RunRecord `json:"run"`
			}
			if err := json.Unmarshal(body, &shown); err != nil || code != http.StatusOK || shown.Run.TargetOutputEncoding != store.OutputBase64 ||
				shown.Run.TargetOutput != base64.StdEncoding.EncodeToString([]byte(answer)) {
				t.Errorf("%s is shown as %d %s: %v", name, code, body, err)
			}
		}
		if w.calls.Load() != 2 {
			t.Errorf("%d calls", w.calls.Load())
		}
	})
}

func TestRequestsOfOperators(t *testing.T) {
	for _, c := range []struct {
		path               string
		operator, reserved bool
	}{
		{"/v1/health", false, true},
		{"/metrics", false, true},
		{"/v1/webhooks/callback", false, true},
		{"/v1/runs", true, true},
		{"/v1/runs/r/approve", true, true},
		{"/v1/runs/r/reconcile", true, true},
		{"/v1/runs/r", false, false},
		{"/proxy/pay/v1/pay", true, false},
		{"/mcp/pay", true, false},
		{"/v1/effects/prepare", true, false},
	} {
		if ofOperators(c.path, c.operator) != c.reserved {
			t.Errorf("%s of an operator %v: %v", c.path, c.operator, !c.reserved)
		}
	}
}

// Agents hold every connection that they have. An operator still sees the server and
// its runs, and stops one.
func TestOperatorActsWhileAgentsHoldTheDatabase(t *testing.T) {
	ctx, dsn := context.Background(), store.TestPostgres(t)
	pg, err := store.OpenPostgresWith(ctx, dsn, store.PostgresOptions{Connections: 3, OperatorConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	s := v07Server(t, Options{Store: pg, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay": {BaseURL: "http://127.0.0.1:1", Policy: &config.PolicyConfig{Default: config.DefaultRequireApproval}}}}})
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	ts.Client().Timeout = 5 * time.Second // an operator who waits for agents fails the test and does not hang it
	call := func(method, path, token string, body any) (int, string) {
		t.Helper()
		code, h, raw := v07Request(t, ts.Client(), ts.URL, method, path, token, body, nil)
		return code, h.Get(protocol.HeaderRunID) + " " + string(raw)
	}
	code, out := call("POST", "/proxy/pay/v1/pay", "agent-test-token", map[string]any{"n": 1})
	id, _, _ := strings.Cut(out, " ")
	if code != http.StatusAccepted || id == "" {
		t.Fatalf("%d %s", code, out)
	}
	code, h, raw := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/pay/v1/pay", "agent-test-token", map[string]any{"n": 2}, map[string]string{protocol.HeaderResourceKey: "account"})
	locked := h.Get(protocol.HeaderRunID)
	if code != http.StatusAccepted || locked == "" {
		t.Fatalf("%d %s", code, raw)
	}

	busy, release := context.WithCancel(ctx)
	var agents sync.WaitGroup
	held := make(chan struct{}, 3)
	for i := range 3 {
		agents.Go(func() {
			_ = pg.UpdateKV(ctx, "busy", string(rune('a'+i)), func([]byte, bool) ([]byte, error) {
				held <- struct{}{}
				<-busy.Done()
				return []byte(`{}`), nil
			})
		})
	}
	defer func() { release(); agents.Wait() }()
	for range 3 {
		<-held
	}

	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for _, c := range []struct {
		method, path string
		body         map[string]any
		want         int
	}{
		{"GET", "/v1/health", nil, 200},
		{"GET", "/v1/runs", nil, 200},
		{"GET", "/v1/runs/" + id, nil, 200},
		{"GET", "/v1/changes", nil, 200},
		{"POST", "/v1/leases", map[string]any{"allowed_actions": []string{"pay"}, "max_calls": 1, "expires_at": soon}, 201},
		{"POST", "/v1/leases/never-made/revoke", nil, 200},
		{"POST", "/v1/quarantine", map[string]any{"target": "agent-9", "reason": "test"}, 200},
		{"GET", "/v1/quarantine", nil, 200},
		{"POST", "/v1/epochs/start", map[string]any{"session_id": "s"}, 201},
		{"POST", "/v1/epochs/advance", map[string]any{"session_id": "s"}, 200},
		{"POST", "/v1/epochs/approvals", map[string]any{"session_id": "s", "approval_id": "a", "epoch": 2, "branch_id": "main"}, 201},
		{"POST", "/v1/epochs/rollback", map[string]any{"session_id": "s", "to_epoch": 1}, 200},
		{"GET", "/v1/concurrency/res", nil, 200},
		{"POST", "/v1/tx", map[string]any{"tx_id": "t"}, 201},
		{"GET", "/v1/tx", nil, 200},
		{"GET", "/v1/tx/t", nil, 200},
		{"POST", "/v1/tx/t/step", map[string]any{"id": "one", "action": "pay"}, 201},
		{"POST", "/v1/tx/t/compensate", map[string]any{"reason": "test"}, 200},
		{"POST", "/v1/gitfence/acquire", map[string]any{"scopes": []string{"repo:r/pkg:p"}, "run_id": "r", "ttl_seconds": 60}, 201},
		{"POST", "/v1/principals/revoke", map[string]any{"principal": "agent-9", "reason": "test"}, 200},
		{"POST", "/v1/runs/" + locked + "/approve", nil, 200}, // its target cannot be reached: UNCERTAIN
		{"POST", "/v1/runs/" + id + "/deny", map[string]any{"reason": "no"}, 200},
		// Whatever these answer, they answer soon.
		{"POST", "/v1/runs/" + locked + "/probe", nil, 0},
		{"POST", "/v1/runs/" + locked + "/reconcile", map[string]any{"disposition": "failed", "reason": "test"}, 0},
		{"POST", "/v1/runs/" + locked + "/approval-token", nil, 0},
		{"POST", "/v1/runs/" + locked + "/heartbeat", nil, 0},
		{"GET", "/v1/runs/" + locked + "/proof", nil, 0},
		{"GET", "/v1/runs/" + locked + "/receipt", nil, 0},
		{"GET", "/v1/changes/" + locked, nil, 0},
		{"GET", "/v1/remote-profile", nil, 0},
		{"POST", "/v1/gitfence/release", map[string]any{"lease_id": "never-made"}, 0},
		{"POST", "/v1/tx/t/steps/one/resolve", map[string]any{"outcome": "not_applied", "reason": "test"}, 0},
		{"POST", "/v1/tx/t/repair", map[string]any{"reason": "test"}, 0},
		{"POST", "/v1/tx/t/commit", map[string]any{}, 0},
		{"GET", "/v1/memory", nil, 0},
		{"POST", "/v1/memory/revoke", map[string]any{"origin": "mail"}, 0},
		{"GET", "/v1/ifc/budget", nil, 0},
		{"POST", "/v1/ifc/budget-grants", map[string]any{"grant_id": "g", "principal": "worker", "bits": 1, "reason": "test"}, 0},
		{"POST", "/v1/devices/challenge", map[string]any{"principal": "worker"}, 0},
	} {
		begun := time.Now()
		code, out := call(c.method, c.path, "operator-test-token", c.body)
		t.Logf("%s %s: %d %.150s", c.method, c.path, code, out)
		if c.want != 0 && code != c.want {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, out)
		}
		if took := time.Since(begun); took > 3*time.Second {
			t.Errorf("%s %s waited %s", c.method, c.path, took)
		}
	}
	run, err := pg.GetRunByID(store.ForOperators(ctx), id)
	if err != nil || run.State != store.StateFailed {
		t.Errorf("the run is %+v, %v", run, err)
	}
}
