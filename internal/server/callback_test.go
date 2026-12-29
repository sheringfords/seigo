package server

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// callbackEnv is a target whose calls need an approval, a receiver of callbacks, and
// servers that come and go on one store.
type callbackEnv struct {
	t        *testing.T
	cfg      *config.Config
	dir      string
	id       *proof.Identity
	now      func() time.Time
	receiver *httptest.Server
	effects  atomic.Int32 // calls that the target got
	leaked   atomic.Int32 // of these, those that had the URL of a callback
	fail     atomic.Int32 // how many callbacks are answered with an error yet

	mu  sync.Mutex
	got []gotCallback
}

type gotCallback struct {
	key  string
	body string
	store.Callback
}

func newCallbackEnv(t *testing.T) *callbackEnv {
	t.Helper()
	e := &callbackEnv{t: t, dir: t.TempDir()}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.effects.Add(1)
		if len(r.Header.Values("X-Seigo-Callback-URL")) > 0 {
			e.leaked.Add(1)
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	t.Cleanup(up.Close)
	var err error
	if e.id, _, err = proof.LoadOrCreateIdentity(e.dir); err != nil {
		t.Fatal(err)
	}
	e.receiver = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		now := time.Now()
		if e.now != nil {
			now = e.now()
		}
		if err := notify.VerifyCallbackSignature(e.id.PublicKey, r.Header.Get("X-Seigo-Callback-Signature"), body, now, time.Hour); err != nil {
			t.Errorf("%s: %v", body, err)
		}
		g := gotCallback{key: r.Header.Get("X-Seigo-Idempotency-Key"), body: string(body)}
		if err := json.Unmarshal(body, &g.Callback); err != nil || g.key != g.ID || g.key == "" {
			t.Errorf("key %q, body %s: %v", g.key, body, err)
		}
		e.mu.Lock()
		e.got = append(e.got, g)
		e.mu.Unlock()
		if e.fail.Add(-1) >= 0 {
			w.WriteHeader(http.StatusBadGateway) // it has read the callback
		}
	}))
	t.Cleanup(e.receiver.Close)
	e.cfg = &config.Config{Version: 1, CallbackAllowlist: []string{e.receiver.URL + "/hooks/"},
		Targets: map[string]config.TargetConfig{"api": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultRequireApproval}}}}
	if err := e.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return e
}

// serve starts a server, in an incarnation of its own as seigo serve does.
func (e *callbackEnv) serve(be store.Backend, raw store.RelationalStore) *attributeEnv {
	e.t.Helper()
	if _, err := raw.BeginLife(e.t.Context(), store.AuthorityLease, time.Now()); err != nil {
		e.t.Fatal(err)
	}
	s := New(Options{Config: e.cfg, Store: be, Identity: e.id, StateDir: e.dir, WorkDir: e.dir, Warnings: io.Discard, Auth: hardeningTenants(), Now: e.now})
	pool := x509.NewCertPool()
	pool.AddCert(e.receiver.Certificate())
	s.callbacks.TrustForTest(e.receiver.Listener.Addr().String(), pool)
	front := httptest.NewServer(s)
	e.t.Cleanup(front.Close)
	return &attributeEnv{t: e.t, s: s, url: front.URL}
}

func (e *callbackEnv) callback() http.Header {
	return http.Header{"X-Seigo-Callback-Url": {e.receiver.URL + "/hooks/secret"}, "X-Seigo-Key": {"k1"}}
}

func (e *callbackEnv) received() []gotCallback {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.got)
}

// The URL must be in the list. Without a list there are no callbacks at all.
func TestCallbackURLMustBeAllowed(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newCallbackEnv(t)
		s := e.serve(st, st.(store.RelationalStore))
		refused := func(why string, h http.Header) {
			t.Helper()
			if code, out := s.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, h); code != http.StatusBadRequest || out["error"] != "invalid_callback_url" {
				t.Errorf("%s: %d %v", why, code, out)
			}
			code, out := s.do("a-token", http.MethodPost, "/mcp/api", attributeCall, h)
			raw, _ := json.Marshal(out)
			if code != http.StatusBadRequest || !strings.Contains(string(raw), "invalid_callback_url") || strings.Contains(string(raw), "secret") {
				t.Errorf("mcp, %s: %d %s", why, code, raw)
			}
		}
		good := e.receiver.URL + "/hooks/secret"
		for why, values := range map[string][]string{
			"another path": {e.receiver.URL + "/secret"}, "another host": {"https://169.254.169.254/hooks/secret"}, "no TLS": {strings.Replace(good, "https", "http", 1)},
			"twice": {good, good}, "empty": {""},
		} {
			refused(why, http.Header{"X-Seigo-Callback-Url": values})
		}
		e.cfg.CallbackAllowlist = nil
		refused("no list", e.callback())
		if page, err := st.QueryRuns(t.Context(), store.RunQuery{AllTenants: true}); err != nil || len(page.Runs) != 0 || e.effects.Load() != 0 {
			t.Fatalf("%d runs, %d calls, %v", len(page.Runs), e.effects.Load(), err)
		}
	})
}

// The receiver fails again and again. It gets the same callback each time, and the
// call was sent to the target once. The URL stays in Seigo.
func TestCallbackStormSendsTheCallOnce(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newCallbackEnv(t)
		clock := dst.NewSimClock(time.Now().UTC())
		e.now = clock.Now
		s := e.serve(st, st.(store.RelationalStore))
		code, out := s.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, e.callback())
		id, _ := out["run_id"].(string)
		if code != http.StatusAccepted || id == "" {
			t.Fatalf("%d %v", code, out)
		}
		if code, out := s.do("a-op-token", http.MethodPost, "/v1/runs/"+id+"/approve", "{}", nil); code != http.StatusOK {
			t.Fatalf("%d %v", code, out)
		}
		e.fail.Store(15)
		for range 30 {
			if err := s.s.Sweep(t.Context(), testLeadership(t, st)); err != nil {
				t.Fatal(err)
			}
			clock.Advance(6 * time.Minute)
		}
		got := e.received()
		bodies := map[string]string{}
		for _, g := range got {
			if old, ok := bodies[g.key]; ok && old != g.body {
				t.Errorf("%s has two bodies: %s and %s", g.key, old, g.body)
			}
			bodies[g.key] = g.body
		}
		if len(got) != 17 || len(bodies) != 2 || e.effects.Load() != 1 || e.leaked.Load() != 0 {
			t.Fatalf("%d callbacks with %d keys, %d calls of the target, %d with the URL", len(got), len(bodies), e.effects.Load(), e.leaked.Load())
		}
		for _, path := range []string{"/v1/runs/" + id, "/v1/runs?limit=10", "/v1/runs/" + id + "/proof"} {
			_, out := s.do("a-op-token", http.MethodGet, path, "", nil)
			if raw, _ := json.Marshal(out); strings.Contains(string(raw), "hooks/secret") {
				t.Errorf("%s shows the URL: %s", path, raw)
			}
		}
	})
}

// A call that comes again registers the URL for the run that is there already.
func TestRepeatedCallRegistersItsCallback(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newCallbackEnv(t)
		s := e.serve(st, st.(store.RelationalStore))
		h := e.callback()
		h.Del("X-Seigo-Callback-Url")
		_, out := s.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, h)
		id := out["run_id"].(string)
		// The same key of another agent is another run, so nobody listens in with it.
		if code, _ := s.do("a2-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, e.callback()); code != http.StatusAccepted {
			t.Fatalf("%d", code)
		}
		if code, out := s.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, e.callback()); code != http.StatusAccepted || out["run_id"] != id {
			t.Fatalf("%d %v", code, out)
		}
		if code, out := s.do("a-op-token", http.MethodPost, "/v1/runs/"+id+"/deny", "{}", nil); code != http.StatusOK {
			t.Fatalf("%d %v", code, out)
		}
		if err := s.s.Sweep(t.Context(), testLeadership(t, st)); err != nil {
			t.Fatal(err)
		}
		got := e.received()
		if len(got) != 1 || got[0].RunID != id || got[0].State != store.StateFailed || !got[0].Settled || got[0].TenantID != "acme" {
			t.Fatalf("%+v", got)
		}
	})
}

// The process is killed before or after each step that an approval takes in the
// store. The server that starts next sends what was committed: whoever saw the run
// leave its wait is told, with one key for each callback, and the target got the call
// at most once.
func TestDST_CallbackSurvivesACrashAfterTheApproval(t *testing.T) {
	const everyStep = 80
	seen := map[string]int{}
	for n := uint64(1); ; n++ {
		if n > everyStep {
			t.Fatal("the approval takes more steps than expected")
		}
		done := false
		for _, phase := range []string{dst.PhaseBefore, dst.PhaseAfter} {
			done = crashInApproval(t, n, phase, seen) || done
		}
		if done {
			break
		}
	}
	t.Logf("%v", seen)
	for _, must := range []string{"no change, awakeable.stale", "approved, run.changed"} {
		if seen[must] == 0 {
			t.Errorf("no crash led to: %s", must)
		}
	}
}

// crashInApproval reports whether the approval ended before step n.
func crashInApproval(t *testing.T, n uint64, phase string, seen map[string]int) bool {
	raw, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	e := newCallbackEnv(t)
	clock := dst.NewSimClock(time.Now().UTC())
	e.now = clock.Now
	first := e.serve(raw, raw)
	_, out := first.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, e.callback())
	id, _ := out["run_id"].(string)
	if id == "" {
		t.Fatalf("%v", out)
	}
	fb := dst.NewFaultyBackend(raw, nil)
	fb.KillAt(n, phase)
	dying := New(Options{Config: e.cfg, Store: fb, Identity: e.id, StateDir: e.dir, WorkDir: e.dir, Warnings: io.Discard, Auth: hardeningTenants(), Now: e.now})
	req := httptest.NewRequest(http.MethodPost, "/v1/runs/"+id+"/approve", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer a-op-token")
	dying.ServeHTTP(httptest.NewRecorder(), req)
	over := !fb.IsKilled()
	run, err := raw.GetRunByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	left := run.State

	// The next server has a new incarnation. Its first callbacks get lost on the way
	// back, so it sends them again.
	e.fail.Store(2)
	next := e.serve(raw, raw)
	for range 6 {
		clock.Advance(10 * time.Minute)
		if err := next.s.Sweep(t.Context(), testLeadership(t, raw)); err != nil {
			t.Fatal(err)
		}
	}
	got := e.received()
	bodies := map[string]string{}
	kinds := map[string]bool{}
	for _, g := range got {
		if old, ok := bodies[g.key]; ok && old != g.body {
			t.Errorf("step %d %s: %s has two bodies", n, phase, g.key)
		}
		bodies[g.key], kinds[g.Kind] = g.body, true
	}
	what := "approved"
	if left == store.StateAwaitingApproval {
		what = "no change"
		if kinds[store.CallbackRunChanged] || !kinds[store.CallbackStale] {
			t.Errorf("step %d %s: nothing had changed, and %v came", n, phase, kinds)
		}
	} else if !kinds[store.CallbackRunChanged] {
		t.Errorf("step %d %s: the run was %s, and no callback says so: %+v", n, phase, left, got)
	}
	if len(got) != len(bodies)+2 {
		t.Errorf("step %d %s: %d callbacks with %d keys, and 2 were lost", n, phase, len(got), len(bodies))
	}
	if e.effects.Load() > 1 {
		t.Errorf("step %d %s: the target got the call %d times", n, phase, e.effects.Load())
	}
	seen[fmt.Sprintf("%s, %s", what, slices.Sorted(maps.Keys(kinds))[0])]++
	for k := range kinds {
		if k == store.CallbackRunChanged {
			seen[what+", "+k]++
		}
	}
	return over
}
