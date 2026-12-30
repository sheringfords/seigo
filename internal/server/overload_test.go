package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

type overloadEnv struct {
	t     *testing.T
	s     *Server
	store store.Backend
	url   string
	up    *httptest.Server
	conns atomic.Int32 // that the target accepted

	mu   sync.Mutex
	hits map[string]int // by path, at the target
}

func newOverloadEnv(t *testing.T, limits config.OverloadConfig, targets map[string]config.TargetConfig, target http.HandlerFunc, change ...func(*config.Config)) *overloadEnv {
	t.Helper()
	e := &overloadEnv{t: t, hits: map[string]int{}}
	e.up = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		e.mu.Lock()
		e.hits[r.URL.Path]++
		e.mu.Unlock()
		target(w, r)
	}))
	e.up.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			e.conns.Add(1)
		}
	}
	e.up.Start()
	t.Cleanup(e.up.Close)
	for name, tc := range targets {
		tc.BaseURL, tc.Policy = e.up.URL, &config.PolicyConfig{Default: config.DefaultAllow}
		targets[name] = tc
	}
	cfg := &config.Config{Version: 1, Overload: &limits, Targets: targets}
	for _, f := range change {
		f(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.store = st
	e.s = New(Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard, Auth: AuthConfig{
		AgentTokens:      map[string]string{"a": "agent-a", "b": "agent-b", "c": "agent-c"},
		OperatorTokens:   map[string]string{"op": "operator"},
		PrincipalTenants: map[string]string{"agent-a": "one", "agent-b": "two", "agent-c": "three", "operator": "one"},
		GlobalOperators:  map[string]bool{"operator": true},
	}})
	front := httptest.NewServer(e.s)
	t.Cleanup(front.Close)
	e.url = front.URL
	return e
}

func (e *overloadEnv) do(ctx context.Context, token, method, path, body string) (int, http.Header, map[string]any) {
	e.t.Helper()
	r, err := http.NewRequestWithContext(ctx, method, e.url+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Errorf("%s %s: %v", method, path, err)
		return 0, nil, nil
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, resp.Header, out
}

func (e *overloadEnv) hit(path string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.hits[path]
}

func (e *overloadEnv) runs() []store.RunRecord {
	e.t.Helper()
	runs, err := e.store.ListRuns(e.t.Context(), 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	return runs
}

// idle fails unless every limit has everything back.
func (e *overloadEnv) idle() {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second) // an answer arrives before its handler is done
	for {
		busy := ""
		for name, l := range e.s.limits.load() {
			if l.Used != 0 || l.Waiting != 0 {
				busy = fmt.Sprintf("%s: %+v", name, l)
			}
		}
		if busy == "" {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("still held: %s", busy)
		}
		time.Sleep(time.Millisecond)
	}
}

type countingBody struct {
	io.Reader
	read int
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.read += n
	return n, err
}
func (c *countingBody) Close() error { return nil }

// A body that has no room is turned away before a byte of it is read, before there
// is a run, and before the target hears of it.
func TestOverloadShedsBeforeTheBodyIsRead(t *testing.T) {
	e := newOverloadEnv(t, config.OverloadConfig{BodyBytes: 16 << 20}, map[string]config.TargetConfig{"api": {}}, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	})
	send := func(path, body string, length int64) (*httptest.ResponseRecorder, int) {
		b := &countingBody{Reader: strings.NewReader(body)}
		r := httptest.NewRequest(http.MethodPost, path, b)
		r.ContentLength = length
		r.Header.Set("Authorization", "Bearer a")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.Header.Set("X-Seigo-Key", testintent.Key(path, []byte(body)))
		e.s.ServeHTTP(w, r)
		return w, b.read
	}
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{}}}`
	others := []*admission.Bytes{e.s.limits.bytes.Hold(admission.Owner{Agent: "x"}), e.s.limits.bytes.Hold(admission.Owner{Agent: "y"})}
	for _, o := range others {
		if !o.Grow(8 << 20) {
			t.Fatal("no room")
		}
	}
	for _, length := range []int64{int64(len(`{"n":1}`)), -1} {
		w, read := send("/proxy/api/pay", `{"n":1}`, length)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" || read != 0 ||
			!strings.Contains(w.Body.String(), "seigo_overloaded") || !strings.Contains(w.Body.String(), "retry_same") {
			t.Fatalf("length %d: %d after %d bytes: %s", length, w.Code, read, w.Body)
		}
	}
	// An MCP client gets an answer to its request.
	w, _ := send("/mcp/api", call, int64(len(call)))
	var rpc struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if json.Unmarshal(w.Body.Bytes(), &rpc) != nil || rpc.ID != 1 || !rpc.Result.IsError {
		t.Fatalf("mcp: %d %s", w.Code, w.Body)
	}
	if n := len(e.runs()); n != 0 || e.hit("/pay") != 0 {
		t.Fatalf("%d runs, %d calls", n, e.hit("/pay"))
	}
	// Too large is too large, whatever there is room for.
	if w, read := send("/proxy/api/pay", "x", DefaultMaxBodyBytes+1); w.Code != http.StatusRequestEntityTooLarge || read != 0 {
		t.Fatalf("too large: %d after %d bytes", w.Code, read)
	}
	for _, o := range others {
		o.Release()
	}
	for _, length := range []int64{int64(len(`{"n":1}`)), -1} {
		if w, _ := send("/proxy/api/pay", `{"n":1}`, length); w.Code != http.StatusOK {
			t.Fatalf("with room: %d %s", w.Code, w.Body)
		}
	}
	e.idle()
}

// While agents and slow targets hold every slot that they can have, operators still
// stop, revoke, reconcile and approve, and nothing that was sent is lost.
func TestControlPlaneLaneIsolationUnderSaturation(t *testing.T) {
	stuck := make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(stuck) }) }
	e := newOverloadEnv(t, config.OverloadConfig{DataSlots: 4, ControlSlots: 2, QueueWait: "100ms"},
		map[string]config.TargetConfig{"slow": {}, "gated": {RequireApproval: true}, "lost": {}}, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasPrefix(r.URL.Path, "/slow"):
				<-stuck
			case strings.HasPrefix(r.URL.Path, "/lost"):
				w.WriteHeader(http.StatusGatewayTimeout)
			}
			_, _ = io.WriteString(w, `{"ok":true}`)
		})
	defer letGo()
	ctx := t.Context()
	status, _, held := e.do(ctx, "b", "POST", "/proxy/gated/pay", `{"n":1}`)
	if status != http.StatusAccepted {
		t.Fatalf("held call: %d %v", status, held)
	}
	status, _, lost := e.do(ctx, "b", "POST", "/proxy/lost/lost", `{"n":1}`)
	if status != http.StatusBadGateway {
		t.Fatalf("lost call: %d %v", status, lost)
	}

	// Two agents fill the lane. One alone cannot.
	var wg sync.WaitGroup
	answers := make(chan int, 40)
	flood := func(token string, n int) {
		for i := range n {
			wg.Go(func() {
				status, _, _ := e.do(ctx, token, "POST", fmt.Sprintf("/proxy/slow/slow/%s/%d", token, i), `{"n":1}`)
				answers <- status
			})
		}
	}
	used := func(want int64) {
		t.Helper()
		for start := time.Now(); e.s.limits.lanes[laneData].Load().Used != want; time.Sleep(time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatalf("data lane: %+v, want %d in use", e.s.limits.lanes[laneData].Load(), want)
			}
		}
	}
	flood("a", 20)
	used(3)
	flood("b", 1)
	used(4)
	for range 17 { // of a, that found no place
		if got := <-answers; got != http.StatusServiceUnavailable {
			t.Fatalf("status %d for a call without a slot", got)
		}
	}
	// The other slow lanes are full as well, and so is the memory.
	for _, l := range []lane{laneShadow, laneProbe, laneCallback} {
		for i := range e.s.limits.lanes[l].Load().Limit {
			leave, ok := e.s.limits.lanes[l].Enter(ctx, admission.Owner{Agent: fmt.Sprint(i)})
			if !ok {
				t.Fatalf("lane %d: no slot", l)
			}
			defer leave()
		}
	}
	full := e.s.limits.bytes.Hold(admission.Owner{Agent: "x"})
	full.Must(64 << 20)
	defer full.Release()

	if status, h, body := e.do(ctx, "c", "GET", "/v1/runs", ""); status != http.StatusServiceUnavailable || h.Get("Retry-After") != "1" || body["error"] != "seigo_overloaded" {
		t.Fatalf("an agent at the API: %d %v", status, body)
	}
	for _, c := range []struct{ token, method, path, body string }{
		{"", "GET", "/healthz", ""},
		{"", "GET", "/v1/health", ""},
		{"op", "GET", "/v1/health?deep=1", ""},
		{"op", "GET", "/v1/runs", ""},
		{"op", "POST", "/v1/quarantine", `{"target":"agent-a","reason":"flood"}`},
		{"op", "POST", "/v1/principals/revoke", `{"principal":"agent-c","reason":"test"}`},
		{"op", "POST", "/v1/runs/" + lost["run_id"].(string) + "/reconcile", `{"disposition":"FAILED","reason":"checked at the target"}`},
		{"op", "POST", "/v1/runs/" + held["run_id"].(string) + "/approve", ""},
	} {
		begun := time.Now()
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		status, _, body := e.do(cctx, c.token, c.method, c.path, c.body)
		cancel()
		if c.path == "/v1/runs/"+lost["run_id"].(string)+"/reconcile" && status == http.StatusConflict {
			// The run may still act, which is an answer as well: it took a slot.
			if s := fmt.Sprint(body["error"]); !strings.Contains(s, "quiescen") && !strings.Contains(s, "may still") {
				t.Errorf("reconcile: %v", body)
			}
			continue
		}
		if status != http.StatusOK {
			t.Errorf("%s %s: %d %v", c.method, c.path, status, body)
		}
		t.Logf("%s %s: %s", c.method, c.path, time.Since(begun).Round(time.Millisecond))
	}
	if e.hit("/pay") != 1 {
		t.Error("the approved call was not sent")
	}

	// Approvals of a target that hangs do not take the slots of the quarantine.
	for i := range 2 {
		leave, ok := e.s.limits.lanes[laneApproval].Enter(ctx, admission.Owner{Agent: fmt.Sprint(i)})
		if !ok {
			t.Fatal("no slot")
		}
		defer leave()
	}
	if status, _, body := e.do(ctx, "op", "GET", "/v1/quarantine", ""); status != http.StatusOK {
		t.Errorf("quarantine beside approvals that hang: %d %v", status, body)
	}

	letGo()
	wg.Wait()
	close(answers)
	for got := range answers {
		if got != http.StatusOK {
			t.Errorf("status %d for a call that was sent", got)
		}
	}
	sent := 0
	for _, run := range e.runs() {
		if strings.Contains(run.ActionName, "slow") {
			sent++
			if run.State != store.StateReported {
				t.Errorf("run %s is %s", run.ActionName, run.State)
			}
		}
	}
	if sent != 4 { // those without a slot never became runs
		t.Errorf("%d runs for 4 slots", sent)
	}
	if e.s.limits.lanes[laneData].Load().Used != 0 {
		time.Sleep(100 * time.Millisecond)
	}
	if l := e.s.limits.lanes[laneData].Load(); l.Used != 0 || l.Waiting != 0 {
		t.Errorf("data lane: %+v", l)
	}
}

// The answer to a write is recorded even when it finds no room, because the write
// was sent. The answer to a read is not taken: it can be asked for again.
func TestOverloadNeverDropsAnOutcome(t *testing.T) {
	var fill func()
	large := bytes.Repeat([]byte("x"), 1<<20)
	e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, func(w http.ResponseWriter, _ *http.Request) {
		fill()
		_, _ = w.Write(large)
	})
	other := e.s.limits.bytes.Hold(admission.Owner{Agent: "x"})
	fill = func() { other.Must(64 << 20) }
	if status, _, _ := e.do(t.Context(), "a", "POST", "/proxy/api/pay", `{"n":1}`); status != http.StatusOK {
		t.Fatalf("write: %d", status)
	}
	if runs := e.runs(); len(runs) != 1 || runs[0].State != store.StateReported || len(runs[0].TargetOutput) != len(large) {
		t.Fatalf("runs: %d", len(runs))
	}
	other.Release()
	if status, h, body := e.do(t.Context(), "a", "GET", "/proxy/api/list", ""); status != http.StatusServiceUnavailable || h.Get("Retry-After") == "" || body["error"] != "seigo_overloaded" {
		t.Fatalf("read: %d %v", status, body)
	}
	fill = func() {}
	other.Release()
	if status, _, _ := e.do(t.Context(), "a", "GET", "/proxy/api/list", ""); status != http.StatusOK {
		t.Fatalf("read: %d", status)
	}
	e.idle()
}

// Only reads that the target lists share a connection. Anything else has one of its
// own, so that Go's client can never send it a second time.
func TestKeepAliveOnlyForListedReads(t *testing.T) {
	var hangUp atomic.Bool
	e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{
		"api":    {KeepAliveReads: []string{"GET /items"}},
		"search": {Effect: "read_only", ReadOnlyRoutes: []string{"POST /query"}, KeepAliveReads: []string{"POST /query"}},
	}, func(w http.ResponseWriter, r *http.Request) {
		if hangUp.Load() {
			c, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = c.Close()
			}
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	for _, c := range []struct {
		name, method, path string
		conns              int32
	}{
		{"a listed read", "GET", "/proxy/api/items/1", 1},
		{"a read that is not listed", "GET", "/proxy/api/run-job", 3},
		{"a path that only begins like it", "GET", "/proxy/api/items-delete", 3},
		{"a write on the path of a listed read", "POST", "/proxy/api/items/1", 3},
		{"a listed POST", "POST", "/proxy/search/query", 1},
		{"a write of the same target", "POST", "/proxy/search/other", 3},
	} {
		e.s.readClient.CloseIdleConnections()
		before := e.conns.Load()
		for i := range 3 {
			if status, _, body := e.do(t.Context(), "a", c.method, c.path, fmt.Sprintf(`{"n":%d}`, i)); status != http.StatusOK {
				t.Fatalf("%s: %d %v", c.name, status, body)
			}
		}
		if got := e.conns.Load() - before; got != c.conns {
			t.Errorf("%s: %d connections for 3 requests, want %d", c.name, got, c.conns)
		}
	}

	// The target takes the request and hangs up. What is not listed arrives once.
	if status, _, _ := e.do(t.Context(), "a", "GET", "/proxy/api/items/warm", ""); status != http.StatusOK {
		t.Fatal(status)
	}
	hangUp.Store(true)
	for path, method := range map[string]string{"/once": "POST", "/get-once": "GET"} {
		if status, _, _ := e.do(t.Context(), "a", method, "/proxy/api"+path, `{"n":1}`); status != http.StatusBadGateway {
			t.Errorf("%s %s: %d", method, path, status)
		}
		if n := e.hit(path); n != 1 {
			t.Errorf("%s %s arrived %d times", method, path, n)
		}
	}
	// This is what the list is about.
	_, _, _ = e.do(t.Context(), "a", "GET", "/proxy/api/items/again", "")
	if n := e.hit("/items/again"); n != 2 {
		t.Errorf("a listed read arrived %d times on a connection that broke", n)
	}
}
