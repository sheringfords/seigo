package server

import (
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
	seigo "github.com/sheringfords/seigo/sdk/go"
)

// A write is held up on its way to the target until its lock is over. The next holder
// of the lock writes, and then the first one arrives. The target refuses it, because
// Seigo gave the second one a higher epoch, and Seigo does not call it a failure: only
// a probe can say what became of an operation.
func TestTargetRefusesALateWrite(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "target.db")+"?_pragma=busy_timeout(10000)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, q := range []string{seigo.FenceSchema("fences"), `CREATE TABLE writes (body TEXT, epoch INTEGER)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fenced := seigo.RequireFence(seigo.SQLFences(db, "fences"), func(r *http.Request) string { return "account:" + r.URL.Path[1:] },
		func(w http.ResponseWriter, r *http.Request, tx *sql.Tx, f seigo.Fence, repeated bool) {
			body, _ := io.ReadAll(r.Body)
			if repeated {
				t.Error("a new generation is no repetition")
			}
			if _, err := tx.Exec(`INSERT INTO writes VALUES (?, ?)`, string(body), f.Epoch); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusOK)
		})
	arrived, goOn := make(chan struct{}), make(chan struct{})
	var requests atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(arrived)
			<-goOn
		}
		fenced.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
		o.Config.Targets = map[string]config.TargetConfig{
			"bank":  {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, FenceTokenHeader: true},
			"plain": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
		}
	})
	write := func(target, key, resource string) (int, map[string]any) {
		return e.req(t, "POST", "/proxy/"+target+"/a", "agent-test-token", fmt.Sprintf(`{"from":%q}`, key), map[string]string{"X-Seigo-Key": key, "X-Seigo-Resource-Key": resource})
	}
	type answer struct {
		code int
		body map[string]any
	}
	first := make(chan answer, 1)
	go func() {
		code, body := write("bank", "first", "account:a")
		first <- answer{code, body}
	}()
	<-arrived
	// The process that sent it stands still: its lock is over and nobody renews it.
	w := &doWorld{effects: &effects{grantWorld: &grantWorld{t: t}, clock: &clock{at: time.Now()}, be: e.st}}
	w.pass(time.Hour)
	if code, body := write("bank", "second", "account:a"); code != http.StatusOK {
		t.Fatalf("the second write: %d %v", code, body)
	}
	close(goOn)
	late := <-first
	if late.code == http.StatusOK {
		t.Errorf("the late write was accepted: %v", late.body)
	}
	var n int
	var body string
	if err := db.QueryRow(`SELECT count(*), max(body) FROM writes`).Scan(&n, &body); err != nil || n != 1 || body != `{"from":"second"}` {
		t.Fatalf("%d writes, the last %s: %v", n, body, err)
	}
	runs, err := e.st.ListRuns(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, r := range runs {
		states[r.State]++
	}
	if states[store.StateUncertain] != 1 || states[store.StateReported] != 1 {
		t.Errorf("the states are %v", states)
	}
	// The caller chooses the resource key, so the target compares it with its own.
	if code, _ := write("bank", "third", "account:b"); code == http.StatusOK {
		t.Error("a lock of another account was enough")
	}
	// Without fence_token_header the target gets no token, and takes nothing.
	if code, _ := write("plain", "fourth", "account:a"); code == http.StatusOK {
		t.Error("a write without a token was accepted")
	}
}
