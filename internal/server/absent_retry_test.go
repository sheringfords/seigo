package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// probeFunc is a driver that finds no write, after doing something.
type probeFunc func()

func (probeFunc) Name() string { return "absent" }
func (f probeFunc) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	f()
	return reconcile.ProbeResult{Verdict: reconcile.VerdictConfirmedAbsent, Driver: "absent", Reason: "not found"}
}

// A probe that begins while the request can still arrive shows nothing, however
// late it ends. The window was looked at after the probe.
func TestProbeBeganBeforeQuiescence(t *testing.T) {
	var sent atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if sent.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(up.Close)
	var clock atomic.Int64 // in nanoseconds
	clock.Store(time.Now().UnixNano())
	const window = 10*time.Second + config.DefaultQuiescenceGrace
	e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
		o.Now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
		o.Config.Targets = map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL, Timeout: "10s", AllowTimedAbsentRetry: true}}
		o.Drivers = map[string]reconcile.Driver{"svc": probeFunc(func() { clock.Add(int64(2 * time.Second)) })}
	})
	call := func() (int, string) {
		t.Helper()
		st, out := e.req(t, http.MethodPost, "/proxy/svc/orders", "agent-test-token", `{"n":1}`, nil)
		detail, _ := out["detail"].(string)
		return st, detail
	}
	if st, _ := call(); st != http.StatusBadGateway {
		t.Fatalf("first: %d", st)
	}
	clock.Add(int64(window - time.Second))
	if st, detail := call(); st != http.StatusConflict || !strings.Contains(detail, "quiescence") || sent.Load() != 1 {
		t.Fatalf("the window ended during the probe: %d %q, sent %d times", st, detail, sent.Load())
	}
	if st, detail := call(); st != http.StatusOK || sent.Load() != 2 {
		t.Fatalf("the window was over before the probe: %d %q, sent %d times", st, detail, sent.Load())
	}
	runs, err := e.s.store.ListRuns(context.Background(), 10)
	if err != nil || len(runs) != 1 || runs[0].State != store.StateReported {
		t.Fatalf("runs %+v %v", runs, err)
	}
}
