package proxy_test

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// slowProbe finds no write, and the clock moves on by took while it looks.
type slowProbe struct {
	clock *time.Time
	took  time.Duration
}

func (*slowProbe) Name() string { return "absent" }
func (p *slowProbe) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	*p.clock = p.clock.Add(p.took)
	return reconcile.ProbeResult{Verdict: reconcile.VerdictConfirmedAbsent, Driver: "absent", Reason: "not found"}
}

// The stdio proxy looked at the quiescence window after the probe, and it retried
// without an operator's word for it.
func TestStdioProbeCountsOnlyAfterQuiescence(t *testing.T) {
	const window = 2*time.Second + config.DefaultQuiescenceGrace // the call timeout of allowlistSessionWith
	allow := &config.PolicyConfig{Default: config.DefaultAllow}
	target := func(optIn bool) *config.Config {
		return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": {Policy: allow, BaseURL: "http://127.0.0.1:1", AllowTimedAbsentRetry: optIn}}}
	}
	action := func(effect string, optIn bool) *config.Config {
		return &config.Config{Version: 1, Actions: map[string]config.Action{"pay": {Policy: allow, Command: "true", Effect: effect, AllowTimedAbsentRetry: optIn}}}
	}
	for _, c := range []struct {
		name string
		cfg  *config.Config
		age  time.Duration
		sent int64
	}{
		{"window ends during the probe", target(true), window - time.Second, 1},
		{"window is over", target(true), window, 2},
		{"no opt-in", target(false), time.Hour, 1},
		{"no configuration", nil, time.Hour, 1},
		{"opt-in of the action", action("", true), time.Hour, 2},
		{"opt-in of an action with an effect", action("compensatable", true), time.Hour, 2},
		{"action with an effect does not opt in", action("compensatable", false), time.Hour, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock, aged := time.Now().UTC(), false
			var sent atomic.Int64
			down := &recordingDownstream{raw: func(method string, id json.RawMessage) []string {
				if method != "tools/call" {
					return nil
				}
				if sent.Add(1) > 1 {
					return []string{`{"jsonrpc":"2.0","id":` + string(id) + `,"result":{}}`}
				}
				return []string{`{"jsonrpc":"2.0","id":` + string(id) + `,"result":null}`}
			}}
			// The second call comes c.age after the first was left UNCERTAIN.
			now := func() time.Time {
				if !aged && sent.Load() == 1 {
					if runs, err := down.store.ListRuns(t.Context(), 1); err == nil && len(runs) == 1 && runs[0].State == store.StateUncertain {
						aged, clock = true, clock.Add(c.age)
					}
				}
				return clock
			}
			opts := proxy.Options{PolicyDefault: config.DefaultAllow, Config: c.cfg, Drivers: map[string]reconcile.Driver{"pay": &slowProbe{clock: &clock, took: 2 * time.Second}},
				Now: now}
			call := func(id string) string {
				return `{"jsonrpc":"2.0","id":"` + id + `","method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`
			}
			_, resp := allowlistSessionWith(t, down, opts, []string{call("one"), call("two")})
			if got := sent.Load(); got != c.sent || !aged {
				t.Fatalf("sent %d times, want %d: %v", got, c.sent, resp[`"two"`])
			}
		})
	}
}
