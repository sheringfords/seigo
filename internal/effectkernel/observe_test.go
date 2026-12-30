package effectkernel

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

type answers struct{ verdict reconcile.Verdict }

func (a answers) Name() string { return "test" }
func (a answers) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: a.verdict, Driver: "test", Reason: "seen"}
}

type proposed struct {
	p   *Proposal
	out Outcome
}

func (s *proposed) Propose(context.Context) *Proposal     { return s.p }
func (s *proposed) Render(_ context.Context, out Outcome) { s.out = out }

// TestMetricsOfTheKernel: each request counts once, for what the gate decided and not
// for what the target answered, and its latency ends when the call leaves.
func TestMetricsOfTheKernel(t *testing.T) {
	be, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = be.Close() }()
	id := testIdentity(t)
	var log strings.Builder
	counts := metrics.New()
	watched := func(name string, late time.Duration) *Kernel {
		k := process(be, id, name, late)
		k.Metrics = counts
		k.Log, _ = logging.New(&log, "json")
		return k
	}
	want := map[string]string{}
	check := func(what string) {
		t.Helper()
		var b strings.Builder
		if err := counts.Write(&b, metrics.Now{}); err != nil {
			t.Fatal(err)
		}
		for name, value := range want {
			if !strings.Contains(b.String(), "\n"+name+" "+value+"\n") {
				t.Errorf("after %s: %s is not %s in\n%s", what, name, value, b.String())
			}
		}
	}
	serve := func(k *Kernel, key string, call Call) Outcome {
		s := &proposed{p: propose(k, key, call)}
		k.Serve(context.Background(), s)
		return s.out
	}

	k := watched("one", 0)
	tgt := &target{}
	const slow = 60 * time.Millisecond
	serve(k, "slow", &testCall{target: tgt, before: func() { time.Sleep(20 * slow) }}) // the time of the target
	want[`seigo_gate_latency_seconds_count{result="sent"}`] = "1"
	want[`seigo_gate_latency_seconds_bucket{result="sent",le="1.0"}`] = "1"
	want[`seigo_runs_total{state="reported"}`] = "1"
	check("a call that took long")
	delete(want, `seigo_gate_latency_seconds_bucket{result="sent",le="1.0"}`)

	serve(k, "refused", &testCall{target: tgt, gate: func() *admission.Refusal { return &admission.Refusal{Code: "test", Detail: "no"} }})
	want[`seigo_gate_latency_seconds_count{result="refused"}`] = "1"
	want[`seigo_runs_total{state="failed"}`] = "1"
	check("a refusal at the last gate")

	serve(k, "held", &testCall{target: tgt, terms: Terms{Policy: &config.PolicyConfig{Default: config.DefaultRequireApproval}}})
	want[`seigo_gate_latency_seconds_count{result="held"}`] = "1"
	check("a call that waits")
	k.Approve(context.Background(), runOf(t, be, "held"), &testCall{target: tgt, terms: Terms{Policy: &config.PolicyConfig{Default: config.DefaultRequireApproval}}}, Approval{By: "op"})
	want[`seigo_gate_latency_seconds_count{result="sent"}`] = "2"
	want[`seigo_runs_total{state="reported"}`] = "2"
	check("the approval")

	// A process dies in the middle of a call. The next one finds the run.
	func() {
		defer func() { _ = recover() }()
		serve(k, "crash", &testCall{target: tgt, after: func() { panic("killed") }})
	}()
	want[`seigo_gate_latency_seconds_count{result="sent"}`] = "3"
	want[`seigo_dispatch_lease_expirations_total`] = "0"
	check("the crash")
	later := watched("two", time.Hour)
	out := serve(later, "crash", &testCall{target: tgt, terms: Terms{Driver: answers{reconcile.VerdictConfirmedCommitted}}})
	if out.Kind != Reconciled {
		t.Fatalf("kind %d: %v", out.Kind, out.Err)
	}
	want[`seigo_dispatch_lease_expirations_total`] = "1"
	want[`seigo_runs_total{state="uncertain"}`] = "1"
	want[`seigo_runs_total{state="reconciled"}`] = "1"
	want[`seigo_reconcile_probes_total{verdict="committed"}`] = "1"
	want[`seigo_reconcile_probes_total{verdict="absent"}`] = "0"
	want[`seigo_gate_latency_seconds_count{result="repeated"}`] = "1"
	check("the recovery")
	if !strings.Contains(log.String(), "the outcome of a run is unknown") {
		t.Errorf("the log does not name the uncertain run: %s", log.String())
	}

	be.Close()
	serve(k, "no store", &testCall{target: tgt})
	want[`seigo_gate_latency_seconds_count{result="failed"}`] = "1"
	check("the store was closed")
}
