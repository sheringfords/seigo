package workflow_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/adapters/livetest"
	"github.com/sheringfords/seigo/internal/adapters/workflow"
	"github.com/sheringfords/seigo/internal/config"
)

// engine is a model of a durable workflow engine: it remembers finished steps,
// and it forgets a step's answer when its worker dies before writing it down.
type engine struct {
	adapter *workflow.Adapter
	id      string
	history map[string]workflow.StepResult
	// crash names steps whose worker dies after the call, once.
	crash map[string]bool
	calls int
}

var errSuspended = errors.New("suspended")

func (e *engine) step(ctx context.Context, name string, call effect.Call) (workflow.StepResult, error) {
	if r, ok := e.history[name]; ok {
		return r, nil
	}
	for attempt := 0; attempt < 5; attempt++ {
		e.calls++
		r, err := e.adapter.Run(ctx, workflow.Step{Engine: "model", Namespace: "test", WorkflowID: e.id, StepID: name}, call)
		if err != nil {
			return r, err
		}
		if e.crash[name] {
			delete(e.crash, name)
			continue
		}
		switch r.Directive {
		case workflow.Complete, workflow.FailStep:
			e.history[name] = r
			return r, nil
		case workflow.WaitStep:
			return r, errSuspended
		}
	}
	return workflow.StepResult{}, errors.New("out of attempts")
}

// Real adapter, server and store; the engine is the model above.
func TestDurableWorkflowLive(t *testing.T) {
	ctx := context.Background()
	seigo, world, _ := livetest.Start(t, map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, "bank": {RequireApproval: true}})
	e := &engine{adapter: &workflow.Adapter{Client: livetest.Client(t, seigo, livetest.AgentToken)}, id: "order-1",
		history: map[string]workflow.StepResult{}, crash: map[string]bool{"reserve": true}}
	saga := &workflow.Saga{Client: livetest.Client(t, seigo, livetest.OperatorToken), TxID: "order-1"}
	steps := []struct {
		name   string
		call   effect.Call
		action string
	}{
		{"reserve", effect.Call{Target: "tools", Tool: "reserve", Arguments: json.RawMessage(`{"sku":1}`)}, "mcp-http:tools:reserve"},
		{"pay", effect.Call{Target: "bank", Tool: "pay", Arguments: json.RawMessage(`{"amount":5}`)}, "mcp-http:bank:pay"},
		{"ship", effect.Call{Target: "tools", Method: "POST", Path: "/ship", Body: json.RawMessage(`{}`)}, "http:tools:post:/ship"},
	}
	// workflow is the user's code; the engine runs it from the top every time.
	run := func() (workflow.StepResult, error) {
		if err := saga.Begin(ctx); err != nil {
			return workflow.StepResult{}, err
		}
		var before []string
		for _, s := range steps {
			r, err := e.step(ctx, s.name, s.call)
			if err != nil {
				return r, err
			}
			if r.Directive != workflow.Complete {
				t.Fatalf("%s: %+v", s.name, r)
			}
			if err := saga.Record(ctx, workflow.SagaStep{ID: s.name, Action: s.action, DependsOn: before}, r.RunID); err != nil {
				return r, err
			}
			before = []string{s.name}
		}
		return workflow.StepResult{}, saga.Commit(ctx)
	}

	r, err := run()
	if !errors.Is(err, errSuspended) || r.Outcome != effect.AwaitingApproval {
		t.Fatalf("the payment did not wait: %+v %v", r, err)
	}
	if got := world.Effects(); len(got) != 1 { // reserve was tried twice
		t.Fatalf("effects: %v", got)
	}
	livetest.Approve(t, seigo, r.RunID)

	// The answer of the last step is lost on the way to Seigo.
	world.Lose(1)
	r, err = run()
	if !errors.Is(err, errSuspended) || r.Outcome != effect.Uncertain || r.Directive != workflow.WaitStep {
		t.Fatalf("an uncertain effect did not wait: %+v %v", r, err)
	}
	if status, out := livetest.Post(t, seigo.URL+"/v1/runs/"+r.RunID+"/reconcile", livetest.OperatorToken,
		map[string]any{"disposition": "succeeded", "reason": "the parcel left"}); status != http.StatusOK {
		t.Fatalf("reconcile: %d %v", status, out)
	}
	if _, err = run(); err != nil {
		t.Fatal(err)
	}
	// The engine loses its history and runs everything again.
	e.history = map[string]workflow.StepResult{}
	if _, err = run(); err == nil || !strings.Contains(err.Error(), "COMMITTED") {
		t.Fatalf("a closed saga was opened again: %v", err)
	}
	for _, s := range steps {
		if r, err := e.step(ctx, s.name, s.call); err != nil || r.Directive != workflow.Complete {
			t.Fatalf("%s: %+v %v", s.name, r, err)
		}
	}
	if err := saga.Commit(ctx); err != nil {
		t.Fatalf("committing again: %v", err)
	}
	if got := world.Effects(); len(got) != 3 {
		t.Fatalf("%d effects of 3 steps: %v", len(got), got)
	}
}

func TestSagaRecordRefusesASecondRun(t *testing.T) {
	ctx := context.Background()
	seigo, _, _ := livetest.Start(t, map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	a := &workflow.Adapter{Client: livetest.Client(t, seigo, livetest.AgentToken)}
	saga := &workflow.Saga{Client: livetest.Client(t, seigo, livetest.OperatorToken), TxID: "tx"}
	if err := saga.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	var runs []string
	for _, id := range []string{"a", "b"} {
		r, err := a.Run(ctx, workflow.Step{Engine: "e", Namespace: "n", WorkflowID: "w", StepID: id}, effect.Call{Target: "tools", Tool: "pay"})
		if err != nil || r.Directive != workflow.Complete {
			t.Fatalf("%+v %v", r, err)
		}
		runs = append(runs, r.RunID)
	}
	step := workflow.SagaStep{ID: "pay", Action: "mcp-http:tools:pay"}
	for i := 0; i < 2; i++ {
		if err := saga.Record(ctx, step, runs[0]); err != nil {
			t.Fatal(err)
		}
	}
	if saga.Record(ctx, step, runs[1]) == nil {
		t.Fatal("a second run was recorded for the step")
	}
	if saga.Record(ctx, workflow.SagaStep{ID: "pay", Action: "mcp-http:tools:refund"}, runs[0]) == nil {
		t.Fatal("another declaration of the step was accepted")
	}
	if saga.Record(ctx, workflow.SagaStep{ID: "again", Action: "mcp-http:tools:pay"}, runs[0]) == nil {
		t.Fatal("one run was recorded for two steps")
	}
}

// A redeployed workflow sends a finished step with other arguments. The effect
// of the first ones happened, so the step must not fail: the engine would
// compensate the steps before it and leave this effect behind.
func TestChangedStepDoesNotFailLive(t *testing.T) {
	seigo, world, _ := livetest.Start(t, map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	a := &workflow.Adapter{Client: livetest.Client(t, seigo, livetest.AgentToken)}
	step := workflow.Step{Engine: "e", Namespace: "n", WorkflowID: "w", StepID: "pay"}
	for _, c := range []struct{ first, changed effect.Call }{
		{effect.Call{Target: "tools", Tool: "pay", Arguments: json.RawMessage(`{"amount":5}`)}, effect.Call{Target: "tools", Tool: "pay", Arguments: json.RawMessage(`{"amount":6}`)}},
		{effect.Call{Target: "tools", Method: "POST", Path: "/pay", Body: json.RawMessage(`{"amount":5}`)}, effect.Call{Target: "tools", Method: "POST", Path: "/pay", Body: json.RawMessage(`{"amount":6}`)}},
	} {
		first, err := a.Run(t.Context(), step, c.first)
		if err != nil || first.Directive != workflow.Complete {
			t.Fatalf("%+v %v", first, err)
		}
		before := len(world.Effects())
		r, err := a.Run(t.Context(), step, c.changed)
		if err != nil || r.Directive != workflow.WaitStep || r.Outcome != effect.Refused || r.Code != "idempotency_conflict" || r.RunID != first.RunID {
			t.Fatalf("%+v %v", r, err)
		}
		if len(world.Effects()) != before {
			t.Fatal("the changed step was sent")
		}
		step.StepID += "-rest"
	}
}

// An attempt has its effect and its answer is lost. When the engine tries again,
// Seigo refuses the call before it looks for a run. The step must not fail.
func TestRefusalBeforeTheLookupDoesNotFailLive(t *testing.T) {
	call := effect.Call{Target: "tools", Tool: "pay", Arguments: json.RawMessage(`{"amount":5}`)}
	step := workflow.Step{Engine: "e", Namespace: "n", WorkflowID: "w", StepID: "pay"}
	for name, again := range map[string]func(t *testing.T, url string, a *workflow.Adapter) effect.Call{
		"token expired": func(t *testing.T, url string, a *workflow.Adapter) effect.Call {
			c, err := effect.NewClient(url, "expired", 0)
			if err != nil {
				t.Fatal(err)
			}
			a.Client = c
			return call
		},
		"quarantined": func(t *testing.T, url string, a *workflow.Adapter) effect.Call {
			if status, out := livetest.Post(t, url+"/v1/quarantine", livetest.OperatorToken,
				map[string]any{"action": "quarantine", "kind": "principal", "target": "worker", "reason": "test"}); status != http.StatusOK {
				t.Fatalf("quarantine: %d %v", status, out)
			}
			return call
		},
		"target renamed": func(*testing.T, string, *workflow.Adapter) effect.Call {
			return effect.Call{Target: "gone", Tool: call.Tool, Arguments: call.Arguments}
		},
	} {
		t.Run(name, func(t *testing.T) {
			seigo, world, _ := livetest.Start(t, map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
			a := &workflow.Adapter{Client: livetest.Client(t, seigo, livetest.AgentToken)}
			if r, err := a.Run(t.Context(), step, call); err != nil || r.Directive != workflow.Complete {
				t.Fatalf("%+v %v", r, err)
			}
			r, err := a.Run(t.Context(), step, again(t, seigo.URL, a))
			if err != nil || r.Outcome != effect.Refused || r.Directive != workflow.WaitStep || r.Code == "" {
				t.Fatalf("%+v %v", r, err)
			}
			if got := world.Effects(); len(got) != 1 {
				t.Fatalf("effects: %v", got)
			}
		})
	}
}

// A policy denies a call only after its key was looked up. So a step that was
// carried out completes even if the rule came later, and a denied step had no
// effect and may fail.
func TestDeniedStepFailsLive(t *testing.T) {
	seigo, world, _ := livetest.Start(t, map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 5"}}}})
	a := &workflow.Adapter{Client: livetest.Client(t, seigo, livetest.AgentToken)}
	for i := 0; i < 2; i++ {
		for _, c := range []effect.Call{
			{Target: "tools", Tool: "pay", Arguments: json.RawMessage(`{"amount":6}`)},
			{Target: "tools", Method: "POST", Path: "/pay", Body: json.RawMessage(`{"amount":6}`)},
		} {
			r, err := a.Run(t.Context(), workflow.Step{Engine: "e", Namespace: "n", WorkflowID: "w", StepID: "pay" + c.Tool}, c)
			if err != nil || r.Directive != workflow.FailStep {
				t.Fatalf("%+v %v", r, err)
			}
		}
	}
	if got := world.Effects(); len(got) != 0 {
		t.Fatalf("effects: %v", got)
	}
}

// An engine compensates on fail, so only a proven absence may map to it.
func TestOnlyAbsentEffectsFailAStep(t *testing.T) {
	for o, want := range map[effect.Outcome]workflow.Directive{
		effect.Done: workflow.Complete, effect.Failed: workflow.FailStep, effect.Refused: workflow.WaitStep,
		effect.Uncertain: workflow.WaitStep, effect.AwaitingApproval: workflow.WaitStep, effect.Retry: workflow.RetryStep,
		"something new": workflow.RetryStep,
	} {
		if got := workflow.Direct(effect.Result{Outcome: o}).Directive; got != want {
			t.Errorf("%s gives %s, want %s", o, got, want)
		}
	}
	if got := workflow.Direct(effect.Result{Outcome: effect.Refused, Code: "policy_denied"}).Directive; got != workflow.FailStep {
		t.Errorf("a denied step gives %s", got)
	}
}

// The Python and TypeScript SDKs check the same file.
func TestStepKeyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/vectors/adapters/workflow.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys []struct {
			workflow.Step
			Key string `json:"key"`
		} `json:"keys"`
		Invalid []workflow.Step `json:"invalid"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Keys) == 0 {
		t.Fatal(err, len(v.Keys))
	}
	seen := map[string]bool{}
	for _, c := range v.Keys {
		got, err := c.Step.Key()
		if err != nil || got != c.Key || seen[got] {
			t.Errorf("%+v: %s %v", c.Step, got, err)
		}
		seen[got] = true
	}
	for _, s := range v.Invalid {
		if _, err := s.Key(); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestAnswerVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/vectors/adapters/workflow.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Answers []struct {
			Name      string             `json:"name"`
			Status    int                `json:"status"`
			Headers   map[string]string  `json:"headers"`
			Body      json.RawMessage    `json:"body"`
			Outcome   effect.Outcome     `json:"outcome"`
			Directive workflow.Directive `json:"directive"`
		} `json:"answers"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Answers) == 0 {
		t.Fatal(err, len(v.Answers))
	}
	for _, c := range v.Answers {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, val := range c.Headers {
				w.Header().Set(k, val)
			}
			w.WriteHeader(c.Status)
			_, _ = w.Write(c.Body)
		}))
		a := &workflow.Adapter{Client: livetest.Client(t, srv, "t")}
		r, err := a.Run(context.Background(), workflow.Step{Engine: "e", Namespace: "n", WorkflowID: "w", StepID: "s"}, effect.Call{Target: "t", Method: "POST", Path: "/"})
		srv.Close()
		if err != nil || r.Outcome != c.Outcome || r.Directive != c.Directive {
			t.Errorf("%s: %s/%s, want %s/%s (%v)", c.Name, r.Outcome, r.Directive, c.Outcome, c.Directive, err)
		}
	}
}

// The SDK helpers against the real server: one run each through approval.
func TestSDKHelpersLive(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	const py = `
import asyncio, os
from seigo.workflow import run_step
r = asyncio.run(run_step(os.environ["URL"], os.environ["TOKEN"], engine="temporal", namespace="default", workflow_id="w", step_id="pay",
    target="bank", tool="pay", arguments={"amount": 5}))
print(r["directive"], r["run_id"])`
	const js = `
import { runStep } from '%s/sdk/ts/src/workflow.mjs';
const r = await runStep({ url: process.env.URL, token: process.env.TOKEN }, { engine: 'temporal', namespace: 'default', workflowId: 'w', stepId: 'pay' },
  { target: 'bank', tool: 'pay', arguments: { amount: 5 } });
console.log(r.directive, r.runId);`
	for _, c := range []struct {
		bin  string
		args []string
	}{{"python3", []string{"-c", py}}, {"node", []string{"--input-type=module", "-e", strings.ReplaceAll(js, "%s", "file://"+root)}}} {
		t.Run(c.bin, func(t *testing.T) {
			if _, err := exec.LookPath(c.bin); err != nil {
				t.Skip(c.bin + " is not installed")
			}
			seigo, world, _ := livetest.Start(t, map[string]config.TargetConfig{"bank": {RequireApproval: true}})
			run := func(want string) string {
				t.Helper()
				cmd := exec.Command(c.bin, c.args...)
				cmd.Env = append(os.Environ(), "PYTHONPATH="+root+"/sdk/python", "PYTHONDONTWRITEBYTECODE=1", "URL="+seigo.URL, "TOKEN="+livetest.AgentToken)
				out, err := cmd.CombinedOutput()
				directive, runID, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
				if err != nil || directive != want {
					t.Fatalf("%v, want %s:\n%s", err, want, out)
				}
				return runID
			}
			livetest.Approve(t, seigo, run("wait"))
			run("complete")
			if got := world.Effects(); len(got) != 1 {
				t.Fatalf("effects: %v", got)
			}
		})
	}
}
