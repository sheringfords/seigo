// Package workflow lets a durable workflow engine (Temporal, Restate and
// similar) hand its side effects to Seigo.
//
// The engine keeps what it is good at: the order of steps, timers, retries and
// history. Seigo keeps what the engine cannot know: whether an effect whose
// answer was lost took place, who approved it, and the signed evidence. The
// adapter joins the two with one rule: the idempotency key is derived from the
// identity of the step and never from the attempt.
package workflow

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
)

// Step is the identity of one step in one workflow. It holds no attempt
// number: two attempts of a step are the same effect.
type Step struct {
	// Engine and Namespace separate installations that share a Seigo server.
	Engine    string `json:"engine"`
	Namespace string `json:"namespace"`
	// WorkflowID is the business identity of the workflow. An engine that can
	// run it again from the start, such as Temporal with a reset, keeps this ID,
	// so the repeated steps are recognized. Put the engine's run ID in here only
	// if a new run is meant to repeat the effects.
	WorkflowID string `json:"workflow_id"`
	// StepID is the step's name, or its number in a deterministic workflow.
	StepID string `json:"step_id"`
}

// Key derives the step's idempotency key: SHA-256 over the parts, each after
// its length, so that no two steps share a key by moving a separator.
func (s Step) Key() (string, error) {
	h := sha256.New()
	h.Write([]byte("seigo-workflow-v1"))
	for _, p := range []string{s.Engine, s.Namespace, s.WorkflowID, s.StepID} {
		if p == "" || len(p) > 1024 {
			return "", errors.New("workflow: engine, namespace, workflow_id and step_id are required, each up to 1024 bytes")
		}
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	return "wf1_" + hex.EncodeToString(h.Sum(nil)), nil
}

// Directive tells the engine what to do with the step.
type Directive string

const (
	// Complete: record the value and go on.
	Complete Directive = "complete"
	// RetryStep: run the step again under the engine's own backoff.
	RetryStep Directive = "retry"
	// WaitStep: run the step again later, without counting it as a failure. A
	// person or a probe has to act first. After a refusal (Outcome is
	// effect.Refused) waiting alone does not help: alert on Code.
	WaitStep Directive = "wait"
	// FailStep: do not retry. No attempt of the step had its effect, so compensating the
	// steps before it is correct.
	FailStep Directive = "fail"
)

// StepResult is a call's result and what follows from it.
type StepResult struct {
	Directive Directive `json:"directive"`
	// RetryAfter is a suggestion for WaitStep and RetryStep.
	RetryAfter time.Duration `json:"retry_after_ns,omitempty"`
	effect.Result
}

// absent are the refusals after which the step has had no effect. Seigo gives
// them once it has looked for a run under the step's key: either there was
// none, or it was never sent. Every other refusal can come before that look (a
// token that no longer works, a lease, a quarantine, an unknown target) or is
// about an earlier run (other arguments, another caller's key), and then an
// attempt whose answer was lost may have had the effect.
var absent = map[string]bool{"policy_denied": true, "missing_operand": true, "unknown_tool": true}

// Direct maps an outcome. An uncertain effect is never FailStep, and neither is
// a refusal that says nothing about earlier attempts: an engine would
// compensate or start over while the effect may have happened.
func Direct(r effect.Result) StepResult {
	if r.Outcome == effect.Refused && !absent[r.Code] {
		return StepResult{WaitStep, 5 * time.Minute, r}
	}
	switch r.Outcome {
	case effect.Done:
		return StepResult{Complete, 0, r}
	case effect.Failed, effect.Refused:
		return StepResult{FailStep, 0, r}
	case effect.AwaitingApproval:
		return StepResult{WaitStep, 30 * time.Second, r}
	case effect.Uncertain:
		return StepResult{WaitStep, time.Minute, r}
	default:
		return StepResult{RetryStep, 2 * time.Second, r}
	}
}

// Adapter runs the effects of workflow steps through Seigo.
type Adapter struct {
	Client    *effect.Client
	Authority effect.Authority
}

// Run sends the step's effect. Call it again with the same step after any
// crash, timeout or directive other than Complete and FailStep.
func (a *Adapter) Run(ctx context.Context, step Step, call effect.Call) (StepResult, error) {
	key, err := step.Key()
	if err != nil {
		return StepResult{}, err
	}
	res, err := a.Client.Do(ctx, key, call, a.Authority)
	if err != nil {
		return StepResult{}, err
	}
	return Direct(res), nil
}

// Saga records finished steps in a Seigo saga, for signed evidence of the whole
// workflow and for repair. Its client needs an operator's token. Every method
// can be repeated, because an engine will repeat it.
type Saga struct {
	Client *effect.Client
	TxID   string
}

// SagaStep declares a step. Action is the run's action name, for example
// "mcp-http:payments:charge" or "http:crm:post:/v1/contacts".
type SagaStep struct {
	ID               string            `json:"id"`
	Action           string            `json:"action"`
	DependsOn        []string          `json:"depends_on,omitempty"`
	CompensateAction string            `json:"compensate_action,omitempty"`
	CompensateInputs map[string]string `json:"compensate_inputs,omitempty"`
}

type sagaView struct {
	State string `json:"state"`
	Steps map[string]struct {
		State            string `json:"state"`
		RunID            string `json:"run_id"`
		Action           string `json:"action"`
		CompensateAction string `json:"compensate_action"`
	} `json:"steps"`
}

func (s *Saga) path() string { return "/v1/tx/" + url.PathEscape(s.TxID) }

func (s *Saga) get(ctx context.Context) (sagaView, error) {
	var v sagaView
	_, err := s.Client.JSON(ctx, http.MethodGet, s.path(), nil, &v)
	return v, err
}

// Begin opens the saga, or finds it open.
func (s *Saga) Begin(ctx context.Context) error {
	status, err := s.Client.JSON(ctx, http.MethodPost, "/v1/tx", map[string]any{"tx_id": s.TxID}, nil)
	if status != http.StatusConflict {
		return err
	}
	v, gerr := s.get(ctx)
	if gerr != nil {
		return errors.Join(err, gerr)
	}
	if v.State != "OPEN" {
		return fmt.Errorf("workflow: saga %s is %s", s.TxID, v.State)
	}
	return nil
}

// Record declares step and commits it with the run that had its effect. It
// fails when the saga holds the step with another run: one of the two effects
// is then a duplicate that a person must look at.
func (s *Saga) Record(ctx context.Context, step SagaStep, runID string) error {
	if runID == "" {
		return errors.New("workflow: a saga step needs the run ID of its effect")
	}
	status, err := s.Client.JSON(ctx, http.MethodPost, s.path()+"/step", step, nil)
	if err != nil && status != http.StatusConflict {
		return err
	}
	if err != nil {
		v, gerr := s.get(ctx)
		if gerr != nil {
			return errors.Join(err, gerr)
		}
		have, ok := v.Steps[step.ID]
		if !ok {
			return err
		}
		if have.Action != step.Action || have.CompensateAction != step.CompensateAction {
			return fmt.Errorf("workflow: step %q of saga %s is declared differently", step.ID, s.TxID)
		}
	}
	status, err = s.Client.JSON(ctx, http.MethodPost, s.path()+"/commit-step", map[string]any{"step_id": step.ID, "run_id": runID}, nil)
	if status != http.StatusConflict {
		return err
	}
	v, gerr := s.get(ctx)
	if gerr != nil {
		return errors.Join(err, gerr)
	}
	if have := v.Steps[step.ID]; have.State == "COMMITTED" && have.RunID == runID {
		return nil
	}
	return err
}

// Commit closes the saga, or finds it closed.
func (s *Saga) Commit(ctx context.Context) error {
	status, err := s.Client.JSON(ctx, http.MethodPost, s.path()+"/commit", map[string]any{}, nil)
	if status != http.StatusConflict {
		return err
	}
	if v, gerr := s.get(ctx); gerr == nil && v.State == "COMMITTED" {
		return nil
	}
	return err
}
