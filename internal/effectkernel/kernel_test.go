package effectkernel

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// target is an external system. It counts what arrives, and one that knows keys
// applies each of them once.
type target struct {
	mu        sync.Mutex
	knowsKeys bool
	keys      []string // of all calls, in order
	applied   map[string]int
}

func (t *target) receive(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.keys = append(t.keys, key)
	if t.applied == nil {
		t.applied = map[string]int{}
	}
	if !t.knowsKeys || t.applied[key] == 0 {
		t.applied[key]++
	}
}

func (t *target) calls() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.keys)
}

// testCall sends to a target.
type testCall struct {
	target *target
	terms  Terms
	state  string // reported by the target; REPORTED_SUCCESS if empty
	gate   func() *admission.Refusal
	before func() // runs when the call is about to leave
	after  func() // runs when the target has it
}

func (c *testCall) Terms(store.RunRecord) Terms {
	t := c.terms
	t.Actor = "test"
	if t.Scope == "" {
		t.Scope = "test:*"
	}
	if t.Policy == nil {
		t.Policy = &config.PolicyConfig{Default: config.DefaultAllow}
	}
	if t.Timeout == 0 {
		t.Timeout = time.Second
	}
	t.Authorized, t.Dispatched = Note{Summary: "authorized"}, Note{Summary: "dispatched"}
	return t
}

func (c *testCall) Check(context.Context, store.RunRecord) *admission.Refusal { return nil }

func (c *testCall) Gate(context.Context, store.RunRecord) *admission.Refusal {
	if c.gate != nil {
		return c.gate()
	}
	return nil
}

func (c *testCall) Send(_ context.Context, run store.RunRecord, _ *concurrency.FenceToken) Report {
	if c.before != nil {
		c.before()
	}
	c.target.receive(run.IdempotencyKey)
	if c.after != nil {
		c.after()
	}
	rep := Report{State: c.state, Output: `{"ok":true}`}
	switch rep.State {
	case "", store.StateReported:
		rep.State = store.StateReported
		rep.Evidence = []Evidence{{Type: proof.EventTargetReported, Actor: "target", Note: Note{Summary: "reported"}}}
	default:
		rep.Reason = "the target said so"
	}
	return rep
}

func testIdentity(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// process is one life of Seigo on a database.
func process(be store.Backend, id *proof.Identity, name string, late time.Duration) *Kernel {
	now := func() time.Time { return time.Now().Add(late) }
	return &Kernel{Store: be, Identity: id, Guards: guard.New(be, id), Owner: name, Active: &Active{}, Now: now, Wall: now, SettleWithin: 200 * time.Millisecond}
}

func propose(k *Kernel, key string, call Call) *Proposal {
	at := k.stamp()
	return &Proposal{AdmittedBy: "test", Call: call, Guard: guard.Request{AgentID: "agent", ActionName: "pay", DefaultResource: "pay", OwnerID: k.Owner},
		Run: store.RunRecord{ID: fmt.Sprintf("run-%s-%s", key, k.Owner), ActionName: "pay", IdempotencyKey: key, InputHash: "hash", Inputs: map[string]string{},
			State: store.StatePending, CreatedAt: at, UpdatedAt: at}}
}

func runOf(t *testing.T, be store.Backend, key string) store.RunRecord {
	t.Helper()
	run, err := be.GetRunByIdempotencyKey(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return *run
}

// evidenceOf returns the types of the events of a run, whose chain has to verify.
func evidenceOf(t *testing.T, be store.Backend, id *proof.Identity, run store.RunRecord) []string {
	t.Helper()
	events, err := be.ListEvents(context.Background(), run.ID)
	if err != nil || len(events) == 0 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, KeyID: id.KeyID, RootHash: events[len(events)-1].EventHash, Events: events}
	b.Run.RunID, b.Run.ActionName, b.Run.IdempotencyKey = run.ID, run.ActionName, run.IdempotencyKey
	if _, err := proof.VerifyBundleWithKeys(b, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}); err != nil {
		t.Fatalf("the events of the run do not verify: %v", err)
	}
	var kinds []string
	for _, ev := range events {
		kinds = append(kinds, ev.EventType)
	}
	return kinds
}

// One claim sends one call, however many goroutines hold it, and a claim that is
// void sends none.
func TestClaimSendsOnce(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		k := process(be, id, "one", 0)
		to := &target{}
		call := &testCall{target: to}
		claimed := func(key string) (store.RunRecord, *permit.DispatchClaim) {
			t.Helper()
			run := propose(k, key, call).Run
			if err := be.CreateRun(ctx, run); err != nil {
				t.Fatal(err)
			}
			claim, err := permit.Dispatch(ctx, be, &run, store.StatePending, k.lease(call.Terms(run), nil))
			if err != nil || claim == nil {
				t.Fatalf("claim: %v %v", claim, err)
			}
			return run, claim
		}
		send := func(run store.RunRecord, claim *permit.DispatchClaim) Outcome {
			return k.dispatch(ctx, run, claim, call, call.Terms(run), &Budget{})
		}

		run, claim := claimed("once")
		var sent, lost atomic.Int64
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				switch out := send(run, claim); out.Kind {
				case Sent:
					sent.Add(1)
				case Lost:
					lost.Add(1)
				default:
					t.Errorf("%+v", out)
				}
			})
		}
		wg.Wait()
		if to.calls() != 1 || sent.Load() != 1 || lost.Load() != 7 || runOf(t, be, "once").State != store.StateReported {
			t.Fatalf("%d calls, %d answers, %d without the claim, state %s", to.calls(), sent.Load(), lost.Load(), runOf(t, be, "once").State)
		}

		// No claim, and a claim of a life before: refused, and the run is over.
		none, _ := claimed("none")
		old, oldClaim := claimed("old-life")
		if err := authority.New(be, "", time.Now).Start(ctx, 0); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			run   store.RunRecord
			claim *permit.DispatchClaim
		}{{none, nil}, {old, oldClaim}} {
			out := send(c.run, c.claim)
			got := runOf(t, be, c.run.IdempotencyKey)
			if out.Kind != Refused || out.Err != nil || got.State != store.StateFailed || feedback.RefusedBefore(got) != feedback.CodeClaimRefused {
				t.Errorf("%s: %+v, the run is %s: %s", c.run.IdempotencyKey, out, got.State, got.ErrorSummary)
			}
		}
		if to.calls() != 1 {
			t.Fatalf("%d calls", to.calls())
		}
	})
}

// A call that the circuit breaker refuses costs nothing, so that the lease can pay for
// another one.
func TestRefusedDispatchCostsNoLeaseCall(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		k, to := process(be, id, "one", 0), &target{}
		terms := Terms{Scope: "pay", Policy: &config.PolicyConfig{Default: config.DefaultAllow, MaxOpenUncertain: 1}}
		busy := propose(k, "busy", &testCall{target: to, terms: terms}).Run
		if err := be.CreateRun(ctx, busy); err != nil {
			t.Fatal(err)
		}
		if claim, err := permit.Dispatch(ctx, be, &busy, store.StatePending, k.lease(Terms{Timeout: time.Minute}, nil)); err != nil || claim == nil {
			t.Fatal(claim, err)
		}
		raw := issueLease(t, id, be, 1, time.Hour)
		submit := func(key string) Outcome {
			p := propose(k, key, &testCall{target: to, terms: terms})
			p.Guard.RawLease = raw
			guard.PersistToInputs(p.Run.Inputs, p.Guard)
			return k.Submit(ctx, p)
		}
		if out := submit("refused"); out.Kind != CircuitOpen || !out.Full {
			t.Fatalf("beside a call in flight: %+v", out)
		}
		busy.State = store.StateReported
		if err := be.CompleteDispatchedRun(ctx, busy.DispatchOwner, busy.DispatchGeneration, busy); err != nil {
			t.Fatal(err)
		}
		if out := submit("another"); out.Kind != Sent || to.calls() != 1 {
			t.Fatalf("the refused call was charged: %+v", out)
		}
	})
}

// issueLease returns a capability lease for so many calls, as a caller sends it.
func issueLease(t *testing.T, id *proof.Identity, be store.Backend, calls int, lasts time.Duration) string {
	t.Helper()
	l, err := lease.NewManagerWithBackend(id, be).Issue(t.Context(), lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: calls, ExpiresAt: time.Now().Add(lasts).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The locks of a call stay taken while its write may still arrive. After an answer
// they are free, and only a write that was applied moves the version on.
func TestLocksFollowTheOutcome(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		for state, want := range map[string]struct {
			next Kind
			by   uint64
		}{
			store.StateReported:  {Sent, 1},
			store.StateFailed:    {Sent, 0},
			store.StateUncertain: {GuardRefused, 0},
		} {
			t.Run(state, func(t *testing.T) {
				ctx, be, tgt := context.Background(), open(), &target{}
				k := process(be, testIdentity(t), "a", 0)
				var versions []uint64
				send := func(key, said string) Outcome {
					p := propose(k, state+"/"+key, &lockedCall{testCall{target: tgt, state: said}, &versions})
					p.Guard.ResourceKey = "account-" + state
					p.Run.Inputs["_guard_resource_key"] = p.Guard.ResourceKey
					return k.Submit(ctx, p)
				}
				if out := send("first", state); out.Kind != Sent || out.Run.State != state {
					t.Fatalf("first call: %+v", out)
				}
				if out := send("second", ""); out.Kind != want.next {
					t.Fatalf("second call: kind %d, %v", out.Kind, out.Err)
				}
				if want.next == Sent && versions[1]-versions[0] != want.by {
					t.Fatalf("fence versions %v", versions)
				}
			})
		}
	})
}

// lockedCall notes the version of the lock that each call was sent with.
type lockedCall struct {
	testCall
	versions *[]uint64
}

func (c *lockedCall) Send(ctx context.Context, run store.RunRecord, fence *concurrency.FenceToken) Report {
	*c.versions = append(*c.versions, uint64(fence.Version))
	return c.testCall.Send(ctx, run, fence)
}
