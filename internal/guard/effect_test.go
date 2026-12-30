package guard_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// TestPivotEffectForcesDefaultResourceFence: RFC-002 pivot effects are always
// fenced, defaulting to the operation itself when no resource key is supplied,
// so two concurrent pivots on the same operation can never both dispatch.
func TestPivotEffectForcesDefaultResourceFence(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := guard.New(st, id)

	base := guard.MergePolicy(nil, nil)
	if gp := guard.ApplyEffect(base, config.EffectIdempotent); gp.RequireFencing || gp.DefaultResourceFence {
		t.Fatalf("idempotent must not force fencing: %+v", gp)
	}
	gp := guard.ApplyEffect(base, config.EffectPivot)
	if !gp.RequireFencing || !gp.DefaultResourceFence {
		t.Fatalf("pivot must force fencing: %+v", gp)
	}

	req := guard.Request{AgentID: "a1", ActionName: "wire.send", DefaultResource: "wire.send", OwnerID: "o1"}
	tok, err := k.CheckExecutionAndAcquire(req, gp, nil)
	if err != nil || tok == nil {
		t.Fatalf("first pivot must acquire the default fence: tok=%v err=%v", tok, err)
	}
	if tok.ResourceKey != "effect:wire.send" {
		t.Fatalf("unexpected default fence resource %q", tok.ResourceKey)
	}
	req2 := req
	req2.AgentID, req2.OwnerID = "a2", "o2"
	if _, err := k.CheckExecutionAndAcquire(req2, gp, nil); !errors.Is(err, guard.ErrResourceConflict) {
		t.Fatalf("concurrent pivot must conflict, got %v", err)
	}
	if err := k.AbortFence(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	tok2, err := k.CheckExecutionAndAcquire(req2, gp, nil)
	if err != nil || tok2 == nil {
		t.Fatalf("pivot must acquire after release: %v", err)
	}
	// Without the pivot rule, no fence is required or taken.
	if tok3, err := k.CheckExecutionAndAcquire(req, base, nil); err != nil || tok3 != nil {
		t.Fatalf("unspecified effect must not fence: tok=%v err=%v", tok3, err)
	}
}

// TestRestoredRunKeepsItsDefaultResource: a retry or an approved run locks the
// fence of the first admission. Runs from before it was stored use the name
// that the caller gives.
func TestRestoredRunKeepsItsDefaultResource(t *testing.T) {
	run := store.RunRecord{ActionName: "http:pay:post:/charge", Inputs: map[string]string{}}
	guard.PersistToInputs(run.Inputs, guard.Request{ActionName: run.ActionName, DefaultResource: "/charge"})
	if got := guard.RestoreFromRun(run, run.ActionName, "o").DefaultResource; got != "/charge" {
		t.Errorf("restored %q", got)
	}
	run.Inputs = map[string]string{}
	if got := guard.RestoreFromRun(run, run.ActionName, "o").DefaultResource; got != run.ActionName {
		t.Errorf("an old run restored %q", got)
	}
}

// TestRefundWithoutAStore: the lease registry in memory gives a call back to
// the whole chain, too.
func TestRefundWithoutAStore(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := guard.New(nil, id)
	root, err := k.Leases.Issue(t.Context(), lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(root)
	req := guard.Request{ActionName: "pay", RawLease: string(raw)}
	for i := range 3 {
		_, refund, err := k.CheckExecutionWithRefund(req, config.GuardPolicy{}, nil)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if _, _, err := k.CheckExecutionWithRefund(req, config.GuardPolicy{}, nil); !errors.Is(err, guard.ErrLeaseDenied) {
			t.Fatalf("a second call: %v", err)
		}
		for range 2 { // giving it back again changes nothing
			if err := refund(t.Context(), false); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A pivot has one fence per operation. A caller that named a key of its own took
// that lock instead, so two callers with two keys could send one pivot at the same
// time, each with epoch 1.
func TestCallerKeyNeverReplacesThePivotFence(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	k := guard.New(st, nil)
	gp := guard.ApplyEffect(guard.MergePolicy(nil, nil), config.EffectPivot)
	req := func(resource, key string) guard.Request {
		return guard.Request{AgentID: "a", ActionName: "http:bank:post:" + resource, DefaultResource: resource, ResourceKey: key}
	}

	first, err := k.CheckExecutionAndAcquire(req("/wire", "invoice-1"), gp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.ResourceKey != "effect:/wire" || first.FenceEpoch != 1 {
		t.Fatalf("fence %q epoch %d, want the fence of the operation", first.ResourceKey, first.FenceEpoch)
	}
	for _, r := range []guard.Request{req("/wire", "invoice-2"), req("/wire", ""), req("/wire?x=1", "invoice-3"), req("/wire?x=2", "")} {
		if tok, err := k.CheckExecutionAndAcquire(r, gp, nil); !errors.Is(err, guard.ErrResourceConflict) {
			t.Fatalf("resource %q, key %q: got %+v %v while another pivot is in flight", r.DefaultResource, r.ResourceKey, tok, err)
		}
	}
	// The caller's key is locked too, for effects of other classes.
	fenced := config.GuardPolicy{RequireFencing: true}
	if _, err := k.CheckExecutionAndAcquire(req("/note", "invoice-1"), fenced, nil); !errors.Is(err, guard.ErrResourceConflict) {
		t.Fatalf("the caller's own key is not locked: %v", err)
	}
	if err := k.RenewFence(t.Context(), first, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := k.CommitFence(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if v := k.Concurrency.Version(t.Context(), "effect:/wire"); v != 1 {
		t.Fatalf("version of the operation %d, want 1", v)
	}
	if v := k.Concurrency.Version(t.Context(), "invoice-1"); v != 1 {
		t.Fatalf("version of the caller's key %d, want 1", v)
	}

	// The epochs of one operation go up, whatever keys are named.
	second, err := k.CheckExecutionAndAcquire(req("/wire", "invoice-2"), gp, nil)
	if err != nil || second.FenceEpoch != 2 {
		t.Fatalf("second pivot: %+v %v, want epoch 2", second, err)
	}
	if err := k.AbortFence(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	// A key that is refused gives the fence of the operation back.
	stale := req("/wire", "invoice-1")
	stale.ExpectedVersion = 7
	if _, err := k.CheckExecutionAndAcquire(stale, gp, nil); !errors.Is(err, guard.ErrResourceConflict) {
		t.Fatalf("stale version of the caller's key: %v", err)
	}
	third, err := k.CheckExecutionAndAcquire(req("/wire", "invoice-1"), gp, nil)
	if err != nil {
		t.Fatalf("the fence was kept after a refusal: %v", err)
	}
	_ = k.AbortFence(t.Context(), third)

	// Nor may a caller take the fence of an operation as its own key.
	for _, key := range []string{"effect:/other", "tenant/acme/effect:/other"} {
		if _, err := k.CheckExecutionAndAcquire(req("/note", key), fenced, nil); !errors.Is(err, guard.ErrInvalidGuardInput) {
			t.Fatalf("key %q: %v", key, err)
		}
	}
	if _, err := k.CheckExecutionAndAcquire(req("", "invoice-1"), gp, nil); !errors.Is(err, guard.ErrResourceConflict) {
		t.Fatalf("a pivot without a resource was fenced by the caller's key only: %v", err)
	}
}
