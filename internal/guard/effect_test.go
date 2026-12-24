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
	if err := k.AbortFence(tok); err != nil {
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
	root, err := k.Leases.Issue(lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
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
		if err := refund(); err != nil {
			t.Fatal(err)
		}
	}
}
