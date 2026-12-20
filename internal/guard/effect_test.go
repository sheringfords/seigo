package guard_test

import (
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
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
