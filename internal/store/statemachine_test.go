package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

var tlaPairRE = regexp.MustCompile(`<<"([A-Z_]+)",\s*"([A-Z_]+)">>`)

// parseTLATransitions extracts the <<"FROM","TO">> pairs between
// "\* BEGIN-<marker>" and "\* END-<marker>" in spec/SeigoKernel.tla.
func parseTLATransitions(t *testing.T, marker string) map[[2]string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "spec", "SeigoKernel.tla"))
	if err != nil {
		t.Fatalf("read TLA+ spec: %v", err)
	}
	text := string(data)
	begin := strings.Index(text, `\* BEGIN-`+marker)
	end := strings.Index(text, `\* END-`+marker)
	if begin < 0 || end < 0 || end < begin {
		t.Fatalf("markers BEGIN-/END-%s not found in SeigoKernel.tla", marker)
	}
	out := map[[2]string]bool{}
	for _, m := range tlaPairRE.FindAllStringSubmatch(text[begin:end], -1) {
		out[[2]string{m[1], m[2]}] = true
	}
	if len(out) == 0 {
		t.Fatalf("no transitions parsed for %s", marker)
	}
	return out
}

func TestTransitionTableMatchesTLASpec(t *testing.T) {
	spec := parseTLATransitions(t, "LEGAL-TRANSITIONS")
	impl := map[[2]string]bool{}
	for from, tos := range LegalRunTransitions {
		for _, to := range tos {
			impl[[2]string{from, to}] = true
		}
	}
	var drift []string
	for p := range spec {
		if !impl[p] {
			drift = append(drift, "missing in Go: "+p[0]+"->"+p[1])
		}
	}
	for p := range impl {
		if !spec[p] {
			drift = append(drift, "missing in TLA+: "+p[0]+"->"+p[1])
		}
	}
	sort.Strings(drift)
	if len(drift) > 0 {
		t.Fatalf("store.LegalRunTransitions drifted from spec/SeigoKernel.tla:\n  %s", strings.Join(drift, "\n  "))
	}
}

func TestValidateRunTransitionExhaustive(t *testing.T) {
	states := AllRunStates()
	if len(states) != 9 {
		t.Fatalf("expected 9 kernel states, got %d", len(states))
	}
	for _, from := range states {
		for _, to := range states {
			err := ValidateRunTransition(from, to)
			want := IsLegalTransition(from, to)
			if want && err != nil {
				t.Errorf("%s -> %s should be legal: %v", from, to, err)
			}
			if !want && !errors.Is(err, ErrIllegalTransition) {
				t.Errorf("%s -> %s should fail closed with ErrIllegalTransition, got %v", from, to, err)
			}
			if IsTerminal(from) && err == nil {
				t.Errorf("terminal %s must be immutable (-> %s accepted)", from, to)
			}
		}
		// Nothing ever re-enters PENDING.
		if IsLegalTransition(from, StatePending) {
			t.Errorf("%s -> PENDING must not be legal", from)
		}
	}
	if err := ValidateRunTransition("BOGUS", StateFailed); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("unknown source state must fail closed: %v", err)
	}
	if err := ValidateRunTransition(StatePending, "CONFIRMED_LOL"); !errors.Is(err, ErrIllegalTransition) {
		t.Errorf("unknown target state must fail closed: %v", err)
	}
}

func TestCheckRunInvariants(t *testing.T) {
	cases := []struct {
		name string
		r    RunRecord
		ok   bool
	}{
		{"pending", RunRecord{ID: "a", State: StatePending}, true},
		{"reconciled-with-disposition", RunRecord{ID: "b", State: StateReconciled, ReconciliationDisposition: DispositionFailed}, true},
		{"reconciled-without-disposition", RunRecord{ID: "c", State: StateReconciled}, false},
		{"reconciled-bogus-disposition", RunRecord{ID: "d", State: StateReconciled, ReconciliationDisposition: "maybe"}, false},
		{"dispatched-ownerless", RunRecord{ID: "e", State: StateDispatched}, false},
		{"dispatched-owned", RunRecord{ID: "f", State: StateDispatched, DispatchOwner: "w1"}, true},
		{"failed-with-disposition", RunRecord{ID: "g", State: StateFailed, ReconciliationDisposition: DispositionSucceeded}, false},
		{"unknown-state", RunRecord{ID: "h", State: "CONFIRMED_MAYBE"}, false},
		{"negative-retry", RunRecord{ID: "i", State: StateUncertain, RetryCount: -1}, false},
	}
	for _, tc := range cases {
		err := CheckRunInvariants(tc.r)
		if tc.ok && err != nil {
			t.Errorf("%s: unexpected violation: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrInvariantViolation) {
			t.Errorf("%s: expected ErrInvariantViolation, got %v", tc.name, err)
		}
	}
}

func newPendingRun(t *testing.T, st *Store, id string) RunRecord {
	t.Helper()
	r := RunRecord{
		ID: id, ActionName: "act", IdempotencyKey: "key-" + id, Inputs: map[string]string{},
		InputHash: "h", State: StatePending, CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
	}
	if _, created, err := st.CreateRunIfNotExists(context.Background(), r); err != nil || !created {
		t.Fatalf("create run: created=%v err=%v", created, err)
	}
	return r
}

func TestStoreFailsClosedOnIllegalJumps(t *testing.T) {
	ctx := context.Background()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const ts = "2026-01-01T00:00:01Z"

	newPendingRun(t, st, "run_a")
	// PENDING -> RECONCILED skips UNCERTAIN: must fail closed and leave the row untouched.
	if ok, err := st.TransitionRunState(ctx, "run_a", StatePending, StateReconciled, "", ts); ok || !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("PENDING->RECONCILED: ok=%v err=%v", ok, err)
	}
	if ok, err := st.ClaimTransition(ctx, "run_a", StatePending, StateUncertain, 0, "", ts); ok || !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("PENDING->UNCERTAIN: ok=%v err=%v", ok, err)
	}
	got, _ := st.GetRunByID(ctx, "run_a")
	if got.State != StatePending {
		t.Fatalf("illegal jump mutated run: %s", got.State)
	}
	// Field-only UpdateRun on a non-terminal state is fine; an illegal jump is not.
	bad := *got
	bad.State = StateReported
	if err := st.UpdateRun(ctx, bad); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("UpdateRun PENDING->REPORTED_SUCCESS must fail closed: %v", err)
	}
	// Legal lifecycle: PENDING -> DISPATCHED -> REPORTED_SUCCESS.
	gen, claimed, err := st.ClaimDispatchLease(ctx, "run_a", StatePending, "w1", "2099-01-01T00:00:00Z", ts)
	if err != nil || !claimed || gen != 1 {
		t.Fatalf("claim: gen=%d claimed=%v err=%v", gen, claimed, err)
	}
	disp, _ := st.GetRunByID(ctx, "run_a")
	notTerminal := *disp
	notTerminal.State = StatePending
	if err := st.CompleteDispatchedRun(ctx, "w1", gen, notTerminal); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("CompleteDispatchedRun to PENDING must fail closed: %v", err)
	}
	done := *disp
	done.State = StateReported
	if err := st.CompleteDispatchedRun(ctx, "w1", gen, done); err != nil {
		t.Fatalf("complete: %v", err)
	}
	// Terminal immutability: no write may reopen or rewrite a terminal run.
	reopen := done
	reopen.State = StateUncertain
	if err := st.UpdateRun(ctx, reopen); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("UpdateRun REPORTED_SUCCESS->UNCERTAIN must fail closed: %v", err)
	}
	rewrite := done
	rewrite.TargetOutput = "forged"
	if err := st.UpdateRun(ctx, rewrite); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("UpdateRun on terminal run must fail closed: %v", err)
	}
	if _, _, err := st.ClaimDispatchLease(ctx, "run_a", StateReported, "w2", "2099-01-01T00:00:00Z", ts); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("ClaimDispatchLease out of a terminal state must fail closed: %v", err)
	}
	final, _ := st.GetRunByID(ctx, "run_a")
	if final.State != StateReported || final.TargetOutput == "forged" {
		t.Fatalf("terminal run mutated: %+v", final)
	}
	// RECONCILED requires a disposition (runtime invariant assertion).
	newPendingRun(t, st, "run_b")
	if _, claimed, err := st.ClaimDispatchLease(ctx, "run_b", StatePending, "w1", "2099-01-01T00:00:00Z", ts); err != nil || !claimed {
		t.Fatalf("claim b: %v", err)
	}
	if ok, err := st.ClaimTransition(ctx, "run_b", StateDispatched, StateUncertain, 0, "timeout", ts); err != nil || !ok {
		t.Fatalf("DISPATCHED->UNCERTAIN: %v", err)
	}
	unc, _ := st.GetRunByID(ctx, "run_b")
	unc.State = StateReconciled
	if _, err := st.AutoReconcile(ctx, nil, *unc, testEvent(), testEvent()); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("AutoReconcile without disposition must fail closed: %v", err)
	}
	if err := st.UpdateRun(ctx, RunRecord{ID: "missing", State: StatePending}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateRun on missing run: %v", err)
	}
}

func testEvent() proof.Event { return proof.Event{EventType: "test"} }
