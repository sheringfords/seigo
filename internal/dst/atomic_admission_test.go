package dst_test

// Atomic evidence-before-effect under DST kills and injected storage
// faults: after any kill or fault at CreateRunWithEventIfNotExists, a
// restarted process finds either no run, or the run with its signed
// "admitted" event. Never a run without its initial signed event.
//
// Evidence class: model of process death (FaultyBackend freezes the
// instance before or after the real SQLite operation) over a real store.

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func assertNoRunWithoutEvidence(t *testing.T, dir string) int {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	runs, err := st.ListRuns(context.Background(), 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		evs, err := st.ListEvents(context.Background(), r.ID)
		if err != nil || len(evs) == 0 || evs[0].EventType != proof.EventAdmitted {
			t.Fatalf("run %s survived without its initial signed event (events=%d err=%v)", r.ID, len(evs), err)
		}
	}
	return len(runs)
}

func TestAtomicAdmission_KillBeforeAndAfter(t *testing.T) {
	for _, c := range []struct {
		phase string
		want  int
	}{{dst.PhaseBefore, 0}, {dst.PhaseAfter, 1}} {
		t.Run(c.phase, func(t *testing.T) {
			dir := t.TempDir()
			st, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			id, _, _ := proof.LoadOrCreateIdentity(dir)
			fb := dst.NewFaultyBackend(st, nil)
			fb.KillAt(1, c.phase)
			r := store.RunRecord{ID: "run_1", ActionName: "pay", IdempotencyKey: "k1", State: "PENDING", CreatedAt: ts, UpdatedAt: ts}
			if _, _, err := fb.CreateRunWithEventIfNotExists(context.Background(), id, r, store.AdmittedEvent(r, "dst")); !errors.Is(err, dst.ErrProcessKilled) {
				t.Fatalf("err = %v", err)
			}
			_ = st.Close()
			if n := assertNoRunWithoutEvidence(t, dir); n != c.want {
				t.Fatalf("runs after restart = %d, want %d", n, c.want)
			}
		})
	}
}

func TestAtomicAdmission_InjectedStorageFaults(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		dir := t.TempDir()
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		id, _, _ := proof.LoadOrCreateIdentity(dir)
		fi, err := dst.NewFaultInjector(seed, dst.FaultConfig{StorageBusyRate: 0.2, StorageCrashRate: 0.2, StorageKillRate: 0.05}, nil)
		if err != nil {
			t.Fatal(err)
		}
		fb := dst.NewFaultyBackend(st, fi)
		for i := 0; i < 30; i++ {
			r := store.RunRecord{ID: fmt.Sprintf("run_%d", i), ActionName: "pay", IdempotencyKey: fmt.Sprintf("k%d", i), State: "PENDING", CreatedAt: ts, UpdatedAt: ts}
			if _, _, err := fb.CreateRunWithEventIfNotExists(context.Background(), id, r, store.AdmittedEvent(r, "dst")); errors.Is(err, dst.ErrProcessKilled) {
				break
			}
		}
		_ = st.Close()
		assertNoRunWithoutEvidence(t, dir)
	}
}
