package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

type quiescenceAbsentDriver struct{}

func (quiescenceAbsentDriver) Name() string { return "absent" }
func (quiescenceAbsentDriver) Probe(_ context.Context, _ reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: reconcile.VerdictConfirmedAbsent, Driver: "absent", Reason: "not found"}
}

// Item 2 (CRITICAL, Engine): CONFIRMED_ABSENT on a non-idempotent action before
// the delivery quiescence window elapses must refuse automatic replay and keep UNCERTAIN.
func TestSignoffItem2_EngineAbsentProbeRefusedBeforeQuiescence(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(dir, "ran.txt")
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"charge": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				Command:          "echo ran >> " + marker,
				Timeout:          "30s",
				Effect:           "compensatable",
				CompensateAction: "refund",
				Reconcile: &config.ReconcileConfig{
					Driver: "http",
					URL:    "http://127.0.0.1:1/unused",
				},
			},
			"refund": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				Command: "echo refunded",
			},
		},
	}

	eng := New(cfg, st, id, dir)
	eng.Drivers = map[string]reconcile.Driver{
		"charge": quiescenceAbsentDriver{},
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	inHash, _ := proof.HashInputs(map[string]string{})
	if err := st.CreateRun(context.Background(), store.RunRecord{
		ID:             "run-q1",
		ActionName:     "charge",
		IdempotencyKey: "eng-quiescence-k1",
		Inputs:         map[string]string{},
		InputHash:      inHash,
		State:          StateUncertain,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatal(err)
	}

	res, err := eng.Run(context.Background(), RunRequest{
		ActionName:     "charge",
		IdempotencyKey: "eng-quiescence-k1",
		Inputs:         map[string]string{},
	})
	if !errors.Is(err, ErrBlindReplayBlocked) {
		t.Fatalf("expected ErrBlindReplayBlocked before quiescence, got err=%v res=%+v", err, res)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("command must NOT execute before quiescence window elapses")
	}
	got, err := st.GetRunByID(context.Background(), "run-q1")
	if err != nil || got.State != StateUncertain {
		t.Fatalf("run must stay UNCERTAIN before quiescence, got state=%v err=%v", got.State, err)
	}

	// Asked for a verdict, the probe gives none until the request can no longer
	// arrive.
	if _, err := eng.AutoReconcile(context.Background(), "run-q1"); !errors.Is(err, ErrNotQuiescent) {
		t.Fatalf("auto-reconciled as absent before quiescence: %v", err)
	}
	if got, err := st.GetRunByID(context.Background(), "run-q1"); err != nil || got.State != StateUncertain {
		t.Fatalf("state=%v err=%v", got.State, err)
	}
	eng.Now = func() time.Time { return time.Now().Add(30*time.Second + config.DefaultQuiescenceGrace) }
	if _, err := eng.AutoReconcile(context.Background(), "run-q1"); err != nil {
		t.Fatalf("after quiescence: %v", err)
	}
	if got, err := st.GetRunByID(context.Background(), "run-q1"); err != nil || got.State == StateUncertain {
		t.Fatalf("state=%v err=%v", got.State, err)
	}
}
