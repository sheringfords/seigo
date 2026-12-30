package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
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

				AllowTimedAbsentRetry: true,
				Reconcile: &config.ReconcileConfig{
					Driver:    "http",
					JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404},
					URL: "http://127.0.0.1:1/unused",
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

// slowAbsentDriver answers "absent" after the clock has moved on by took.
type slowAbsentDriver struct {
	clock *time.Time
	took  time.Duration
}

func (slowAbsentDriver) Name() string { return "absent" }
func (d slowAbsentDriver) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	*d.clock = d.clock.Add(d.took)
	return quiescenceAbsentDriver{}.Probe(context.Background(), reconcile.ProbeRequest{})
}

// The quiescence window was looked at after the probe. A probe that read the
// target while the request could still arrive then counted as proof of absence, if
// only it ended late enough. The window has to be over before the probe begins.
func TestProbeCountsOnlyAfterQuiescence(t *testing.T) {
	const window = 30*time.Second + config.DefaultQuiescenceGrace
	for _, c := range []struct {
		name       string
		optIn      bool
		age, probe time.Duration // of the run when the probe begins, and how long that takes
		retried    bool
		why        string
	}{
		{"window ends during the probe", true, window - time.Second, 2 * time.Second, false, "quiescence window not yet elapsed"},
		{"window is over", true, window, 2 * time.Second, true, ""},
		{"operator did not opt in", false, time.Hour, 0, false, "allow_timed_absent_retry"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, dir := context.Background(), t.TempDir()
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
			eng := New(&config.Config{Version: 1, Actions: map[string]config.Action{"charge": {
				Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo ran >> " + marker, Timeout: "30s", AllowTimedAbsentRetry: c.optIn,
			}}}, st, id, dir)
			clock := time.Now().UTC()
			eng.Now = func() time.Time { return clock }
			eng.Drivers = map[string]reconcile.Driver{"charge": slowAbsentDriver{&clock, c.probe}}
			hash, _ := proof.HashInputs(map[string]string{})
			at := clock.Add(-c.age).Format(time.RFC3339Nano)
			if err := st.CreateRun(ctx, store.RunRecord{ID: "run-1", ActionName: "charge", IdempotencyKey: "k", Inputs: map[string]string{}, InputHash: hash,
				State: StateUncertain, CreatedAt: at, UpdatedAt: at}); err != nil {
				t.Fatal(err)
			}
			if !c.retried && c.optIn {
				begin := clock
				if _, err := eng.AutoReconcile(ctx, "run-1"); !errors.Is(err, ErrNotQuiescent) {
					t.Fatalf("settled as absent by a probe that began too early: %v", err)
				}
				clock = begin
			}
			res, err := eng.Run(ctx, RunRequest{ActionName: "charge", IdempotencyKey: "k", Inputs: map[string]string{}})
			_, statErr := os.Stat(marker)
			if c.retried {
				if err != nil || !res.RetriedAfterAbsent || statErr != nil {
					t.Fatalf("not retried: %+v %v %v", res, err, statErr)
				}
				return
			}
			if !errors.Is(err, ErrBlindReplayBlocked) || !strings.Contains(err.Error(), c.why) || res.Run.State != StateUncertain || !os.IsNotExist(statErr) {
				t.Fatalf("got %+v %v, marker %v", res, err, statErr)
			}
		})
	}
}

// A timeout that was shortened after the dispatch does not shorten the window.
func TestQuiescenceUsesTheTimeoutOfTheDispatch(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	at := now.Add(-time.Minute).Format(time.RFC3339Nano)
	run := store.RunRecord{ID: "run-1", ActionName: "a", IdempotencyKey: "k", Inputs: map[string]string{}, State: StateUncertain, CreatedAt: at, UpdatedAt: at}
	if err := st.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	k := &effectkernel.Kernel{Store: st, Now: func() time.Time { return now }}
	quiet := func() bool {
		ok, _ := k.QuietBeforeProbe(ctx, run, config.EffectUnspecified, time.Second, 0)()
		return ok
	}
	if !quiet() {
		t.Fatal("a minute after a request of one second")
	}
	if _, err := st.AppendEvent(ctx, id, proof.Event{RunID: run.ID, ActionName: "a", IdempotencyKey: "k", EventType: proof.EventDispatched,
		TimestampUTC: at, Actor: "t", Details: map[string]any{"timeout": "5m0s"}}); err != nil {
		t.Fatal(err)
	}
	if quiet() {
		t.Fatal("the request was sent with a timeout of five minutes")
	}
}
