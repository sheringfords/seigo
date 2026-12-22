package sim

// Evidence class: implementation (real compiled server over HTTP, real
// SQLite store); schedule seeded and sequential, so each seed replays.

import (
	"context"
	"testing"
)

func TestMultiAgentDSTZeroAnomalies(t *testing.T) {
	total := map[string]int{}
	applied := 0
	for seed := int64(1); seed <= 6; seed++ {
		rep, err := RunMultiAgentDST(context.Background(), MultiAgentOptions{Seed: seed, Steps: 160, Agents: 4})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.AnomalyFree() {
			t.Fatalf("seed %d: anomalies %v policy drift %d\n%v", seed, rep.Anomalies, rep.PolicyDrift, rep.Details)
		}
		applied += rep.Applied
		for k, v := range rep.Refusals {
			total[k] += v
		}
		t.Logf("seed %d: admitted=%d applied=%d approvals=%d rollbacks=%d advances=%d redefines=%d policy=%d replays=%d refusals=%v",
			seed, rep.Admitted, rep.Applied, rep.Approvals, rep.Rollbacks, rep.Advances, rep.Redefines, rep.PolicyFlips, rep.Replays, rep.Refusals)
	}
	if applied == 0 {
		t.Fatal("degenerate: no effect applied")
	}
	// The schedule must exercise the gates, not avoid them.
	for _, gate := range []string{"semantic-snapshot-drift", "stale_epoch_replay"} {
		if total[gate] == 0 {
			t.Errorf("gate %s never exercised: %v", gate, total)
		}
	}
}

func TestMultiAgentDSTReproducible(t *testing.T) {
	a, err := RunMultiAgentDST(context.Background(), MultiAgentOptions{Seed: 42, Steps: 120, Agents: 3})
	if err != nil {
		t.Fatal(err)
	}
	b, err := RunMultiAgentDST(context.Background(), MultiAgentOptions{Seed: 42, Steps: 120, Agents: 3})
	if err != nil {
		t.Fatal(err)
	}
	if a.TraceHash != b.TraceHash || a.Applied != b.Applied {
		t.Fatalf("seed 42 diverged: %s/%d vs %s/%d", a.TraceHash, a.Applied, b.TraceHash, b.Applied)
	}
}
