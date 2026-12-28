package conformance

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/store"
)

// limitedCall has a heartbeat timeout and a total deadline. inFlight runs while the
// request is on its way.
type limitedCall struct {
	replicaCall
	inFlight func()
}

func (c limitedCall) Terms(run store.RunRecord) effectkernel.Terms {
	t := c.replicaCall.Terms(run)
	t.Heartbeat, t.TotalDeadline = 2*time.Second, time.Hour
	return t
}

func (c limitedCall) Send(ctx context.Context, run store.RunRecord, f *concurrency.FenceToken) effectkernel.Report {
	if c.inFlight != nil {
		c.inFlight()
	}
	return c.replicaCall.Send(ctx, run, f)
}

func submitCall(k *effectkernel.Kernel, key string, call effectkernel.Call) effectkernel.Outcome {
	p := proposal(k, key)
	p.Call = call
	return k.Submit(context.Background(), p)
}

// What the database records of a worker whose heartbeats stop while its request is on
// the way, and of an approval that never comes, are steps of the spec.
func TestTimeoutsRefineKernelSpec(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, id, watched := context.Background(), identity(t), open()
		if err := store.WatchRuns(ctx, watched); err != nil {
			t.Fatal(err)
		}
		to := &sharedTarget{t: t, be: watched, dedupes: true, applied: map[string]int{}}
		plain := limitedCall{replicaCall: replicaCall{to: to}}
		at := func(late time.Duration) *effectkernel.Kernel {
			return replica(watched, id, "late-"+late.String(), late)
		}

		stalls := plain
		stalls.inFlight = func() {
			if out := submitCall(at(3*time.Second), "stalls", plain); out.Run.State != store.StateReported {
				t.Errorf("the target knows the key, and the second attempt gave %+v", out)
			}
		}
		submitCall(at(0), "stalls", stalls)

		held := plain
		held.approval = true
		submitCall(at(0), "held", held)
		if out := submitCall(at(2*time.Hour), "held", held); out.Run.State != store.StateFailed {
			t.Errorf("after the total deadline: %+v", out)
		}
		if to.applied["stalls"] != 1 || to.applied["held"] != 0 {
			t.Errorf("applied: %v", to.applied)
		}
		changes, err := store.RunChanges(ctx, watched)
		if err != nil {
			t.Fatal(err)
		}
		got := explained(t, "KernelTrace_timeouts_"+filepath.Base(t.Name()), "a silent worker and a late approval", changes, true)
		for _, act := range []string{"HeartbeatTimeout", "ApprovalDeadlineExpire", "RetryUncertain"} {
			if got[act] == 0 {
				t.Errorf("no run did %s: %v", act, got)
			}
		}
	})
}
