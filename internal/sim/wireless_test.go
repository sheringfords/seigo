package sim

import (
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
)

func wireless(t *testing.T, opts DSTOptions) *DSTReport {
	t.Helper()
	faults := dst.WirelessProfile()
	opts.Steps, opts.Faults, opts.HealRounds = 200, &faults, 3
	return runT15(t, opts)
}

// On a wireless network a request can land long after its caller gave up, also after
// the quiescence window and after a probe that found nothing. No operation is applied
// twice as long as the target knows keys, or as Seigo does not send again on the word
// of a probe and a clock, which is its default.
//
// The control shows what the quiescence window is not: a bound on the delivery of a
// request. With allow_timed_absent_retry and a target that does not know keys, a
// request lands after the window, after the probe and after the retry.
func TestWirelessProfileNoDoubleExecution(t *testing.T) {
	seeds := []uint64{1, 3, 5}
	for _, seed := range seeds {
		if !hasDuplicate(wireless(t, DSTOptions{Seed: seed})) {
			t.Fatalf("control, seed %d: no operation was applied twice, so the seed shows nothing", seed)
		}
	}
	for name, opts := range map[string]DSTOptions{
		"target knows keys":      {TargetKnowsKeys: true},
		"absence is not trusted": {HoldAbsent: true},
	} {
		t.Run(name, func(t *testing.T) {
			late := 0
			for i, seed := range seeds {
				opts.Seed = seed
				rep := wireless(t, opts)
				if !rep.OK() {
					t.Fatalf("seed %d:\n%s", seed, strings.Join(rep.Violations, "\n"))
				}
				late += rep.Late
				if i > 0 {
					continue
				}
				if again := wireless(t, opts); again.FaultTraceHash != rep.FaultTraceHash || again.TraceHash != rep.TraceHash || !slices.Equal(again.Faults, rep.Faults) {
					t.Fatalf("seed %d is not the same twice: faults %s and %s, trace %s and %s",
						seed, rep.FaultTraceHash, again.FaultTraceHash, rep.TraceHash, again.TraceHash)
				}
			}
			if late == 0 {
				t.Fatal("no request came late, so nothing was checked")
			}
			t.Logf("%d requests came late", late)
		})
	}
}
