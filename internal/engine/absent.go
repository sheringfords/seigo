package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// QuietBeforeProbe looks, before the target is probed, whether the request of
// run can still arrive (ProbeAbsent in spec/SeigoKernel.tla). The function that it
// returns says whether an absent verdict of that probe counts: a probe that read
// the target too early saw nothing because the request was still on its way, and
// the time that the probe itself took does not change what it saw.
//
// timeout is the configured one. A longer one that the run was sent with counts
// instead. For an idempotent effect the time is a deadline, so it is looked at
// again after the probe.
func QuietBeforeProbe(ctx context.Context, be store.Backend, run store.RunRecord, class config.EffectClass, timeout, retention time.Duration, now func() time.Time) func() (bool, string) {
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}
	events, err := be.ListEvents(ctx, run.ID)
	if err != nil {
		return func() (bool, string) {
			return false, fmt.Sprintf("delivery quiescence cannot be verified: %v", err)
		}
	}
	for _, ev := range events {
		timeout = max(timeout, dispatchedTimeout(ev))
	}
	check := func() (bool, string) {
		return config.AbsentRetryQuiescenceCheck(class, run.CreatedAt, run.UpdatedAt, now(), timeout, config.DefaultQuiescenceGrace, retention)
	}
	quiet, why := check()
	return func() (bool, string) {
		if !quiet {
			return false, why
		}
		return check()
	}
}

// dispatchedTimeout is the timeout that a dispatch event names, 0 when none.
func dispatchedTimeout(ev proof.Event) time.Duration {
	if ev.EventType != proof.EventDispatched {
		return 0
	}
	text, _ := ev.Details["timeout"].(string)
	d, _ := time.ParseDuration(text)
	return d
}
