package store

import (
	"context"
	"fmt"
	"time"
)

// DefaultPendingStaleAfter is how long a run may sit in PENDING before a later
// caller presumes its creator crashed (Round 5 B1-M1). PENDING is a
// pre-dispatch state: the creator holds no dispatch lease and nothing has been
// sent, so the only risk of recovering it is losing a race with a slow (not
// dead) creator — and that race is decided by CAS: whichever of
// PENDING->DISPATCHED (creator) and PENDING->RETRYABLE_CONFLICT (recovery)
// commits first wins, the other observes 0 rows affected.
const DefaultPendingStaleAfter = 2 * time.Minute

// RecoverStalePending moves a PENDING run whose last update is older than
// staleAfter to RETRYABLE_CONFLICT (RFC-001: PENDING -> RETRYABLE_CONFLICT is
// legal), so the idempotency key can be reclaimed through the normal
// RETRYABLE_CONFLICT path (policy and guards re-evaluated, fresh lease)
// instead of answering operation_in_flight forever. run is refreshed in place.
func RecoverStalePending(ctx context.Context, be Backend, run *RunRecord, staleAfter time.Duration, now time.Time) (bool, error) {
	if run == nil || run.State != StatePending || staleAfter <= 0 {
		return false, nil
	}
	last, err := time.Parse(time.RFC3339Nano, run.UpdatedAt)
	if err != nil || now.Sub(last) < staleAfter {
		return false, nil
	}
	reason := fmt.Sprintf("PENDING for %s without progress; creator presumed crashed, recovered for re-evaluation", now.Sub(last).Truncate(time.Second))
	ok, err := be.TransitionRunState(ctx, run.ID, StatePending, StateRetryableConflict, reason, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	refreshed, gErr := be.GetRunByID(ctx, run.ID)
	if gErr != nil {
		return ok, gErr
	}
	*run = *refreshed
	return ok, nil
}
