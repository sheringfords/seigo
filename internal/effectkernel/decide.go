package effectkernel

import (
	"fmt"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// The decisions of the kernel, as functions of what is known. Nothing here reads a
// store, a clock or a network.

// step is what to do with a run that exists already.
type step int

const (
	answer     step = iota // it is over, or somebody else has it
	askPerson              // send it if it is approved by now
	askTarget              // its outcome is unknown
	startAgain             // nothing was sent, and every check is made anew
)

func nextStep(state string) step {
	switch state {
	case store.StateAwaitingApproval:
		return askPerson
	case store.StateUncertain:
		return askTarget
	case store.StateRetryableConflict:
		return startAgain
	}
	return answer
}

// seenAs is how a request ends that only looks at a run.
func seenAs(state string) Kind {
	switch state {
	case store.StateAwaitingApproval:
		return Held
	case store.StateUncertain:
		return Blocked
	case store.StateReported, store.StateVerified, store.StateFailed, store.StateReconciled:
		return Settled
	}
	return InFlight
}

// unsent is what becomes of a claimed run whose call was not sent after all. Only
// a first attempt can say FAILED: an earlier one may have had its effect.
func unsent(generation int64) (state, note string) {
	if generation > 1 {
		return store.StateUncertain, "retry not dispatched"
	}
	return store.StateFailed, "not dispatched"
}

func succeeded(state string) bool {
	return state == store.StateReported || state == store.StateVerified
}

// repeatable reports whether an UNCERTAIN run may be sent again without asking the
// target, which knows the key and answers a repetition with the first result
// (RFC-002). An answer that two readers could read differently proves nothing.
func repeatable(run store.RunRecord, t Terms, now time.Time) bool {
	return !protocol.IsAmbiguousReply(run.ErrorSummary) && !config.ClockWentBack(run.UpdatedAt, now) &&
		config.ProbeFreeRetryAllowed(t.Effect, config.RulesFor(t.Effect), t.Retention, run.CreatedAt, now)
}

// leadsFurther reports whether the same call can do something for an UNCERTAIN run at
// a later time, without a person.
func leadsFurther(run store.RunRecord, t Terms, at time.Time) bool {
	return t.Driver != nil || run.RetryCount < store.MaxAbsentRetries && !run.PastTotalDeadline(at) && repeatable(run, t, at)
}

// pauseLeft returns how long the target of an UNCERTAIN run still wants to be left
// alone. The last attempt counts.
func pauseLeft(events []proof.Event, now time.Time) time.Duration {
	for _, ev := range slices.Backward(events) {
		if ev.EventType == proof.EventUncertain {
			text, _ := ev.Details[pausedUntil].(string)
			until, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				return 0
			}
			return max(0, until.Sub(now))
		}
	}
	return 0
}

// quiet says whether what the target shows now is final.
type quiet func() (bool, string)

// verdictStep is what a verdict of the target allows.
type verdictStep int

const (
	leaveIt   verdictStep = iota // a person has to look
	writeIsIn                    // it was applied
	sendAgain                    // it was not, and the first request cannot arrive any more
)

// afterProbe decides about an UNCERTAIN run after the target was asked. why says,
// if it is left alone, what stands in the way, and is empty when only the target's
// answer does.
func afterProbe(run store.RunRecord, t Terms, v reconcile.Verdict, settled quiet) (verdictStep, string) {
	switch v {
	case reconcile.VerdictConfirmedCommitted:
		return writeIsIn, ""
	case reconcile.VerdictConfirmedAbsent:
		if protocol.IsAmbiguousReply(run.ErrorSummary) {
			return leaveIt, "the target's reply was ambiguous: " + run.ErrorSummary
		}
		if ok, why := config.AbsentRetryAllowed(t.Effect, t.TimedAbsentRetry); !ok {
			return leaveIt, why
		}
		// RetryUncertain in spec/SeigoKernel.tla: no retry on absence while the
		// original request could still be on its way.
		if ok, why := settled(); !ok {
			return leaveIt, fmt.Sprintf("quiescence_pending: %s", why)
		}
		return sendAgain, ""
	}
	return leaveIt, ""
}

// Verdict is what somebody found at the target of an UNCERTAIN run.
type Verdict string

const (
	FoundSucceeded Verdict = "succeeded"        // the effect is there
	FoundFailed    Verdict = "failed"           // the target refused it for good
	FoundAbsent    Verdict = "confirmed_absent" // the target does not have it
	FoundNothing   Verdict = "inconclusive"     // it cannot be said
)

// findingStep is what a Finding allows.
type findingStep int

const (
	keepUncertain findingStep = iota
	settleSucceeded
	settleFailed
	permitRetry // the run stays UNCERTAIN, and may be claimed once more
)

// retryPermitted is the detail of a finding that allows a retry.
const retryPermitted = "retry_permitted"

// quietAt adds the time that a request may take to the last thing known about run.
func quietAt(run store.RunRecord, timeout time.Duration) (time.Time, error) {
	at, err := time.Parse(time.RFC3339Nano, run.UpdatedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("the run has no valid time: %w", err)
	}
	return at.Add(timeout + config.DefaultQuiescenceGrace), nil
}

// afterFinding decides about an UNCERTAIN run. That the effect is there can be said at
// any time. That it is not, or never will be, only by somebody who began to look when
// the first request could not arrive any more (HumanReconcile and RetryUncertain in
// spec/SeigoKernel.tla). until is that time, if it was too early.
func afterFinding(run store.RunRecord, t Terms, f Finding, timeout time.Duration) (_ findingStep, until time.Time, why string) {
	switch f.Verdict {
	case FoundSucceeded:
		return settleSucceeded, until, ""
	case FoundFailed, FoundAbsent:
	default:
		return keepUncertain, until, ""
	}
	if !config.RulesFor(t.Effect).AllowAbsentRetry && !f.Operator {
		return keepUncertain, until, fmt.Sprintf("effect class %s: an operator has to reconcile the run", t.Effect)
	}
	quiet, err := quietAt(run, timeout)
	if err != nil {
		return keepUncertain, until, err.Error()
	}
	if left := quiet.Sub(f.SeenAfter); left > 0 {
		return keepUncertain, quiet, fmt.Sprintf("quiescence_pending: the first request can still arrive for %s after the look began", left.Round(time.Millisecond))
	}
	allowed, _ := retryAllowed(run, t, f.SeenAfter)
	if f.Verdict == FoundAbsent && allowed && run.RetryCount < store.MaxAbsentRetries && !run.PastTotalDeadline(f.SeenAfter) {
		return permitRetry, until, ""
	}
	return settleFailed, until, ""
}

// retryAllowed says whether an effect that is absent may be tried once more. That the
// target knows the key helps only for as long as it does.
func retryAllowed(run store.RunRecord, t Terms, at time.Time) (bool, string) {
	if t.Effect == config.EffectIdempotent && !t.TimedAbsentRetry && !repeatable(run, t, at) {
		return false, "the target does not know the key any more (dedupe_retention)"
	}
	return config.AbsentRetryAllowed(t.Effect, t.TimedAbsentRetry)
}
