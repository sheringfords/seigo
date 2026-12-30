package effectkernel

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// What an operator sees of the kernel: counters, and a line in the log for each
// decision. Nothing here changes what becomes of a run.

type clockKey struct{}

// gateClock measures one request until the gate has decided about it.
type gateClock struct {
	start   time.Time
	decided sync.Once
}

// timed measures from now on. The returned function counts how it ended, unless the
// call was sent and so counted already. What runs inside of another request belongs to
// that one.
func (k *Kernel) timed(ctx context.Context) (context.Context, func(Outcome)) {
	if k.Metrics == nil || ctx.Value(clockKey{}) != nil {
		return ctx, func(Outcome) {}
	}
	c := &gateClock{start: time.Now()}
	return context.WithValue(ctx, clockKey{}, c), func(out Outcome) {
		if result := gateResult(out.Kind); result != "" {
			c.decided.Do(func() { k.decided(ctx, c, result, out.Run, out) })
		}
	}
}

// passed counts a run whose call leaves now.
func (k *Kernel) passed(ctx context.Context, run store.RunRecord) {
	if c, ok := ctx.Value(clockKey{}).(*gateClock); ok {
		c.decided.Do(func() { k.decided(ctx, c, metrics.Sent, run, Outcome{}) })
	}
}

func (k *Kernel) decided(ctx context.Context, c *gateClock, result string, run store.RunRecord, out Outcome) {
	took := time.Since(c.start)
	k.Metrics.Gate(result, took)
	if k.Log == nil {
		return
	}
	level := slog.LevelInfo
	switch result {
	case metrics.Sent, metrics.Repeated:
		level = slog.LevelDebug
	case metrics.Failed:
		level = slog.LevelError
	}
	attrs := []slog.Attr{slog.String("result", result), slog.String("run_id", run.ID), slog.String("action", run.ActionName),
		slog.Int64("took_ms", took.Milliseconds())}
	if out.Refusal != nil {
		attrs = append(attrs, slog.String("code", out.Refusal.Code))
	}
	if out.Doing != "" {
		attrs = append(attrs, slog.String("doing", out.Doing))
	}
	k.Log.LogAttrs(ctx, level, "gate", attrs...)
}

// gateResult is "" for a preparation, which the claim after it decides about.
func gateResult(kind Kind) string {
	switch kind {
	case Sent, Granted:
		return metrics.Sent
	case Held:
		return metrics.Held
	case Settled, Reconciled, InFlight, Blocked:
		return metrics.Repeated
	case Mismatched, GuardRefused, PolicyRefused, Refused, CircuitOpen:
		return metrics.Refused
	case Ready:
		return ""
	}
	return metrics.Failed
}

// reached counts the state that was just stored for run, if it is an outcome.
func (k *Kernel) reached(ctx context.Context, run store.RunRecord) {
	switch run.State {
	case store.StateReported:
		k.Metrics.Reached("reported")
	case store.StateVerified:
		k.Metrics.Reached("verified")
	case store.StateFailed:
		k.Metrics.Reached("failed")
	case store.StateReconciled:
		k.Metrics.Reached("reconciled")
	case store.StateUncertain:
		k.Metrics.Reached("uncertain")
		if k.Metrics != nil && k.Log != nil {
			k.Log.LogAttrs(ctx, slog.LevelWarn, "the outcome of a run is unknown", slog.String("run_id", run.ID), slog.String("action", run.ActionName))
		}
	}
}

func (k *Kernel) probed(v reconcile.Verdict) {
	switch v {
	case reconcile.VerdictConfirmedCommitted:
		k.Metrics.Probed("committed")
	case reconcile.VerdictConfirmedAbsent:
		k.Metrics.Probed("absent")
	default:
		k.Metrics.Probed("inconclusive")
	}
}
