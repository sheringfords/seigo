package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// deafAnchor takes nothing. slow, it answers only when nobody waits any more.
type deafAnchor struct {
	slow bool
	stop func()
}

func (deafAnchor) Name() string                                          { return "webhook:deaf" }
func (deafAnchor) Last(context.Context) (*proof.Checkpoint, bool, error) { return nil, false, nil }
func (a deafAnchor) Append(ctx context.Context, _ proof.AnchorRecord) error {
	a.stop()
	if a.slow {
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("status 502")
}

// What an anchor does not take is an error of the log and one count, also at the end of
// the process, when nobody tries again.
func TestAnchorFailuresAreErrors(t *testing.T) {
	for name, slow := range map[string]bool{"refuses": false, "does not answer": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			be, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = be.Close() }()
			id, _, err := proof.LoadOrCreateIdentity(dir)
			if err != nil {
				t.Fatal(err)
			}
			r := store.RunRecord{ID: "r", ActionName: "pay", IdempotencyKey: "k", InputHash: "h", State: store.StateFailed, TenantID: "default", CreatedAt: "x", UpdatedAt: "x"}
			if _, _, err := be.CreateRunWithEventIfNotExists(t.Context(), id, r, store.AdmittedEvent(r, "test")); err != nil {
				t.Fatal(err)
			}
			var log strings.Builder
			l, err := logging.New(&log, "json")
			if err != nil {
				t.Fatal(err)
			}
			count := metrics.New()
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			// The first attempt is cut off by the stop, and the last one counts.
			runAnchors(ctx, be, id, []notify.Anchor{deafAnchor{slow, stop}}, time.Hour, l, count)
			if n := strings.Count(log.String(), "\n"); n != 1 || strings.Count(log.String(), `"level":"ERROR"`) != 1 || !strings.Contains(log.String(), "webhook:deaf") {
				t.Errorf("%s", log.String())
			}
			var b strings.Builder
			if err := count.Write(&b, metrics.Now{}); err != nil || !strings.Contains(b.String(), `seigo_alert_failures_total{channel="anchor"} 1`+"\n") {
				t.Errorf("%v %s", err, b.String())
			}
		})
	}
}
