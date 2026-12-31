package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// badAnchor answers its attempts as told, and the stop begins in the first one.
type badAnchor struct {
	name    string
	answers []string // "ok", "refuses" or "silent"
	stop    func()
	calls   int
}

func (a *badAnchor) Name() string                                        { return "webhook:" + a.name }
func (*badAnchor) Last(context.Context) (*proof.Checkpoint, bool, error) { return nil, false, nil }
func (a *badAnchor) Append(ctx context.Context, _ proof.AnchorRecord) error {
	a.calls++
	a.stop()
	if a.calls > len(a.answers) {
		return errors.New("an attempt too many")
	}
	switch a.answers[a.calls-1] {
	case "refuses":
		return errors.New("status 502")
	case "silent":
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

// Each attempt that an anchor does not take is one error of the log and one count, also
// when the process stops meanwhile, and whatever becomes of the last attempt.
func TestAnchorFailuresAreErrors(t *testing.T) {
	for name, c := range map[string]struct {
		answers  []string
		failures int
	}{
		"refuses twice":                          {[]string{"refuses", "refuses"}, 2},
		"is cut off, and then does not answer":   {[]string{"silent", "silent"}, 2},
		"refuses as the stop begins, then takes": {[]string{"refuses", "ok"}, 1},
	} {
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
			first := &badAnchor{name: "first", answers: c.answers, stop: stop}
			second := &badAnchor{name: "second", answers: []string{"ok"}, stop: stop}
			anchors := []notify.Anchor{first, second}
			if c.answers[len(c.answers)-1] == "silent" { // it uses up the time of the last round
				anchors = anchors[:1]
				second.calls = 1
			}
			runAnchors(ctx, be, id, anchors, time.Hour, l, count)
			if first.calls != len(c.answers) || second.calls != 1 {
				t.Errorf("%d and %d attempts", first.calls, second.calls)
			}
			text := log.String()
			if strings.Count(text, "\n") != c.failures || strings.Count(text, `"level":"ERROR"`) != c.failures || strings.Count(text, "webhook:first") < c.failures {
				t.Errorf("want %d errors: %s", c.failures, text)
			}
			var b strings.Builder
			if err := count.Write(&b, metrics.Now{}); err != nil || !strings.Contains(b.String(), fmt.Sprintf("seigo_alert_failures_total{channel=\"anchor\"} %d\n", c.failures)) {
				t.Errorf("%v %s", err, b.String())
			}
		})
	}
}
